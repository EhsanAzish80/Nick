// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import CryptoKit
import Foundation
import os
#if NICK_UNIT_TESTS
@testable import Nick
#endif

// MARK: - FileIntegrityMonitor

/// Monitors a set of security-critical paths for unauthorised changes.
///
/// **Lifecycle:**
/// 1. `buildBaseline()` — call once on first launch (or after an OS update).
///    Hashes every file in every monitored path and persists the results.
/// 2. `check(path:)` — call from the ES `NOTIFY_CLOSE` / `NOTIFY_WRITE` handler.
///    Returns an `IntegrityViolation` if the file's hash no longer matches
///    its baseline, or if the file is new / missing.
/// 3. `fullScan()` — triggered on-demand; walks all monitored paths.
///
/// Baselines are stored as JSON so they survive restarts.
/// All public methods are thread-safe — mutations are serialised via `NSLock`.
final class FileIntegrityMonitor {

    private struct BaselineStore: Codable {
        static let currentVersion = 3
        let version: Int
        let entries: [String: String]
        // Optional for migration from the version 2 store.
        let coveredRoots: Set<String>?
        let acknowledgedPendingIDs: Set<UUID>?
    }

    // MARK: - Monitored Paths

    /// Default set of security-sensitive paths to track.
    static let systemMonitoredPaths: [String] = [
        "/Library/LaunchAgents",
        "/Library/LaunchDaemons",
        "/usr/lib/cron/tabs",
        "/usr/local/bin",
        "/private/etc/hosts",
        "/private/etc/sudoers",
        "/private/etc/pam.d",
        "/private/etc/sudoers.d",
        "/etc/zshrc",
        "/etc/zprofile",
        "/etc/zshenv",
        "/etc/bashrc",
        "/etc/profile",
    ]

    static func defaultMonitoredPaths(userHomeDirectories: [URL]) -> [String] {
        let userRelativePaths = [
            "Library/LaunchAgents",
            ".zshrc",
            ".zprofile",
            ".zshenv",
            ".bash_profile",
            ".bashrc",
            ".profile",
        ]
        return systemMonitoredPaths + userHomeDirectories.flatMap { home in
            userRelativePaths.map { home.appendingPathComponent($0).path }
        }
    }

    static func defaultDirectoryPaths(userHomeDirectories: [URL]) -> Set<String> {
        Set([
            "/Library/LaunchAgents",
            "/Library/LaunchDaemons",
            "/usr/lib/cron/tabs",
            "/usr/local/bin",
            "/private/etc/pam.d",
            "/private/etc/sudoers.d",
        ] + userHomeDirectories.map {
            $0.appendingPathComponent("Library/LaunchAgents", isDirectory: true).path
        })
    }

    // MARK: - Private

    private static let logger = Logger(
        subsystem: "com.ehsanazish.nick.NickExtension",
        category: "FIM"
    )

    /// path → SHA-256 hex digest
    private var baselines: [String: String] = [:]
    private var pendingViolations: [UUID: IntegrityViolation] = [:]
    private var recentViolationFingerprints: [String: Date] = [:]
    private static let eventCoalescingWindow: TimeInterval = 5

    private let baselinePath:   String
    private let pendingViolationsPath: String
    private let monitoredPaths: [String]
    private let rootsByConfiguredPath: [String: String]
    private let monitoredDirectoryPaths: Set<String>
    private let exactShellProfileKernelPaths: KernelExactPathIndex
    private let lock = NSLock()
    // Keep disk commits ordered without blocking readers of status and pending counts.
    private let storageLock = NSLock()
    private var acknowledgedPendingIDs = Set<UUID>()
    private var reviewPreviews: [UUID: FIMReviewPreview] = [:]


    var baselineCount: Int {
        lock.withLock { baselines.count }
    }

    // MARK: - Init

    init(
        baselinePath: String,
        pendingViolationsPath: String? = nil,
        monitoredPaths: [String]? = nil,
        userHomeDirectories: [URL] = UserHomeDirectoryResolver.humanHomeDirectories()
    ) {
        self.baselinePath = baselinePath
        self.pendingViolationsPath = pendingViolationsPath ?? baselinePath + ".pending"
        let configuredPaths = monitoredPaths
            ?? Self.defaultMonitoredPaths(userHomeDirectories: userHomeDirectories)
        let standardizedPaths = configuredPaths.map {
            URL(fileURLWithPath: $0).standardizedFileURL.path
        }
        let defaultDirectories = Self.defaultDirectoryPaths(userHomeDirectories: userHomeDirectories)
        let directoryFlags = standardizedPaths.map { path in
            defaultDirectories.contains(path) || Self.pathIsDirectory(path)
        }
        let canonicalPaths = standardizedPaths.map(Self.canonicalConfiguredPath)
        self.monitoredPaths = canonicalPaths
        self.rootsByConfiguredPath = Dictionary(zip(configuredPaths, canonicalPaths), uniquingKeysWith: { first, _ in first })
        self.monitoredDirectoryPaths = Set(zip(canonicalPaths, directoryFlags).compactMap {
            $0.1 ? $0.0 : nil
        })
        self.exactShellProfileKernelPaths = KernelExactPathIndex(
            canonicalPaths: canonicalPaths, directoryFlags: directoryFlags, allowedNames: Self.shellProfileNames
        )
        loadBaselines()
        loadPendingViolations()
    }

    // MARK: - Public API

    /// Hashes every file in every monitored path and persists the baselines.
    /// Call once on first launch; do not call on every restart (use saved data instead).
    @discardableResult
    func buildBaseline() -> Bool {
        storageLock.lock()
        defer { storageLock.unlock() }
        guard lock.withLock({ pendingViolations.isEmpty }) else {
            Self.logger.warning("FIM baseline rebuild refused while violations await acknowledgement")
            return false
        }
        var entries = [String: String]()
        seed(roots: Set(monitoredPaths), into: &entries)
        guard saveBaselines(entries, acknowledged: acknowledgedPendingIDs) else { return false }
        lock.withLock { baselines = entries }
        Self.logger.info("FIM baseline built — \(entries.count) file(s) tracked")
        return true
    }

    /// Checks a single path against the stored baseline.
    ///
    /// Called from the ES `NOTIFY_CLOSE` / `NOTIFY_WRITE` event handler
    /// for every file-write event. Non-monitored paths return `nil` quickly.
    ///
    /// Changes remain pending until the user acknowledges the observed state.
    func check(path: String) -> IntegrityViolation? {
        let expanded = expand(path)
        guard isMonitored(expanded) else { return nil }

        lock.lock()
        let expected = baselines[expanded]
        let pending = Array(pendingViolations.values)
        lock.unlock()

        let actual: String
        switch fileState(expanded) {
        case .unavailable: return nil
        case .digest(let hash): actual = hash
        case .missing:
            guard let deletion = FileIntegrityDeletionEvidence.violation(
                path: expanded,
                baselineHash: expected,
                pendingViolations: pending,
                removedAt: Date()
            ) else { return nil }
            return recordPending(deletion)
        }

        if let expected {
            if actual != expected {
                return recordPending(IntegrityViolation(
                    path: expanded, violationType: .modified,
                    expectedHash: expected, actualHash: actual, timestamp: Date()
                ))
            }
        } else {
            return recordPending(IntegrityViolation(
                path: expanded, violationType: .created,
                expectedHash: nil, actualHash: actual, timestamp: Date()
            ))
        }

        return nil
    }

    /// Persists event-time evidence for exact shell-profile files. Hash-only
    /// polling can miss a short-lived edit that is restored before the async
    /// worker reads it; an ES modified/write/rename event is itself durable
    /// evidence that the protected profile changed.
    func recordShellProfileEvent(
        path: String,
        violationType: IntegrityViolation.ViolationType = .modified,
        timestamp: Date = Date()
    ) -> IntegrityViolation? {
        let expanded = EndpointSecurityPath.canonical(expand(path)) ?? expand(path)
        let exact = isExactShellProfile(expanded)
        Self.logger.info(
            "recordShellProfileEvent path=\(expanded, privacy: .public) isExactShellProfile=\(exact)"
        )
        guard exact else { return nil }
        let expected = lock.withLock { baselines[expanded] }
        let violation = recordPending(IntegrityViolation(
            path: expanded,
            violationType: violationType,
            expectedHash: expected,
            actualHash: fileState(expanded).digest,
            timestamp: timestamp
        ))
        Self.logger.info(
            "recordShellProfileEvent persisted path=\(expanded, privacy: .public) inserted=\(violation != nil)"
        )
        return violation
    }

    /// ES already supplies a resolved vnode path. Never resolve it again on
    /// the reader thread: even after answering this event, I/O stalls the next.
    func isExactShellProfileKernelPath(_ path: String) -> Bool {
        exactShellProfileKernelPaths.contains(path)
    }

    func isExactShellProfile(_ path: String) -> Bool {
        let canonical = EndpointSecurityPath.canonical(expand(path)) ?? expand(path)
        return monitoredPaths.contains(canonical)
            && !monitoredDirectoryPaths.contains(canonical)
            && Self.shellProfileNames.contains(URL(fileURLWithPath: canonical).lastPathComponent.lowercased())
    }

    /// Exact target paths used by the dedicated inverted NOTIFY_WRITE client.
    /// Directory FIM remains driven by CLOSE/RENAME and is intentionally absent.
    var exactShellProfilePaths: [String] {
        monitoredPaths.filter { isExactShellProfile($0) }
    }

    func shouldCheck(_ path: String) -> Bool {
        isMonitored(expand(path))
    }

    /// Full integrity scan across all monitored paths.
    ///
    /// - Returns: All violations found. Empty array means clean.
    func fullScan() -> [IntegrityViolation] {
        var violations: [IntegrityViolation] = []

        // Check all baselined files
        lock.lock()
        let snapshot = baselines
        lock.unlock()

        for (path, _) in snapshot {
            if let v = check(path: path) { violations.append(v) }
        }

        // Scan directories for new (unbaselined) files
        for monPath in monitoredPaths {
            let expanded = expand(monPath)
            if !monitoredDirectoryPaths.contains(monPath) {
                if snapshot[expanded] == nil, let violation = check(path: expanded) { violations.append(violation) }
                continue
            }
            guard let files = try? FileManager.default.contentsOfDirectory(atPath: expanded)
            else { continue }

            for file in files {
                let fullPath = (expanded as NSString).appendingPathComponent(file)
                lock.lock()
                let known = baselines[fullPath] != nil
                lock.unlock()

                guard !known, let hash = fileState(fullPath).digest else { continue }
                if let violation = recordPending(IntegrityViolation(
                    path: fullPath, violationType: .created,
                    expectedHash: nil, actualHash: hash, timestamp: Date()
                )) { violations.append(violation) }
            }
        }

        Self.logger.info("FIM full scan complete — \(violations.count) violation(s)")
        return violations
    }

    var pendingViolationCount: Int {
        lock.withLock { pendingViolations.count }
    }

    func pendingViolationSnapshot() -> [IntegrityViolation] {
        lock.withLock { Array(pendingViolations.values) }
    }

    /// Accepts the current state only after the authenticated app explicitly
    /// acknowledges the exact pending violation.
    /// Capture current state off the ES reader. No baseline or pending record
    /// is changed by preparing or cancelling this preview.
    func prepareReview(ids: [UUID], now: Date = Date()) -> FIMReviewPreview? {
        storageLock.lock()
        defer { storageLock.unlock() }
        guard !ids.isEmpty, ids.count <= 1000, Set(ids).count == ids.count else { return nil }
        let records = lock.withLock { ids.compactMap { pendingViolations[$0] } }
        guard records.count == ids.count else { return nil }
        var states: [FIMReviewPreview.FileState] = []
        for path in Set(records.map(\.path)).sorted() {
            let state = fileState(path)
            guard state != .unavailable else { return nil }
            states.append(.init(path: path, sha256: state.digest))
        }
        reviewPreviews = reviewPreviews.filter { now.timeIntervalSince($0.value.preparedAt) < 300 }
        guard reviewPreviews.count < 16 else { return nil }
        let preview = FIMReviewPreview(id: UUID(), preparedAt: now, violations: records, states: states)
        reviewPreviews[preview.id] = preview
        return preview
    }

    /// User-authorized review of historical changes. The current state must
    /// still match the preview, even when an old created/modified file is gone.
    /// Only selected IDs are retired; new or unselected evidence remains pending.
    func acknowledgeReview(id: UUID, now: Date = Date()) -> Bool {
        storageLock.lock()
        defer { storageLock.unlock() }
        guard let review = reviewPreviews.removeValue(forKey: id),
              now >= review.preparedAt, now.timeIntervalSince(review.preparedAt) < 300,
              lock.withLock({ review.violations.allSatisfy { pendingViolations[$0.id] == $0 } }) else { return false }
        for state in review.states {
            let current = fileState(state.path)
            guard current != .unavailable, current.digest == state.sha256 else { return false }
        }
        // Preserve the original evidence BEFORE retiring any pending ID. This
        // separate audit file survives rollback to older baseline writers.
        let historyPath = pendingViolationsPath + ".review-history"
        var history: [FIMReviewPreview] = []
        if FileManager.default.fileExists(atPath: historyPath) {
            guard let data = try? Data(contentsOf: URL(fileURLWithPath: historyPath)),
                  let stored = try? JSONDecoder().decode([FIMReviewPreview].self, from: data) else { return false }
            history = stored
        }
        guard persist(history + [review], at: historyPath) else { return false }
        var entries = lock.withLock { baselines }
        for state in review.states { entries[state.path] = state.sha256 }
        let ids = Set(review.violations.map(\.id))
        let acknowledged = acknowledgedPendingIDs.union(ids)
        guard saveBaselines(entries, acknowledged: acknowledged) else { return false }
        acknowledgedPendingIDs = acknowledged
        lock.withLock {
            baselines = entries
            for id in ids { pendingViolations.removeValue(forKey: id) }
        }
        savePendingViolations()
        return true
    }

    func acknowledgeViolation(id: UUID) -> Bool {
        storageLock.lock()
        defer { storageLock.unlock() }
        guard let violation = lock.withLock({ pendingViolations[id] }) else { return false }
        let state = fileState(violation.path)
        guard state != .unavailable,
              FIMAcknowledgementPolicy.canAcknowledge(violation, currentHash: state.digest) else { return false }

        var entries = lock.withLock { baselines }
        entries[violation.path] = state.digest
        let acknowledged = acknowledgedPendingIDs.union([id])
        // The new baseline and the identity of the acknowledged evidence commit together.
        // Even if pruning the separate pending file fails, restart cannot resurrect this row.
        guard saveBaselines(entries, acknowledged: acknowledged) else { return false }
        acknowledgedPendingIDs = acknowledged
        lock.withLock {
            baselines = entries
            pendingViolations.removeValue(forKey: id)
        }
        savePendingViolations()
        return true
    }

    // MARK: - Private Helpers

    private func isMonitored(_ path: String) -> Bool {
        FileIntegrityPathPolicy.isMonitored(
            path,
            configuredPaths: monitoredPaths.map(expand),
            directoryPaths: Set(monitoredDirectoryPaths.map(expand))
        )
    }

    private static let shellProfileNames: Set<String> = [
        ".zshrc", ".zprofile", ".zshenv", ".bash_profile", ".bashrc", ".profile",
        "zshrc", "zprofile", "zshenv", "bashrc", "profile",
    ]

    private enum FileState: Equatable {
        case digest(String), missing, unavailable

        var digest: String? {
            if case .digest(let value) = self { return value }
            return nil
        }
    }

    private func fileState(_ path: String) -> FileState {
        let fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return errno == ENOENT || errno == ENOTDIR ? .missing : .unavailable }
        defer { close(fd) }
        var start = stat()
        guard fstat(fd, &start) == 0, start.st_mode & S_IFMT == S_IFREG else { return .unavailable }
        var hasher = SHA256()
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let count = read(fd, &buffer, buffer.count)
            if count == 0 { break }
            if count < 0 && errno == EINTR { continue }
            guard count > 0 else { return .unavailable }
            buffer.withUnsafeBytes { hasher.update(bufferPointer: UnsafeRawBufferPointer(rebasing: $0[..<count])) }
        }
        var final = stat()
        guard stat(path, &final) == 0, FileIdentity(stat: start) == FileIdentity(stat: final) else { return .unavailable }
        return .digest(hasher.finalize().map { String(format: "%02x", $0) }.joined())
    }

    /// Keep a configured but absent file under the same kernel path when it later appears.
    private static func canonicalConfiguredPath(_ path: String) -> String {
        var ancestor = URL(fileURLWithPath: path)
        var suffix: [String] = []
        while ancestor.path != "/" {
            if let resolved = EndpointSecurityPath.canonical(ancestor.path) {
                return ([resolved] + suffix.reversed()).joined(separator: "/")
            }
            suffix.append(ancestor.lastPathComponent)
            ancestor.deleteLastPathComponent()
        }
        return path
    }

    private static func pathIsDirectory(_ path: String) -> Bool {
        var isDir: ObjCBool = false
        return FileManager.default.fileExists(atPath: path, isDirectory: &isDir) && isDir.boolValue
    }

    private func expand(_ path: String) -> String {
        (path as NSString).expandingTildeInPath
    }

    private func persist<T: Encodable>(_ value: T, at path: String) -> Bool {
        do {
            let data = try JSONEncoder().encode(value)
            var template = Array((path + ".XXXXXX").utf8CString)
            let fd = mkstemp(&template)
            guard fd >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
            let temporary = String(cString: template)
            defer { unlink(temporary) }
            let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            try file.write(contentsOf: data)
            try file.synchronize()
            try file.close()
            guard rename(temporary, path) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
            return true
        } catch {
            Self.logger.error("Could not persist FIM state: \(error.localizedDescription, privacy: .public)")
            return false
        }
    }

    private func saveBaselines(_ entries: [String: String], acknowledged: Set<UUID>) -> Bool {
        persist(BaselineStore(version: BaselineStore.currentVersion, entries: entries,
                              coveredRoots: Set(rootsByConfiguredPath.keys), acknowledgedPendingIDs: acknowledged),
                at: baselinePath)
    }

    private func recordPending(_ violation: IntegrityViolation) -> IntegrityViolation? {
        storageLock.lock()
        defer { storageLock.unlock() }
        let fingerprint = [
            violation.path,
            violation.violationType.rawValue,
            violation.actualHash ?? "missing",
        ].joined(separator: "|")
        let inserted = lock.withLock { () -> Bool in
            let now = violation.timestamp
            recentViolationFingerprints = recentViolationFingerprints.filter {
                now.timeIntervalSince($0.value) <= Self.eventCoalescingWindow
            }
            if let previous = recentViolationFingerprints[fingerprint],
               now.timeIntervalSince(previous) <= Self.eventCoalescingWindow {
                return false
            }
            recentViolationFingerprints[fingerprint] = now
            pendingViolations[violation.id] = violation
            return true
        }
        if inserted { savePendingViolations() }
        return inserted ? violation : nil
    }

    private func savePendingViolations() {
        let copy = lock.withLock { Array(pendingViolations.values) }
        if persist(copy, at: pendingViolationsPath) {
            // Any old journal rows are gone. The next baseline commit can omit these IDs.
            acknowledgedPendingIDs.removeAll()
        }
    }

    private func loadPendingViolations() {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: pendingViolationsPath)),
              let loaded = try? JSONDecoder().decode([IntegrityViolation].self, from: data) else { return }
        lock.withLock {
            pendingViolations = IntegrityViolation.indexPending(loaded).filter { !acknowledgedPendingIDs.contains($0.key) }
        }
    }

    private func loadBaselines() {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: baselinePath)) else { return }

        if let store = try? JSONDecoder().decode(BaselineStore.self, from: data),
           store.version == 2 || store.version == BaselineStore.currentVersion {
            var loaded = store.entries.filter { isMonitored($0.key) }
            let roots = Set(rootsByConfiguredPath.keys)
            // V2 could not distinguish an empty monitored root from a newly added one.
            // Treat existing configuration as covered during migration so restart cannot accept new files.
            let previous = store.coveredRoots ?? roots
            let addedRoots = roots.subtracting(previous).compactMap { rootsByConfiguredPath[$0] }
            seed(roots: Set(addedRoots), into: &loaded)
            acknowledgedPendingIDs = store.acknowledgedPendingIDs ?? []
            lock.withLock { baselines = loaded }
            if store.version != BaselineStore.currentVersion || previous != roots || loaded != store.entries {
                _ = saveBaselines(loaded, acknowledged: acknowledgedPendingIDs)
            }
            Self.logger.info("FIM baselines loaded — \(loaded.count) file(s)")
            return
        }

        guard let legacy = try? JSONDecoder().decode([String: String].self, from: data) else { return }
        var migrated = legacy
        let aliases = [
            "/etc/hosts": "/private/etc/hosts",
            "/etc/sudoers": "/private/etc/sudoers",
        ]
        for (oldPath, canonicalPath) in aliases {
            if migrated[canonicalPath] == nil, let oldHash = migrated[oldPath] {
                migrated[canonicalPath] = oldHash
            }
        }
        migrated = migrated.filter { isMonitored($0.key) }

        lock.withLock { baselines = migrated }
        _ = saveBaselines(migrated, acknowledged: [])
        Self.logger.info("FIM baseline migrated — \(migrated.count) file(s)")
    }

    private func seed(roots: Set<String>, into entries: inout [String: String]) {
        for path in roots {
            if monitoredDirectoryPaths.contains(path) {
                entries.merge(baselineEntries(in: path)) { existing, _ in existing }
            } else if let hash = fileState(path).digest {
                entries[path] = hash
            }
        }
    }

    private func baselineEntries(in directory: String) -> [String: String] {
        guard let files = try? FileManager.default.contentsOfDirectory(atPath: directory) else {
            return [:]
        }
        return files.reduce(into: [:]) { result, file in
            let fullPath = (directory as NSString).appendingPathComponent(file)
            if let hash = fileState(fullPath).digest { result[fullPath] = hash }
        }
    }
}
