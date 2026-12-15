// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Foundation
import CryptoKit
import Darwin
import os

// MARK: - YARAEngine

/// Compiles YARA rules from a rules directory and scans files for pattern matches.
///
/// `YARAEngine` wraps the vendored libyara C library (v4.6.0) and bridges it to
/// Swift's async/await concurrency model. Rule compilation is lazy — rules are
/// compiled on the first scan rather than at init time, keeping app startup
/// fast per the Phase 4 performance budget.
///
/// **Concurrency.** A compiled `YR_RULES` object may be scanned from several
/// threads at once (up to `YR_MAX_THREADS`); only compilation needs mutual
/// exclusion. The lock therefore guards compilation and the current rule-set
/// reference, never a scan. Each scan holds a strong reference to an immutable
/// `CompiledRules` box, so `reloadRules()` can swap rule sets while scans are
/// in flight without freeing rules under them. A semaphore keeps concurrent
/// scans below libyara's per-rule-set thread limit.
///
/// - Note: Per-file scan timeout is fixed at 10 seconds to prevent a single large
///         or adversarially crafted binary from stalling the scan pipeline.
///
/// - Important: Requires `libyara-universal.a` to be linked and
///              `Nick/Core/YARAEngine/Vendor/include` in Header Search Paths.
final class YARAEngine: @unchecked Sendable {

    /// Queries the linked library rather than assuming the header version.
    static var libraryVersion: String {
        var major: Int32 = 0, minor: Int32 = 0, micro: Int32 = 0
        yr_get_version(&major, &minor, &micro)
        return "\(major).\(minor).\(micro)"
    }

    // MARK: - Configuration

    /// Maximum seconds libyara will spend scanning a single file before aborting.
    static let perFileScanTimeoutSeconds: Int32 = 10

    /// Concurrent scans allowed against one rule set. libyara rejects more
    /// than `YR_MAX_THREADS` (32) simultaneous scanners per `YR_RULES`.
    static let maximumConcurrentScans = 16

    /// Nick never reads per-string match offsets, so libyara may stop
    /// searching for a string after its first occurrence.
    private static let scanFlags = Int32(SCAN_FLAGS_FAST_MODE)

    // MARK: - Private State

    /// Owns a compiled rule set; destroyed only when the last scan using it
    /// has released its reference.
    private final class CompiledRules: @unchecked Sendable {
        let pointer: UnsafeMutablePointer<YR_RULES>
        let fileCount: Int
        let allFilesLoaded: Bool
        let sourceNamespaces: Set<String>
        let mailRulesReady: Bool

        init(pointer: UnsafeMutablePointer<YR_RULES>, fileCount: Int, allFilesLoaded: Bool, sourceNamespaces: Set<String>) {
            self.sourceNamespaces = sourceNamespaces
            self.pointer = pointer
            self.allFilesLoaded = allFilesLoaded
            self.fileCount = fileCount
            var mailRuleIDs = Set<String>()
            for index in 0..<pointer.pointee.num_rules {
                guard let rule = nick_compiled_rule(pointer, index),
                      let namespace = nick_rule_namespace(rule),
                      String(cString: namespace) == EmailAttachmentPolicy.ruleNamespace,
                      let name = nick_rule_identifier(rule) else { continue }
                mailRuleIDs.insert(String(cString: name))
            }
            mailRulesReady = mailRuleIDs.isSuperset(of: EmailAttachmentPolicy.ruleFormats.keys)
        }

        deinit { yr_rules_destroy(pointer) }
    }

    private var current: CompiledRules?
    private let lock = NSLock()
    private let scanSlots = DispatchSemaphore(value: YARAEngine.maximumConcurrentScans)
    private let rulesDirectory: String

    private static let log = Logger(
        subsystem: "com.ehsanazish.nick",
        category: "YARAEngine"
    )

    // MARK: - Init

    /// Creates a `YARAEngine` pointing at the given rules directory.
    ///
    /// Rule compilation is deferred until the first scan.
    /// Throws if the libyara global state cannot be initialised.
    ///
    /// - Parameter rulesDirectory: Absolute path to a directory containing
    ///             `.yar`/`.yara` rule files. Subdirectories are traversed.
    /// - Throws: `YARAError.initializationFailed` if `yr_initialize` fails.
    init(rulesDirectory: String) throws {
        self.rulesDirectory = rulesDirectory
        let code = yr_initialize()
        guard code == ERROR_SUCCESS else {
            throw YARAError.initializationFailed(code: code)
        }
    }

    deinit {
        current = nil
        _ = yr_finalize()
    }

    // MARK: - Public API

    /// Synchronous scan — for use on background queues where async/await is unavailable.
    ///
    /// Must NOT be called from the ES callback queue — only from a background
    /// dispatch queue (e.g. `ESEventHandler.dispatchQueue`).
    func scanFileBlocking(at path: String) throws -> [YARAMatch] {
        try scanFileSync(at: path)
    }

    /// Scans bytes already in memory (for example a mapped file that was just
    /// hashed), avoiding a second read of the same file.
    ///
    /// - Parameter path: Reported as the match's file path.
    func scanDataBlocking(_ data: Data, reportingPath path: String, requiresCompleteRuleSet: Bool = false) throws -> [YARAMatch] {
        let rules = try compiledRules()
        guard !requiresCompleteRuleSet || rules.allFilesLoaded else { throw YARAError.noRulesCompiled }
        guard !data.isEmpty else { return [] }

        let holder = ScanResultsHolder(filePath: path)
        let rawPtr = Unmanaged.passRetained(holder).toOpaque()
        defer { Unmanaged<ScanResultsHolder>.fromOpaque(rawPtr).release() }

        scanSlots.wait()
        defer { scanSlots.signal() }
        let started = ProcessInfo.processInfo.systemUptime
        let matches = try scanMemory(data, rules: rules.pointer, path: path,
                                     timeout: Self.perFileScanTimeoutSeconds, holder: holder, rawPtr: rawPtr)
        return recheckKnownRuleSource(matches, data: data, rules: rules, path: path, started: started)
    }

    /// Scans the file at `path` against all compiled YARA rules.
    ///
    /// - Parameter path: Absolute path to the file. Must be readable by the
    ///             current process.
    /// - Returns: An array of `YARAMatch` values — one per triggered rule.
    /// - Throws: `YARAError.fileNotReadable` if the path is unreadable,
    ///           `YARAError.scanTimeout` if the 10-second budget is exceeded,
    ///           `YARAError.scanFailed` for any other libyara error.
    func scanFile(at path: String) async throws -> [YARAMatch] {
        // Offload blocking C work so the cooperative pool is not held by I/O.
        return try await Task.detached(priority: .utility) { [weak self] in
            guard let self else { return [] }
            return try self.scanFileSync(at: path)
        }.value
    }

    /// Scans every regular file in `path`, optionally recursing into subdirectories.
    ///
    /// Files that individually time out or are unreadable are skipped; the
    /// overall scan continues.
    func scanDirectory(at path: String, recursive: Bool) async throws -> [YARAMatch] {
        // Collect file paths synchronously on a detached thread to avoid
        // sending a non-Sendable NSDirectoryEnumerator across async boundaries.
        let filePaths: [String] = await Task.detached(priority: .utility) {
            self.collectRegularFiles(under: path, recursive: recursive)
        }.value
        var allMatches: [YARAMatch] = []
        for filePath in filePaths {
            do {
                let matches = try await scanFile(at: filePath)
                allMatches.append(contentsOf: matches)
            } catch YARAError.scanTimeout(let p) {
                Self.log.warning("YARA scan timeout — skipping \(p, privacy: .private)")
            } catch YARAError.fileNotReadable(let p) {
                Self.log.debug("YARA cannot read file (skipped): \(p, privacy: .private)")
            }
        }
        return allMatches
    }

    /// Synchronously enumerates `directory` and returns paths of all regular files.
    private func collectRegularFiles(under directory: String, recursive: Bool) -> [String] {
        let fm = FileManager.default
        let base = URL(fileURLWithPath: directory, isDirectory: true)
        let options: FileManager.DirectoryEnumerationOptions = recursive
            ? []
            : [.skipsSubdirectoryDescendants]
        guard let enumerator = fm.enumerator(
            at: base,
            includingPropertiesForKeys: [.isRegularFileKey],
            options: options
        ) else { return [] }
        var paths: [String] = []
        for case let url as URL in enumerator {
            guard (try? url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true
            else { continue }
            paths.append(url.path)
        }
        return paths
    }

    /// Recompiles the rule set from the rules directory and swaps it in.
    /// In-flight scans finish with the rule set they started with.
    ///
    /// - Throws: `YARAError` if recompilation fails; the previous rule set
    ///   stays active in that case.
    func reloadRules() throws {
        lock.lock()
        defer { lock.unlock() }
        current = try compileRulesLocked()
    }

    var allRuleFilesLoaded: Bool {
        lock.withLock { current?.allFilesLoaded == true }
    }

    var mailRulesReady: Bool {
        lock.withLock { current?.mailRulesReady == true }
    }

    // MARK: - Internal Helpers

    private func compiledRules() throws -> CompiledRules {
        lock.lock()
        defer { lock.unlock() }
        if let current { return current }
        let compiled = try compileRulesLocked()
        current = compiled
        return compiled
    }

    /// Compiles all rule files under `rulesDirectory`. Must be called with `lock` held.
    ///
    /// Each file is first validated in a throwaway compiler. libyara leaves a
    /// compiler unusable after any error, so adding an invalid file directly
    /// would silently drop every file that sorts after it.
    private func compileRulesLocked() throws -> CompiledRules {
        let fm = FileManager.default
        guard let enumerator = fm.enumerator(
            at: URL(fileURLWithPath: rulesDirectory),
            includingPropertiesForKeys: nil,
            options: [.skipsHiddenFiles]
        ) else {
            throw YARAError.noRulesCompiled
        }

        var yarFiles: [(path: String, namespace: String)] = []
        for case let url as URL in enumerator
            where url.pathExtension == "yar" || url.pathExtension == "yara" {
            // Enumeration can expand a macOS path alias. The traversal depth
            // still identifies the components relative to this rules directory.
            let namespace = url.pathComponents.suffix(enumerator.level).joined(separator: "/")
            yarFiles.append((url.path, namespace))
        }
        yarFiles.sort { $0.namespace < $1.namespace }

        Self.log.info("YARA: found \(yarFiles.count) rule file(s) in \(self.rulesDirectory, privacy: .private)")
        guard !yarFiles.isEmpty else {
            throw YARAError.noRulesCompiled
        }

        let compiler = try Self.makeCompiler()
        defer { yr_compiler_destroy(compiler) }

        var compiled = 0
        var sourceNamespaces = Set<String>()
        for (fullPath, namespace) in yarFiles {
            // A per-file namespace keeps identically named rules from
            // different sources from colliding.
            guard Self.validate(ruleFile: fullPath, namespace: namespace) else {
                Self.log.error("YARA rule file skipped (does not compile): \(fullPath, privacy: .public)")
                continue
            }
            guard let fp = fopen(fullPath, "r") else {
                Self.log.warning("Cannot open YARA rule file: \(fullPath, privacy: .private)")
                continue
            }
            // Only a bounded, digest-pinned snapshot can authorize additional
            // source reconsideration. Compile those exact bytes, rather than
            // trusting a filename or a second read that could have changed.
            let sourceSnapshot = KnownYARASourceEvidence.compilationSnapshot(fd: fileno(fp))
            let errCount: Int32
            if var sourceSnapshot {
                sourceSnapshot.append(0)
                errCount = sourceSnapshot.withUnsafeBytes { buffer in
                    yr_compiler_add_string(compiler, buffer.baseAddress!.assumingMemoryBound(to: CChar.self), namespace)
                }
            } else {
                errCount = yr_compiler_add_file(compiler, fp, namespace, fullPath)
            }
            fclose(fp)
            guard errCount == 0 else {
                // Validated files should never fail here; if one does, the
                // compiler is now unusable, so keep what compiled so far.
                Self.log.error("YARA rule file failed after validation: \(fullPath, privacy: .public)")
                break
            }
            compiled += 1
            if sourceSnapshot != nil { sourceNamespaces.insert(namespace) }
        }

        guard compiled > 0 else {
            throw YARAError.noRulesCompiled
        }

        var rulesPtr: UnsafeMutablePointer<YR_RULES>?
        let getCode = yr_compiler_get_rules(compiler, &rulesPtr)
        guard getCode == ERROR_SUCCESS, let rules = rulesPtr else {
            throw YARAError.compilerCreationFailed(code: getCode)
        }
        Self.log.info("YARA: compiled \(compiled) of \(yarFiles.count) rule file(s)")
        return CompiledRules(pointer: rules, fileCount: compiled, allFilesLoaded: compiled == yarFiles.count, sourceNamespaces: sourceNamespaces)
    }

    private static func makeCompiler() throws -> UnsafeMutablePointer<YR_COMPILER> {
        var compilerPtr: UnsafeMutablePointer<YR_COMPILER>?
        let createCode = yr_compiler_create(&compilerPtr)
        guard createCode == ERROR_SUCCESS, let compiler = compilerPtr else {
            throw YARAError.compilerCreationFailed(code: createCode)
        }
        // SECURITY: Set an error callback so compilation errors are logged
        // rather than silently discarded.
        yr_compiler_set_callback(
            compiler,
            { errorLevel, fileName, lineNumber, _, message, _ in
                let msg = message.map { String(cString: $0) } ?? "<nil>"
                let file = fileName.map { String(cString: $0) } ?? "<unknown>"
                let logger = Logger(subsystem: "com.ehsanazish.nick", category: "YARACompiler")
                if errorLevel == YARA_ERROR_LEVEL_ERROR {
                    logger.error("YARA compile error in \(file, privacy: .public):\(lineNumber): \(msg, privacy: .public)")
                } else {
                    logger.warning("YARA compile warning in \(file, privacy: .public):\(lineNumber): \(msg, privacy: .public)")
                }
            },
            nil
        )
        return compiler
    }

    /// Compiles one file in isolation. Returns `false` on any error.
    private static func validate(ruleFile path: String, namespace: String) -> Bool {
        guard let compiler = try? makeCompiler() else { return false }
        defer { yr_compiler_destroy(compiler) }
        guard let fp = fopen(path, "r") else { return false }
        defer { fclose(fp) }
        return yr_compiler_add_file(compiler, fp, namespace, path) == 0
    }

    // MARK: - Private Implementation

    /// Synchronous scan — runs on a detached task thread or a dispatch queue.
    private func scanFileSync(at path: String) throws -> [YARAMatch] {
        let fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK)
        guard fd >= 0 else { throw YARAError.fileNotReadable(path: path) }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close() }
        return try scanOpenedFile(handle, reportingPath: path)
    }

    // Shared across engine instances, including memory and descriptor scans.
    private static let sourceReconsiderationSlot = DispatchSemaphore(value: 1)

    /// Retain the opened object. Only affected raw findings receive a bounded
    /// source snapshot; changes, contention and exhausted budgets fail closed.
    func scanOpenedFile(_ handle: FileHandle, reportingPath path: String, requiresCompleteRuleSet: Bool = false) throws -> [YARAMatch] {
        var status = stat()
        let fd = handle.fileDescriptor
        guard fstat(fd, &status) == 0, (status.st_mode & S_IFMT) == S_IFREG else {
            throw YARAError.fileNotReadable(path: path)
        }
        let rules = try compiledRules()
        guard !requiresCompleteRuleSet || rules.allFilesLoaded else { throw YARAError.noRulesCompiled }
        let holder = ScanResultsHolder(filePath: path)
        let rawPtr = Unmanaged.passRetained(holder).toOpaque()
        defer { Unmanaged<ScanResultsHolder>.fromOpaque(rawPtr).release() }
        scanSlots.wait()
        defer { scanSlots.signal() }

        let started = ProcessInfo.processInfo.systemUptime
        let code = yr_rules_scan_fd(rules.pointer, fd, Self.scanFlags, yaraMatchCallback,
                                    rawPtr, Self.perFileScanTimeoutSeconds)
        if code == ERROR_COULD_NOT_OPEN_FILE || code == ERROR_COULD_NOT_MAP_FILE || code == ERROR_COULD_NOT_READ_FILE {
            throw YARAError.fileNotReadable(path: path)
        }
        let rawMatches = try Self.result(for: code, path: path, holder: holder)
        // Ordinary files never allocate a snapshot. Reconsideration is optional,
        // non-blocking, and globally limited to one pair of bounded buffers.
        guard rawMatches.contains(where: { Self.isSourceReconsiderable($0, rules: rules) }),
              status.st_size >= KnownYARASourceEvidence.sourceLength,
              status.st_size <= KnownYARASourceEvidence.maximumBytes,
              Self.sourceReconsiderationSlot.wait(timeout: .now()) == .success else { return rawMatches }
        defer { Self.sourceReconsiderationSlot.signal() }
        guard ProcessInfo.processInfo.systemUptime - started < Double(Self.perFileScanTimeoutSeconds - 1),
              (try? handle.seek(toOffset: 0)) != nil,
              let bytes = try? handle.read(upToCount: Int(status.st_size) + 1),
              bytes.count == status.st_size,
              Self.fileUnchanged(fd, since: status) else { return rawMatches }
        let corrected = recheckKnownRuleSource(rawMatches, data: bytes, rules: rules,
                                               path: path, started: started, slotHeld: true)
        return Self.fileUnchanged(fd, since: status) ? corrected : rawMatches
    }

    private static func fileUnchanged(_ fd: Int32, since original: stat) -> Bool {
        var current = stat()
        guard fstat(fd, &current) == 0 else { return false }
        return current.st_dev == original.st_dev && current.st_ino == original.st_ino
            && current.st_size == original.st_size
            && current.st_mtimespec.tv_sec == original.st_mtimespec.tv_sec
            && current.st_mtimespec.tv_nsec == original.st_mtimespec.tv_nsec
            && current.st_ctimespec.tv_sec == original.st_ctimespec.tv_sec
            && current.st_ctimespec.tv_nsec == original.st_ctimespec.tv_nsec
    }

    private func scanMemory(_ data: Data, rules: UnsafeMutablePointer<YR_RULES>, path: String,
                            timeout: Int32, holder: ScanResultsHolder, rawPtr: UnsafeMutableRawPointer) throws -> [YARAMatch] {
        let code = data.withUnsafeBytes { buffer -> Int32 in
            guard let base = buffer.bindMemory(to: UInt8.self).baseAddress else { return ERROR_SUCCESS }
            return yr_rules_scan_mem(rules, base, buffer.count, Self.scanFlags,
                                     yaraMatchCallback, rawPtr, timeout)
        }
        return try Self.result(for: code, path: path, holder: holder)
    }

    /// Reconsider only digest-proven compiled rules and the scoped legacy
    /// corrections. Independent signatures survive source masking. No archive
    /// is extracted and no path, extension, signer or outer-file hash is trusted.
    private func recheckKnownRuleSource(_ matches: [YARAMatch], data: Data,
                                       rules: CompiledRules, path: String,
                                       started: TimeInterval, slotHeld: Bool = false) -> [YARAMatch] {
        if !slotHeld {
            guard Self.sourceReconsiderationSlot.wait(timeout: .now()) == .success else { return matches }
        }
        defer { if !slotHeld { Self.sourceReconsiderationSlot.signal() } }
        guard matches.contains(where: { Self.isSourceReconsiderable($0, rules: rules) }),
              ProcessInfo.processInfo.systemUptime - started < Double(Self.perFileScanTimeoutSeconds - 1),
              let masked = KnownYARASourceEvidence.maskedCopy(data) else { return matches }
        let remaining = Int32(Double(Self.perFileScanTimeoutSeconds) - (ProcessInfo.processInfo.systemUptime - started))
        guard remaining >= 1 else { return matches }
        let holder = ScanResultsHolder(filePath: path)
        let rawPtr = Unmanaged.passRetained(holder).toOpaque()
        defer { Unmanaged<ScanResultsHolder>.fromOpaque(rawPtr).release() }
        guard let rechecked = try? scanMemory(masked, rules: rules.pointer, path: path, timeout: remaining,
                                             holder: holder, rawPtr: rawPtr) else { return matches }
        func sameRule(_ lhs: YARAMatch, _ rhs: YARAMatch) -> Bool {
            lhs.ruleName == rhs.ruleName && lhs.ruleNamespace == rhs.ruleNamespace
        }
        var corrected = matches.filter { match in
            !Self.isSourceReconsiderable(match, rules: rules) || rechecked.contains { sameRule($0, match) }
        }
        // Removing source-only negative markers can reveal a real payload.
        // Surface those findings only from digest-verified compiled source (or
        // the existing canonical Keydnap rule). An unrelated rule matching the
        // synthetic zero fill must never acquire invented evidence.
        for match in rechecked where (KnownYARASourceEvidence.isRevealedPackedPayload(match)
            || rules.sourceNamespaces.contains(match.ruleNamespace ?? ""))
            && !corrected.contains(where: { sameRule($0, match) }) {
            corrected.append(match)
        }
        return corrected
    }

    private static func isSourceReconsiderable(_ match: YARAMatch, rules: CompiledRules) -> Bool {
        KnownYARASourceEvidence.isAffected(match)
            || rules.sourceNamespaces.contains(match.ruleNamespace ?? "")
    }

    private static func result(for scanCode: Int32, path: String, holder: ScanResultsHolder) throws -> [YARAMatch] {
        if scanCode == ERROR_SUCCESS {
            return holder.matches
        } else if scanCode == ERROR_SCAN_TIMEOUT {
            throw YARAError.scanTimeout(path: path)
        } else {
            throw YARAError.scanFailed(path: path, code: scanCode)
        }
    }
}

// MARK: - ScanResultsHolder

/// Reference-type container passed as `user_data` through the libyara C callback.
///
/// Using a class (not a struct) guarantees a stable heap address that can be
/// safely cast to/from `UnsafeMutableRawPointer`.
private final class ScanResultsHolder {
    var matches: [YARAMatch] = []
    let filePath: String

    init(filePath: String) {
        self.filePath = filePath
    }
}

// MARK: - C Callback

/// Non-capturing `@convention(c)` callback passed to `yr_rules_scan_file`.
///
/// `@convention(c)` closures cannot capture Swift values; all state is
/// transmitted through `user_data`, which points to a `ScanResultsHolder`.
///
/// - Note: Called on whatever thread libyara uses internally; the holder is
///         not accessed concurrently so no additional locking is needed here.
private let yaraMatchCallback: YR_CALLBACK_FUNC = { _, message, messageData, userData in
    // Only act on rule-matching messages.
    guard Int(message) == CALLBACK_MSG_RULE_MATCHING else {
        return Int32(CALLBACK_CONTINUE)
    }
    guard let rawUser = userData, let rawRule = messageData else {
        return Int32(CALLBACK_CONTINUE)
    }

    let holder = Unmanaged<ScanResultsHolder>.fromOpaque(rawUser).takeUnretainedValue()
    let rulePtr = rawRule.assumingMemoryBound(to: YR_RULE.self)

    // Rule identifier (name)
    let ruleName: String
    if let identPtr = nick_rule_identifier(rulePtr) {
        ruleName = String(cString: identPtr)
    } else {
        ruleName = "<unknown>"
    }

    // Tags — stored as sequential null-terminated strings, terminated by \0\0.
    var tags: [String] = []
    if var tagPtr = nick_rule_first_tag(rulePtr) {
        while tagPtr.pointee != 0 {
            tags.append(String(cString: tagPtr))
            tagPtr = tagPtr.advanced(by: Int(strlen(tagPtr)) + 1)
        }
    }

    // Metadata — walk the linked list of YR_META entries.
    var metadata: [String: String] = [:]
    if var metaPtr = nick_rule_first_meta(rulePtr) {
        while true {
            if let keyPtr = nick_meta_identifier(metaPtr) {
                let key = String(cString: keyPtr)
                let metaType = nick_meta_type(metaPtr)
                if metaType == META_TYPE_STRING {
                    if let valPtr = nick_meta_string_value(metaPtr) {
                        metadata[key] = String(cString: valPtr)
                    }
                } else if metaType == META_TYPE_INTEGER || metaType == META_TYPE_BOOLEAN {
                    metadata[key] = "\(nick_meta_integer_value(metaPtr))"
                }
            }
            if nick_meta_is_last(metaPtr) != 0 { break }
            metaPtr = metaPtr.advanced(by: 1)
        }
    }

    let match = YARAMatch(
        ruleName: ruleName,
        tags: tags,
        filePath: holder.filePath,
        metadata: metadata,
        ruleNamespace: nick_rule_namespace(rulePtr).map { String(cString: $0) }
    )
    holder.matches.append(match)

    return Int32(CALLBACK_CONTINUE)
}


/// Content provenance for eight reviewed rule sources, not a file
/// allowlist. The source's bytes alone have no executed harvesting behavior.
/// Removing only this verified span lets a separate payload in the same buffer
/// keep matching. Modified/unknown source and exhausted bounds retain findings.
enum KnownYARASourceEvidence {
    // At most 128 MiB of source-reconsideration buffers per process, shared
    // across all engines; contention retains the raw finding instead of waiting.
    static let maximumBytes = 64 * 1_024 * 1_024
    static let maximumCandidates = 64
    static let maximumCopies = 8

    private struct Source: Sendable {
        let length: Int
        let digest: String
        let marker: Data
    }

    // Exact, reviewed source sections, not outer files or archive identities.
    // Source changes deliberately fail closed until reviewed and repinned.
    private static let sources = [
        Source(length: 4_390,
               digest: "b9580fa55be3fc7c6054bf0f49466a5b24fd22f65730ac605e4b6e29568cfeb5",
               marker: Data("// Nick YARA Rules — macOS credential-access behaviour".utf8)),
        Source(length: 3_524,
               digest: "0cfadb49a24ec99b60ab6c1928b208becc73792c301f4ca7953f9484cff5b0b2",
               marker: Data("// Nick bundled family signatures — https://github.com/eset/malware-ioc".utf8)),
        Source(length: 2301,
               digest: "6f98d7bf343447bd31cb1f8cbf1db4a869f7ffc17f4e6520b1261046f5511297",
               marker: Data("// Nick YARA Rules — macOS adware behaviour".utf8)),
        Source(length: 2379,
               digest: "f443c1442ac6f80f90b3c0d2b1fb6ffeefea882fd8f37ebdc53a110e2e1ee897",
               marker: Data("// Nick YARA Rules — macOS backdoor and persistence behaviour".utf8)),
        Source(length: 2422,
               digest: "a2aaede24f9110253e248e9ec0dea76ad5f3df1cff74adb0c08f52a610f85603",
               marker: Data("// Nick YARA Rules — macOS ransomware behaviour".utf8)),
        Source(length: 35288,
               digest: "36f382d852a1b251a1cea99dc98a617b266909a36f8ac8dc363a17a8a456b891",
               marker: Data("// Nick bundled family signatures — https://github.com/Neo23x0/signature-base".utf8)),
        Source(length: 22371,
               digest: "cce269b17f068e95165d2e8b78a5b94f486d8182bc6ec7f93c58ba9b446426d5",
               marker: Data("// Nick bundled family signatures — https://github.com/SEKOIA-IO/Community".utf8)),
        Source(length: 19147,
               digest: "56ccfe47e5f7fd312a1a5f3511849e6c0870202eca2822f5cd32da30163e70c4",
               marker: Data("// Nick bundled family signatures — https://github.com/volexity/threat-intel".utf8)),
    ]
    fileprivate static let sourceLength = sources.map(\.length).min()!

    /// Compile-time only: no event-path filesystem work. A short read or any
    /// change to the reviewed bytes grants no additional rule eligibility.
    static func compilationSnapshot(fd: Int32) -> Data? {
        var status = stat()
        guard fstat(fd, &status) == 0,
              sources.contains(where: { $0.length == status.st_size }) else { return nil }
        var bytes = Data(count: Int(status.st_size))
        let count = bytes.withUnsafeMutableBytes { buffer in
            pread(fd, buffer.baseAddress, buffer.count, 0)
        }
        guard count == bytes.count else { return nil }
        let digest = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
        return sources.contains { $0.length == bytes.count && $0.digest == digest } ? bytes : nil
    }

    static func isAffected(_ match: YARAMatch) -> Bool {
        let ruleClass = YARAVerdictPolicy.ruleClass(ruleName: match.ruleName, metadata: match.metadata)
        if match.ruleName == "macos_stealer_credential_harvest" {
            return ruleClass == .behavior
        }
        return ruleClass == .signature &&
            (match.ruleName == "ESET_Keydnap_Downloader" || match.ruleName == "ESET_Keydnap_Backdoor")
    }

    static func isRevealedPackedPayload(_ match: YARAMatch) -> Bool {
        match.ruleName == "ESET_Keydnap_Backdoor_Packer"
            && YARAVerdictPolicy.ruleClass(ruleName: match.ruleName, metadata: match.metadata) == .signature
            && match.metadata["logic_hash"] == "b1740bf38376be81d3b42306c2ce81f578c0b5c9db804f063836bf98f57ed147"
    }

    static func maskedCopy(_ data: Data) -> Data? {
        guard data.count <= maximumBytes, data.count >= sourceLength else { return nil }
        var candidates = 0
        var ranges: [Range<Data.Index>] = []
        for source in sources {
            var cursor = data.startIndex
            while cursor < data.endIndex,
                  let found = data.range(of: source.marker, in: cursor..<data.endIndex) {
                candidates += 1
                guard candidates <= maximumCandidates else { return nil }
                cursor = found.upperBound
                guard data.endIndex - found.lowerBound >= source.length else { continue }
                let range = found.lowerBound..<(found.lowerBound + source.length)
                let digest = SHA256.hash(data: data[range]).map { String(format: "%02x", $0) }.joined()
                if digest == source.digest {
                    guard ranges.count < maximumCopies else { return nil }
                    ranges.append(range)
                    cursor = range.upperBound
                }
            }
        }
        guard !ranges.isEmpty else { return nil }
        var copy = data
        for range in ranges { copy.resetBytes(in: range) }
        return copy
    }
}
