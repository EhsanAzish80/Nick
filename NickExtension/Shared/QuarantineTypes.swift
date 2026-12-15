// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import CryptoKit
import Foundation

public enum QuarantineFailureReason: String, Codable, Sendable, Equatable {
    case readOnlyVolume
    case permissionDenied
    case fileGone
    case fileChanged
    case inUse
    case protectionDisconnected
    case other
}

public struct QuarantineFailure: Codable, Sendable, Equatable, Error {
    public let reason: QuarantineFailureReason
    public let errorDomain: String
    public let errorCode: Int
    public let volumeName: String?
    /// A bounded, user-facing explanation supplied by the protection service
    /// when no more specific structured failure reason applies.
    public let message: String?

    public init(
        reason: QuarantineFailureReason,
        errorDomain: String,
        errorCode: Int,
        volumeName: String? = nil,
        message: String? = nil
    ) {
        self.reason = reason
        self.errorDomain = errorDomain
        self.errorCode = errorCode
        self.volumeName = volumeName
        self.message = message
    }

    public var statusLine: String {
        if let message, !message.isEmpty { return message }
        return switch reason {
        case .readOnlyVolume: "Quarantine failed — the file is on a read-only disk image"
        case .permissionDenied: "Quarantine failed — macOS denied permission to move the file"
        case .fileGone: "The file is no longer present"
        case .fileChanged: "Quarantine failed — the file changed after Nick reviewed it"
        case .inUse: "Quarantine failed — the file is currently in use"
        case .protectionDisconnected: "Real-Time Protection is not connected"
        case .other: "Quarantine failed — error \(errorDomain) \(errorCode)"
        }
    }

    public var guidance: String {
        switch reason {
        case .readOnlyVolume:
            "Eject the disk image and delete the .dmg file it came from; Nick cannot move files off a read-only volume."
        case .permissionDenied:
            "Leave the file unopened and review its permissions or System Integrity Protection status before retrying."
        case .fileGone:
            "No further quarantine action is needed because the file is no longer present."
        case .fileChanged:
            "Rescan the file before trying to quarantine it again."
        case .inUse:
            "Quit the app using the file, then retry quarantine."
        case .protectionDisconnected:
            "Open Settings and reconnect Real-Time Protection, then retry quarantine."
        case .other:
            "Leave the file unopened and retry quarantine. If it fails again, review the recorded error code."
        }
    }
}

// MARK: - File identity

/// The on-disk identity of file content at a specific point in time.
/// Paths are intentionally excluded because they can be reused after review.
struct FileIdentity: Hashable, Sendable {
    let device: Int64
    let inode: UInt64
    let size: Int64
    let modificationSeconds: Int
    let modificationNanoseconds: Int

    init(stat info: stat) {
        device = Int64(info.st_dev)
        inode = UInt64(info.st_ino)
        size = Int64(info.st_size)
        modificationSeconds = Int(info.st_mtimespec.tv_sec)
        modificationNanoseconds = Int(info.st_mtimespec.tv_nsec)
    }

    /// Identity of the file content reached by `path`; `nil` when it no longer
    /// exists. `stat` intentionally follows a final symlink so the identity
    /// matches the file reported by Endpoint Security authorization events.
    init?(path: String) {
        var info = stat()
        guard stat(path, &info) == 0 else { return nil }
        self.init(stat: info)
    }
}

/// A one-use approval for the exact file that the user reviewed.
struct OneTimeFileAllowance: Sendable {
    let identity: FileIdentity
    let sha256: String

    func permits(_ currentIdentity: FileIdentity, sha256 currentHash: String) -> Bool {
        identity == currentIdentity && sha256 == currentHash
    }
}

enum ReviewedFileAllowancePolicy {
    static func permits(
        reviewed: FileIdentity?,
        reviewedHash: String,
        current: FileIdentity,
        currentHash: String
    ) -> Bool {
        guard let reviewed, !reviewedHash.isEmpty, !currentHash.isEmpty else { return false }
        return reviewed == current && reviewedHash == currentHash
    }
}

enum QuarantineMovePolicy {
    static func matchesReviewedFile(
        reviewedIdentity: FileIdentity,
        reviewedHash: String,
        currentIdentity: FileIdentity,
        currentHash: String
    ) -> Bool {
        !reviewedHash.isEmpty
            && reviewedIdentity == currentIdentity
            && reviewedHash == currentHash
    }
}

enum FIMAcknowledgementPolicy {
    static func canAcknowledge(_ violation: IntegrityViolation, currentHash: String?) -> Bool {
        switch violation.violationType {
        case .deleted:
            return currentHash == nil
        case .created, .modified:
            return currentHash != nil && currentHash == violation.actualHash
        }
    }
}

enum EndpointSecurityPath {
    /// Resolves the path exactly as the kernel does without collapsing the
    /// canonical `/private/tmp` and `/private/var` spellings used by Endpoint
    /// Security into their user-facing aliases.
    static func canonical(_ path: String) -> String? {
        guard let resolved = realpath(path, nil) else { return nil }
        defer { free(resolved) }
        return String(cString: resolved)
    }
}

enum FileIntegrityPathPolicy {
    static func isMonitored(
        _ path: String,
        configuredPaths: [String],
        directoryPaths: Set<String>
    ) -> Bool {
        configuredPaths.contains { configuredPath in
            if directoryPaths.contains(configuredPath) {
                return path == configuredPath || path.hasPrefix(configuredPath + "/")
            }
            return path == configuredPath
        }
    }
}

// MARK: - QuarantineRecord

/// A file that has been moved to the quarantine vault.
/// Serialised as JSON and passed over XPC.
public struct QuarantineRecord: Codable, Sendable, Identifiable {
    public let id: UUID
    public let originalPath: String
    public let quarantinedPath: String
    public let hash: String
    public let threatName: String
    public let severity: String
    public let quarantinedAt: Date
    public let processPath: String
    public let pid: Int32
    /// Ownership and mode captured before Nick moves the file into its vault.
    /// These are optional so records written by earlier releases remain decodable.
    public let originalOwnerID: UInt32?
    public let originalGroupID: UInt32?
    public let originalPermissions: UInt16?
    /// True when quarantine moved the reviewed file into the vault but a later
    /// vault step failed after another file occupied the original path.
    public let isIncomplete: Bool

    public init(
        id: UUID,
        originalPath: String,
        quarantinedPath: String,
        hash: String,
        threatName: String,
        severity: String,
        quarantinedAt: Date,
        processPath: String,
        pid: Int32,
        originalOwnerID: UInt32? = nil,
        originalGroupID: UInt32? = nil,
        originalPermissions: UInt16? = nil,
        isIncomplete: Bool = false
    ) {
        self.id = id
        self.originalPath = originalPath
        self.quarantinedPath = quarantinedPath
        self.hash = hash
        self.threatName = threatName
        self.severity = severity
        self.quarantinedAt = quarantinedAt
        self.processPath = processPath
        self.pid = pid
        self.originalOwnerID = originalOwnerID
        self.originalGroupID = originalGroupID
        self.originalPermissions = originalPermissions
        self.isIncomplete = isIncomplete
    }

    /// The SQLite timestamp is stored at whole-second precision; the sidecar retains subsecond time.
    func describesSameItem(as other: Self) -> Bool {
        id == other.id && originalPath == other.originalPath && quarantinedPath == other.quarantinedPath
            && hash == other.hash && threatName == other.threatName && severity == other.severity
            && floor(quarantinedAt.timeIntervalSince1970) == floor(other.quarantinedAt.timeIntervalSince1970)
            && processPath == other.processPath && pid == other.pid && originalOwnerID == other.originalOwnerID
            && originalGroupID == other.originalGroupID && originalPermissions == other.originalPermissions
    }

    func markingIncomplete() -> Self {
        Self(id: id, originalPath: originalPath, quarantinedPath: quarantinedPath, hash: hash,
             threatName: threatName, severity: severity, quarantinedAt: quarantinedAt,
             processPath: processPath, pid: pid, originalOwnerID: originalOwnerID,
             originalGroupID: originalGroupID, originalPermissions: originalPermissions, isIncomplete: true)
    }

    private enum CodingKeys: String, CodingKey {
        case id, originalPath, quarantinedPath, hash, threatName, severity
        case quarantinedAt, processPath, pid, originalOwnerID, originalGroupID
        case originalPermissions, isIncomplete
    }

    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        id = try values.decode(UUID.self, forKey: .id)
        originalPath = try values.decode(String.self, forKey: .originalPath)
        quarantinedPath = try values.decode(String.self, forKey: .quarantinedPath)
        hash = try values.decode(String.self, forKey: .hash)
        threatName = try values.decode(String.self, forKey: .threatName)
        severity = try values.decode(String.self, forKey: .severity)
        quarantinedAt = try values.decode(Date.self, forKey: .quarantinedAt)
        processPath = try values.decode(String.self, forKey: .processPath)
        pid = try values.decode(Int32.self, forKey: .pid)
        originalOwnerID = try values.decodeIfPresent(UInt32.self, forKey: .originalOwnerID)
        originalGroupID = try values.decodeIfPresent(UInt32.self, forKey: .originalGroupID)
        originalPermissions = try values.decodeIfPresent(UInt16.self, forKey: .originalPermissions)
        isIncomplete = try values.decodeIfPresent(Bool.self, forKey: .isIncomplete) ?? false
    }
}

enum QuarantineRestorePolicy {
    static func canonicalPathForLegacyRecord(_ path: String) -> String {
        let standardized = URL(fileURLWithPath: path).standardizedFileURL.path
        for (alias, canonical) in [
            ("/tmp", "/private/tmp"),
            ("/var", "/private/var"),
            ("/etc", "/private/etc")
        ] where standardized == alias || standardized.hasPrefix(alias + "/") {
            return canonical + String(standardized.dropFirst(alias.count))
        }
        return standardized
    }

    static func restoredPermissions(_ storedPermissions: UInt16?) -> UInt16 {
        (storedPermissions ?? 0o600) & 0o1777
    }
}

// MARK: - RemediationReport

/// Summary of every action taken in response to a detected threat.
/// Serialised as JSON and passed over XPC.
public struct RemediationReport: Codable, Sendable {
    public struct WriterContainment: Codable, Sendable {
        public let eventID: UUID
        public let pid: Int32
        public let response: String
    }

    public let timestamp: Date
    public let threatPath: String
    public let threatName: String
    /// Present only when a file was successfully quarantined.
    public let quarantineRecord: QuarantineRecord?
    public let actions: [RemediationAction]
    public var writer: WriterContainment? = nil
    public var sourceEventID: UUID? = nil
    public var sourceSHA256: String? = nil

    /// Persist the behavioral finding before acting. The only containment
    /// capability supplied to this path accepts the identity of the writer.
    static func respondToBehavior(
        _ event: ESEvent, expectedWriter: ProcessInstanceIdentity?, requested: Bool,
        recordDetection: (ESEvent) -> Void, blockingEnabled: () -> Bool,
        signalWriter: (Int32, ProcessInstanceIdentity?) -> RansomwareTerminationPolicy.WriterResponse
    ) -> (response: RansomwareTerminationPolicy.WriterResponse, report: Self?) {
        recordDetection(event)
        guard requested else { return (.observed, nil) }
        let response = blockingEnabled() ? signalWriter(event.pid, expectedWriter) : .observed
        let actions: [RemediationAction] = response == .observed ? [] : [
            .init(type: .killProcess, target: "PID \(event.pid)", success: response == .signalSent, detail: response.detail)
        ]
        let report = Self(
            timestamp: Date(), threatPath: event.processPath, threatName: "Ransomware response",
            quarantineRecord: nil, actions: actions,
            writer: WriterContainment(eventID: event.id, pid: event.pid, response: response.code)
        )
        return (response, report)
    }
}

// MARK: - RemediationAction

/// A single step performed by the remediation engine.
public struct RemediationAction: Codable, Sendable {

    public enum ActionType: String, Codable, Sendable {
        case quarantineFile
        case killProcess
        case removeLaunchItem
        case removeCronJob
        case removeLoginItem
    }

    public let type: ActionType
    public let target: String
    public let success: Bool
    public let detail: String
    public let quarantineFailure: QuarantineFailure?

    public init(
        type: ActionType,
        target: String,
        success: Bool,
        detail: String,
        quarantineFailure: QuarantineFailure? = nil
    ) {
        self.type = type
        self.target = target
        self.success = success
        self.detail = detail
        self.quarantineFailure = quarantineFailure
    }
}

// MARK: - IntegrityViolation

/// A File Integrity Monitor event: a monitored path was created, modified, or deleted.
/// Serialised as JSON and passed over XPC.
public struct IntegrityViolation: Codable, Sendable, Identifiable, Equatable {

    public enum ViolationType: String, Codable, Sendable {
        case modified   // hash changed from baseline
        case created    // new file in monitored directory
        case deleted    // baselined file no longer exists
    }

    public let id: UUID
    public let path: String
    public let violationType: ViolationType
    public let expectedHash: String?
    public let actualHash: String?
    public let timestamp: Date
    public let metadata: [String: String]?
    public let originalDuplicateID: UUID?

    public init(
        id: UUID = UUID(),
        path: String,
        violationType: ViolationType,
        expectedHash: String?,
        actualHash: String?,
        timestamp: Date,
        metadata: [String: String]? = nil,
        originalDuplicateID: UUID? = nil
    ) {
        self.id = id
        self.path = path
        self.violationType = violationType
        self.expectedHash = expectedHash
        self.actualHash = actualHash
        self.timestamp = timestamp
        self.metadata = metadata
        self.originalDuplicateID = originalDuplicateID
    }
}

extension IntegrityViolation {
    /// Preserve every row. An old, ambiguous ID can never acknowledge either
    /// row. The replacement IDs stay stable across restarts before the next save.
    static func indexPending(_ records: [Self]) -> [UUID: Self] {
        var reserved = Set<UUID>()
        var duplicates = Set<UUID>()
        for record in records where !reserved.insert(record.id).inserted {
            duplicates.insert(record.id)
        }
        var result: [UUID: Self] = [:]
        for (offset, record) in records.enumerated() {
            guard duplicates.contains(record.id) else {
                result[record.id] = record
                continue
            }
            var attempt = 0
            var recoveredID: UUID
            repeat {
                let seed = "nick.fim.duplicate.v1|\(record.id.uuidString)|\(offset)|\(attempt)"
                var bytes = Array(SHA256.hash(data: Data(seed.utf8)).prefix(16))
                bytes[6] = (bytes[6] & 0x0f) | 0x80 // application-defined UUID (v8)
                bytes[8] = (bytes[8] & 0x3f) | 0x80
                recoveredID = bytes.withUnsafeBytes { UUID(uuid: $0.loadUnaligned(as: uuid_t.self)) }
                attempt += 1
            } while !reserved.insert(recoveredID).inserted
            result[recoveredID] = Self(
                id: recoveredID, path: record.path, violationType: record.violationType,
                expectedHash: record.expectedHash, actualHash: record.actualHash,
                timestamp: record.timestamp, metadata: record.metadata,
                originalDuplicateID: record.originalDuplicateID ?? record.id
            )
        }
        return result
    }
}

/// Stable evidence attached when an unacknowledged creation disappears before
/// it can become part of the authenticated FIM baseline.
public enum FileIntegrityDeletionEvidence {
    public static func violation(
        path: String,
        baselineHash: String?,
        pendingViolations: [IntegrityViolation],
        removedAt: Date
    ) -> IntegrityViolation? {
        if let baselineHash {
            return IntegrityViolation(
                path: path,
                violationType: .deleted,
                expectedHash: baselineHash,
                actualHash: nil,
                timestamp: removedAt
            )
        }
        guard let created = pendingViolations
            .filter({ $0.path == path && $0.violationType == .created })
            .max(by: { $0.timestamp < $1.timestamp })
        else { return nil }
        return IntegrityViolation(
            path: path,
            violationType: .deleted,
            expectedHash: created.actualHash,
            actualHash: nil,
            timestamp: removedAt,
            metadata: metadata(createdAt: created.timestamp, removedAt: removedAt)
        )
    }

    private static func metadata(createdAt: Date, removedAt: Date) -> [String: String] {
        let formatter = ISO8601DateFormatter()
        let created = formatter.string(from: createdAt)
        let removed = formatter.string(from: removedAt)
        return [
            "createdAt": created,
            "removedAt": removed,
            "evidence": "created at \(created) and removed at \(removed) without review",
        ]
    }
}

/// A transient receipt, never a replacement for original incident evidence.
public struct LegacyReassessmentReceipt: Codable, Sendable {
    public let path: String
    public let threatName: String
    public let remediationTimestamp: Date
    public let sha256: String
    public let remediationFindingID: UUID
    public let detectionFindingID: UUID
    public let sourceEventID: UUID

    static func validDigest(_ value: String) -> Bool {
        value.count == 64 && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    /// Requires an exact retained failure and one immediately preceding detector
    /// event. All matching retained digests must agree, including later events.
    /// Acknowledgements are not replayed or removed: this is evidence lookup only.
    static func recover(journal: Data, path: String, threatName: String, timestamp: Date) -> Self? {
        guard journal.count <= 8 * 1024 * 1024, journal.last == 10,
              let text = String(data: journal, encoding: .utf8) else { return nil }
        struct Ack: Decodable { let acknowledgedFindingIDs: [UUID] }
        var failureIDs = Set<UUID>()
        var candidates: [(UUID, ESEvent)] = []
        var hashes = Set<String>()
        let decoder = JSONDecoder()
        for line in text.split(separator: "\n", omittingEmptySubsequences: false).dropLast() {
            guard !line.isEmpty, line.utf8.count <= 1024 * 1024 else { return nil }
            let bytes = Data(line.utf8)
            if (try? decoder.decode(Ack.self, from: bytes)) != nil { continue }
            guard let finding = try? decoder.decode(PersistedExtensionFinding.self, from: bytes) else { return nil }
            if finding.kind == .remediation {
                guard let report = try? decoder.decode(RemediationReport.self, from: finding.payload) else { return nil }
                if report.threatPath == path && report.threatName == threatName && report.timestamp == timestamp,
                   report.quarantineRecord == nil,
                   report.actions.contains(where: { $0.type == .quarantineFile && !$0.success }) {
                    failureIDs.insert(finding.id)
                }
            } else if finding.kind == .threat || finding.kind == .endpointEvent {
                guard let event = try? decoder.decode(ESEvent.self, from: finding.payload) else { return nil }
                guard event.filePath == path, event.threatName == threatName else { continue }
                guard let hash = event.sha256?.lowercased(), validDigest(hash) else { return nil }
                hashes.insert(hash)
                let age = timestamp.timeIntervalSince(event.timestamp)
                if finding.kind == .threat && age >= 0 && age <= 1 {
                    if !candidates.contains(where: { $0.0 == finding.id && $0.1.id == event.id }) {
                        candidates.append((finding.id, event))
                    }
                }
            }
        }
        guard failureIDs.count == 1, let failureID = failureIDs.first,
              hashes.count == 1, let hash = hashes.first, candidates.count == 1,
              let candidate = candidates.first else { return nil }
        return Self(path: path, threatName: threatName, remediationTimestamp: timestamp,
                    sha256: hash, remediationFindingID: failureID,
                    detectionFindingID: candidate.0, sourceEventID: candidate.1.id)
    }
}

/// Read-only preview created by the privileged monitor, bound to an exact set
/// of pending records and the current state shown in the review sheet.
public struct FIMReviewPreview: Codable, Sendable, Identifiable {
    public struct FileState: Codable, Sendable {
        public let path: String
        /// nil means confirmed absent, never unreadable.
        public let sha256: String?
    }
    public let id: UUID
    public let preparedAt: Date
    public let violations: [IntegrityViolation]
    public let states: [FileState]
}
