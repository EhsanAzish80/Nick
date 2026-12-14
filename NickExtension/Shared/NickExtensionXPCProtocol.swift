// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Foundation
import Compression

enum StorageOperationKind: String, Codable, Sendable {
    case sizeScan
    case trashCleanup
    /// A user-clicked Smart Scan, Deep Scan, or Scan a File operation.
    /// This is deliberately distinct from Storage metadata reads because a
    /// security scan may inspect a selected credential-store file. Approval
    /// remains bound to the authenticated Nick process instance and roots.
    case readOnlySecurityScan
}

struct StorageOperationRequest: Codable, Sendable {
    let operationID: UUID
    let kind: StorageOperationKind
    let actorPID: Int32
    let actorPIDVersion: Int32
    let scopedPaths: [String]
    let expiresAt: Date
}

/// Root-side, short-lived approval for one user-clicked Storage operation.
/// This is deliberately process-instance, event-kind and resolved-path bound;
/// it is not a self-trust or signing exemption.
final class StorageOperationRegistry: @unchecked Sendable {
    enum Event: Sendable {
        case metadataRead(path: String)
        case trashRename(source: String, destination: String)
    }

    private struct ActiveOperation {
        let request: StorageOperationRequest
        let scopes: [String]
    }

    private let lock = NSLock()
    private var active: ActiveOperation?
    private var usedIDs: Set<UUID> = []
    private let now: @Sendable () -> Date

    init(now: @escaping @Sendable () -> Date = Date.init) {
        self.now = now
    }

    func register(
        _ request: StorageOperationRequest,
        authenticatedPID: Int32,
        authenticatedPIDVersion: Int32
    ) -> Bool {
        let current = now()
        guard request.actorPID == authenticatedPID,
              request.actorPIDVersion == authenticatedPIDVersion,
              request.actorPIDVersion > 0,
              request.expiresAt > current,
              request.expiresAt.timeIntervalSince(current) <= 600,
              request.scopedPaths.isEmpty == false,
              request.scopedPaths.count <= 256
        else { return false }

        let scopes = request.scopedPaths.compactMap(Self.resolvedPath)
        guard scopes.count == request.scopedPaths.count else { return false }
        if request.kind != .readOnlySecurityScan,
           scopes.contains(where: Self.isNeverSuppressPath) {
            return false
        }

        return lock.withLock {
            guard active == nil, usedIDs.insert(request.operationID).inserted else { return false }
            active = ActiveOperation(request: request, scopes: scopes)
            return true
        }
    }

    func complete(operationID: UUID) -> StorageOperationRequest? {
        lock.withLock {
            guard let request = active?.request, request.operationID == operationID else { return nil }
            active = nil
            return request
        }
    }

    func cancelForDisconnectedProcess(pid: Int32) {
        lock.withLock {
            if active?.request.actorPID == pid { active = nil }
        }
    }

    /// ES supplies the resolved vnode path; never resolve symlinks again while
    /// an authorization deadline is pending. Registration remains canonicalized.
    func permits(pid: Int32, pidVersion: Int32, event: Event, kernelResolvedPaths: Bool = false) -> Bool {
        lock.withLock {
            guard let active else { return false }
            guard active.request.expiresAt > now() else {
                self.active = nil
                return false
            }
            guard active.request.actorPID == pid,
                  active.request.actorPIDVersion == pidVersion else { return false }

            func resolve(_ path: String) -> String? {
                if kernelResolvedPaths {
                    guard path.hasPrefix("/"), path.utf8.count <= 4_096 else { return nil }
                    return ESCallbackPath.normalize(path)
                }
                return Self.resolvedPath(path)
            }
            switch (active.request.kind, event) {
            case (.sizeScan, .metadataRead(let path)):
                guard let resolved = resolve(path),
                      Self.isNeverSuppressPath(resolved) == false else { return false }
                return active.scopes.contains { Self.contains(resolved, scope: $0) }
            case (.readOnlySecurityScan, .metadataRead(let path)):
                // For this one exact Nick process instance, reading the
                // explicitly selected scan roots is the operation itself.
                // Other processes never reach this branch, so the hard
                // never-suppress policy continues to apply to them.
                guard let resolved = resolve(path) else { return false }
                return active.scopes.contains { Self.contains(resolved, scope: $0) }
            case (.trashCleanup, .trashRename(let source, let destination)):
                guard let resolvedSource = resolve(source),
                      let resolvedDestination = resolve(destination),
                      Self.isNeverSuppressPath(resolvedSource) == false,
                      Self.isNeverSuppressPath(resolvedDestination) == false,
                      Self.isUserTrashPath(resolvedDestination) else { return false }
                return active.scopes.contains { Self.contains(resolvedSource, scope: $0) }
            default:
                return false
            }
        }
    }

    private static func resolvedPath(_ path: String) -> String? {
        guard path.isEmpty == false, path.utf8.count <= 4_096, path.hasPrefix("/") else { return nil }
        return URL(fileURLWithPath: path).standardizedFileURL.resolvingSymlinksInPath().path
    }

    private static func contains(_ path: String, scope: String) -> Bool {
        path == scope || path.hasPrefix(scope + "/")
    }

    private static func isUserTrashPath(_ path: String) -> Bool {
        path.contains("/.Trash/") || path.contains("/.Trashes/")
    }

    private static func isNeverSuppressPath(_ path: String) -> Bool {
        let lower = path.lowercased()
        let forbidden = [
            "/library/keychains/", "/login.keychain", "/cookies", "/login data",
            "/logins.json", "/key4.db", "/wallet", "/.aws/", "/.config/gcloud/",
            "/.kube/", "/.docker/config.json", "/library/launchagents",
            "/library/launchdaemons", "/applications/nick.app",
            "/library/systemextensions/com.ehsanazish.nick.",
            "/library/application support/com.ehsanazish.nick/"
        ]
        return forbidden.contains { lower.contains($0) }
    }
}
import Security

enum ProtectionAuthorizationExternalFormVerifier {
    static func verify(_ data: Data?, rightName: String) -> Bool {
        guard let data, data.count == MemoryLayout<AuthorizationExternalForm>.size else {
            return false
        }
        var external = AuthorizationExternalForm()
        _ = withUnsafeMutableBytes(of: &external) { data.copyBytes(to: $0) }
        var authorization: AuthorizationRef?
        guard AuthorizationCreateFromExternalForm(&external, &authorization) == errAuthorizationSuccess,
              let authorization else { return false }
        defer { AuthorizationFree(authorization, []) }
        return rightName.withCString { name in
            var item = AuthorizationItem(name: name, valueLength: 0, value: nil, flags: 0)
            return withUnsafeMutablePointer(to: &item) { pointer in
                var rights = AuthorizationRights(count: 1, items: pointer)
                return AuthorizationCopyRights(
                    authorization,
                    &rights,
                    nil,
                    // Verification must never acquire a missing right. The app
                    // preauthorizes this right before exporting the form; the
                    // extension only confirms that grant is already present.
                    [],
                    nil
                ) == errAuthorizationSuccess
            }
        }
    }
}

enum PersistentTrustEligibilityPolicy {
    static let forbiddenSigningIDs: Set<String> = [
        "com.apple.bash", "com.apple.zsh", "com.apple.sh", "com.apple.osascript",
        "com.apple.curl", "com.apple.ssh", "com.apple.python3", "com.apple.ruby",
        "com.apple.tclsh", "com.apple.dt.xcode_select.tool-shim-public",
        "org.nodejs.node", "org.python.python"
    ]
    static let forbiddenSigningIDPrefixes = ["com.apple.perl"]
    static let forbiddenExecutableNames: Set<String> = [
        "bash", "zsh", "sh", "dash", "fish", "ksh", "csh", "python", "python3",
        "ruby", "perl", "osascript", "curl", "wget", "node", "deno", "bun",
        "env", "swift", "tclsh", "awk", "xargs", "find", "open", "launchctl",
        "xattr", "crontab", "mktemp", "php", "lua", "pwsh", "java"
    ]

    static func isEligible(name: String, path: String, signingID: String?) -> Bool {
        guard let signingID, !signingID.isEmpty else { return false }
        let normalizedID = signingID.lowercased()
        let executable = URL(fileURLWithPath: path).lastPathComponent.lowercased()
        let normalizedName = name.lowercased()
        return !forbiddenSigningIDs.contains(normalizedID)
            && !forbiddenSigningIDPrefixes.contains(where: { normalizedID.hasPrefix($0) })
            && !forbiddenExecutableNames.contains(executable)
            && !forbiddenExecutableNames.contains(normalizedName)
    }
}

/// Durable envelope for security findings produced by the system extension.
/// The payload remains the original JSON representation so older records can
/// be migrated without coupling the privileged store to app-only models.
public struct PersistedExtensionFinding: Codable, Sendable, Identifiable {
    public enum Kind: String, Codable, Sendable {
        case endpointEvent
        case threat
        case remediation
        case integrityViolation
        case privacyAlert
        case usbThreat
    }

    public let id: UUID
    public let kind: Kind
    public let timestamp: Date
    public let payload: Data

    public init(id: UUID = UUID(), kind: Kind, timestamp: Date = Date(), payload: Data) {
        self.id = id
        self.kind = kind
        self.timestamp = timestamp
        self.payload = payload
    }
}

/// Opaque, versioned transport for the app's incident/evidence state. The
/// extension owns the file and revision; the app owns the payload schema.
public struct PrivilegedIncidentStoreRecord: Codable, Sendable, Equatable {
    public static let currentSchemaVersion = 1

    public let schemaVersion: Int
    public let revision: UInt64
    public let payload: Data

    public init(
        schemaVersion: Int = Self.currentSchemaVersion,
        revision: UInt64,
        payload: Data
    ) {
        self.schemaVersion = schemaVersion
        self.revision = revision
        self.payload = payload
    }

    private enum CodingKeys: String, CodingKey {
        case schemaVersion, revision, payload, payloadEncoding, payloadExpandedBytes, payloadStoredBytes
    }
    static let maximumExpandedPayloadBytes = 16 * 1_024 * 1_024

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        schemaVersion = try c.decode(Int.self, forKey: .schemaVersion)
        revision = try c.decode(UInt64.self, forKey: .revision)
        let stored = try c.decode(Data.self, forKey: .payload)
        guard let encoding = try c.decodeIfPresent(String.self, forKey: .payloadEncoding) else {
            guard !c.contains(.payloadExpandedBytes), !c.contains(.payloadStoredBytes), stored.count <= Self.maximumExpandedPayloadBytes else {
                throw DecodingError.dataCorruptedError(forKey: .payload, in: c, debugDescription: "Invalid legacy payload bounds")
            }
            payload = stored
            return
        }
        let size = try c.decode(Int.self, forKey: .payloadExpandedBytes)
        let storedSize = try c.decode(Int.self, forKey: .payloadStoredBytes)
        guard storedSize == stored.count, encoding == "zlib-v1", size > 0, size <= Self.maximumExpandedPayloadBytes,
              !stored.isEmpty, stored.count <= Self.maximumExpandedPayloadBytes else {
            throw DecodingError.dataCorruptedError(forKey: .payload, in: c, debugDescription: "Invalid compressed payload bounds")
        }
        var expanded = Data(count: size + 1)
        let valid = expanded.withUnsafeMutableBytes { destination in
            stored.withUnsafeBytes { source -> Bool in
                var stream = compression_stream(
                    dst_ptr: destination.bindMemory(to: UInt8.self).baseAddress!, dst_size: destination.count,
                    src_ptr: source.bindMemory(to: UInt8.self).baseAddress!, src_size: source.count, state: nil
                )
                guard compression_stream_init(&stream, COMPRESSION_STREAM_DECODE, COMPRESSION_ZLIB) != COMPRESSION_STATUS_ERROR else { return false }
                defer { compression_stream_destroy(&stream) }
                stream.src_ptr = source.bindMemory(to: UInt8.self).baseAddress!
                stream.src_size = source.count
                stream.dst_ptr = destination.bindMemory(to: UInt8.self).baseAddress!
                stream.dst_size = destination.count
                var status = COMPRESSION_STATUS_OK
                repeat {
                    let previousSource = stream.src_size
                    let previousDestination = stream.dst_size
                    status = compression_stream_process(&stream, Int32(COMPRESSION_STREAM_FINALIZE.rawValue))
                    if status == COMPRESSION_STATUS_OK,
                       previousSource == stream.src_size, previousDestination == stream.dst_size { return false }
                } while status == COMPRESSION_STATUS_OK && stream.dst_size > 0
                return status == COMPRESSION_STATUS_END && stream.src_size == 0 && stream.dst_size == 1
            }
        }
        guard valid else {
            throw DecodingError.dataCorruptedError(forKey: .payload, in: c, debugDescription: "Truncated, oversized or trailing compressed payload")
        }
        expanded.count = size
        payload = expanded
    }

    // XPC remains the legacy schema-1 representation. Compression is disk-only.
    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(schemaVersion, forKey: .schemaVersion)
        try c.encode(revision, forKey: .revision)
        try c.encode(payload, forKey: .payload)
    }

    func encodedForDisk() throws -> Data {
        let plain = try JSONEncoder().encode(self)
        guard payload.count >= 4 * 1_024, payload.count <= Self.maximumExpandedPayloadBytes else { return plain }
        var packed = Data(count: payload.count + 1_024)
        let size = packed.withUnsafeMutableBytes { destination in
            payload.withUnsafeBytes { source in
                compression_encode_buffer(destination.bindMemory(to: UInt8.self).baseAddress!, destination.count,
                    source.bindMemory(to: UInt8.self).baseAddress!, source.count, nil, COMPRESSION_ZLIB)
            }
        }
        guard size > 0 else { return plain }
        packed.count = size
        let encoded = try JSONSerialization.data(withJSONObject: [
            "schemaVersion": schemaVersion, "revision": revision,
            "payload": packed.base64EncodedString(), "payloadEncoding": "zlib-v1",
            "payloadExpandedBytes": payload.count, "payloadStoredBytes": packed.count
        ], options: [.sortedKeys])
        return encoded.count < plain.count ? encoded : plain
    }
}

enum IncidentVerdictValidationPolicy {
    private static let allowedActions: Set<String> = [
        "reviewed", "hidden", "dismissed", "resolved", "allowedOnce", "alwaysAllowed"
    ]

    static func result(
        alertID: String,
        action: String,
        existingAlertIDs: Set<String>,
        persistentTrustEligible: Bool = true,
        hasProtectionAuthorization: Bool
    ) -> IncidentVerdictValidationResult {
        guard let targetID = UUID(uuidString: alertID),
              allowedActions.contains(action) else { return .invalidRequest }
        guard existingAlertIDs.contains(targetID.uuidString) else { return .targetMissing }
        if action == "alwaysAllowed", !persistentTrustEligible { return .invalidRequest }
        let protectionReducingActions: Set<String> = ["dismissed", "allowedOnce", "alwaysAllowed"]
        guard protectionReducingActions.contains(action) else { return .accepted }
        return hasProtectionAuthorization ? .accepted : .authorizationRequired
    }
}

enum IncidentVerdictValidationResult: String, Equatable {
    case accepted
    case authorizationRequired
    case targetMissing
    case invalidRequest
}

/// Both identifiers are UUIDs but serve different purposes. Never pick an
/// arbitrary lifecycle or trust decision when a stored identifier is ambiguous.
struct IncidentIdentityIndex {
    let byIncidentID: [UUID: [String: Any]]
    let byAlertID: [UUID: [String: Any]]

    init?(_ snapshot: [String: Any]) {
        guard let incidents = snapshot["incidents"] as? [[String: Any]] else { return nil }
        var byIncident: [UUID: [String: Any]] = [:]
        var byAlert: [UUID: [String: Any]] = [:]
        for incident in incidents {
            guard let rawID = incident["id"] as? String, let id = UUID(uuidString: rawID),
                  let alert = incident["alert"] as? [String: Any],
                  let rawAlertID = alert["id"] as? String, let alertID = UUID(uuidString: rawAlertID),
                  byIncident.updateValue(incident, forKey: id) == nil,
                  byAlert.updateValue(incident, forKey: alertID) == nil else { return nil }
        }
        byIncidentID = byIncident
        byAlertID = byAlert
    }
}

enum IncidentStoreAlertIDPolicy {
    static func alertIDs(from encodedRecord: Data) -> Set<String> {
        guard let record = try? JSONDecoder().decode(
            PrivilegedIncidentStoreRecord.self,
            from: encodedRecord
        ),
        let object = try? JSONSerialization.jsonObject(with: record.payload) as? [String: Any],
        let index = IncidentIdentityIndex(object) else { return [] }
        return Set(index.byAlertID.keys.map(\.uuidString))
    }
}

enum IncidentStoreTrustEligibilityPolicy {
    static func isEligible(alertID: String, encodedRecord: Data) -> Bool {
        guard let record = try? JSONDecoder().decode(PrivilegedIncidentStoreRecord.self, from: encodedRecord),
              let root = try? JSONSerialization.jsonObject(with: record.payload) as? [String: Any],
              let id = UUID(uuidString: alertID),
              let incident = IncidentIdentityIndex(root)?.byAlertID[id],
              let alert = incident["alert"] as? [String: Any],
              let signals = alert["contributingSignals"] as? [[String: Any]],
              let actorSignal = signals.first,
              let process = actorSignal["processInfo"] as? [String: Any],
              let status = process["signingStatus"] as? [String: Any],
              status["type"] as? String == "signed",
              let teamID = status["teamID"] as? String, !teamID.isEmpty else { return false }

        // The first signal is the detected operation. Never fall through to a
        // signed parent/context process when the primary actor is ineligible.
        return PersistentTrustEligibilityPolicy.isEligible(
            name: process["name"] as? String ?? "",
            path: process["path"] as? String ?? "",
            signingID: status["signingID"] as? String
        )
    }
}

enum ProtectionAuthorizationRightPolicy {
    static func isExpected(_ dictionary: [String: Any]) -> Bool {
        let value = dictionary["rule"]
        let rules = (value as? [String]) ?? (value as? String).map { [$0] } ?? []
        guard dictionary["class"] as? String == "rule",
              rules == ["authenticate-session-owner-or-admin"] else { return false }

        // Authorization Services normalises rules and omits these keys when it
        // reads the rule back. Validate them when present, but do not mistake
        // authd's canonical representation for tampering.
        if let timeout = dictionary["timeout"] as? NSNumber, timeout.intValue != 120 {
            return false
        }
        if let shared = dictionary["shared"] as? NSNumber, shared.boolValue {
            return false
        }
        return true
    }

    static let expectedSummary = "class=rule; rule=authenticate-session-owner-or-admin; timeout=120; shared=false"

    static func observedSummary(_ dictionary: [String: Any]) -> String {
        let ruleValue = dictionary["rule"]
        let rules = (ruleValue as? [String]) ?? (ruleValue as? String).map { [$0] } ?? []
        let timeout = (dictionary["timeout"] as? NSNumber).map { String($0.intValue) } ?? "authd-default"
        let shared = (dictionary["shared"] as? NSNumber).map { String($0.boolValue) } ?? "authd-default"
        return "class=\(dictionary["class"] as? String ?? "missing"); rule=\(rules.joined(separator: ",")); timeout=\(timeout); shared=\(shared)"
    }
}

enum SecuritySettingsWritePolicy {
    static func requiresAuthorization(previousRecord: Data, proposedPayload: Data) -> Bool {
        guard let record = try? JSONDecoder().decode(
            PrivilegedIncidentStoreRecord.self,
            from: previousRecord
        ),
              let old = try? JSONSerialization.jsonObject(with: record.payload) as? [String: Any],
              let new = try? JSONSerialization.jsonObject(with: proposedPayload) as? [String: Any]
        else { return true }

        func strings(_ key: String, _ object: [String: Any]) -> Set<String> {
            Set((object[key] as? [String]) ?? [])
        }
        func objectFingerprints(_ key: String, _ object: [String: Any]) -> Set<String> {
            guard let values = object[key] as? [Any] else { return [] }
            return Set(values.compactMap { value in
                guard JSONSerialization.isValidJSONObject(value),
                      let data = try? JSONSerialization.data(
                          withJSONObject: value,
                          options: [.sortedKeys]
                      ) else { return nil }
                return String(decoding: data, as: UTF8.self)
            })
        }
        if !strings("trustedNames", new).isSubset(of: strings("trustedNames", old)) { return true }
        if !strings("ignoredPaths", new).isSubset(of: strings("ignoredPaths", old)) { return true }
        if !strings("approvedDevelopmentRoots", new).isSubset(of: strings("approvedDevelopmentRoots", old)) {
            return true
        }
        if !objectFingerprints("trustedEntries", new).isSubset(of: objectFingerprints("trustedEntries", old)) {
            return true
        }
        if !objectFingerprints("suppressionRules", new).isSubset(of: objectFingerprints("suppressionRules", old)) {
            return true
        }
        let oldThreshold = old["notificationThresholdRaw"] as? Int ?? 3
        let newThreshold = new["notificationThresholdRaw"] as? Int ?? 3
        if newThreshold > oldThreshold { return true }
        let oldLearning = old["verdictLearningEnabled"] as? Bool ?? false
        let newLearning = new["verdictLearningEnabled"] as? Bool ?? false
        if !oldLearning && newLearning { return true }
        let oldStrict = old["strictModeEnabled"] as? Bool ?? false
        let newStrict = new["strictModeEnabled"] as? Bool ?? false
        if oldStrict && !newStrict { return true }
        let oldKillSwitch = old["blockingKillSwitch"] as? Bool ?? false
        let newKillSwitch = new["blockingKillSwitch"] as? Bool ?? false
        if !oldKillSwitch && newKillSwitch { return true }
        let oldUpdates = old["automaticProtectionUpdatesEnabled"] as? Bool ?? true
        let newUpdates = new["automaticProtectionUpdatesEnabled"] as? Bool ?? true
        return oldUpdates && !newUpdates
    }
}

enum IncidentStoreWritePolicy {
    static func requiresAuthorization(previousPayload: Data, proposedPayload: Data) -> Bool {
        guard let old = try? JSONSerialization.jsonObject(with: previousPayload) as? [String: Any],
              let new = try? JSONSerialization.jsonObject(with: proposedPayload) as? [String: Any] else {
            return true
        }
        guard let oldIndex = IncidentIdentityIndex(old),
              let newIndex = IncidentIdentityIndex(new) else { return true }
        func protectedActions(_ incident: [String: Any]) -> Set<String> {
            let reducing: Set<String> = ["dismissed", "allowedOnce", "alwaysAllowed"]
            let actions = (incident["actions"] as? [[String: Any]]) ?? []
            return Set(actions.compactMap { $0["action"] as? String }).intersection(reducing)
        }
        for (id, incident) in newIndex.byIncidentID {
            guard let previous = oldIndex.byIncidentID[id] else {
                if incident["state"] as? String == "allowed"
                    || incident["permanentlyDismissed"] as? Bool == true
                    || !protectedActions(incident).isEmpty {
                    return true
                }
                continue
            }
            if incident["state"] as? String == "allowed",
               previous["state"] as? String != "allowed" { return true }
            if incident["permanentlyDismissed"] as? Bool == true,
               previous["permanentlyDismissed"] as? Bool != true { return true }
            if !protectedActions(incident).isSubset(of: protectedActions(previous)) { return true }
        }
        func tombstoneKeys(_ object: [String: Any]) -> Set<String> {
            let values = (object["dismissalTombstones"] as? [[String: Any]]) ?? []
            return Set(values.compactMap { value in
                guard let incidentKey = value["incidentKey"] as? String else { return nil }
                return incidentKey + "|" + (value["alertDeduplicationKey"] as? String ?? "")
            })
        }
        if !tombstoneKeys(new).isSubset(of: tombstoneKeys(old)) { return true }
        func learnedEntries(_ object: [String: Any]) -> Set<String> {
            let values = (object["learnedReviewEntries"] as? [[String: Any]]) ?? []
            return Set(values.compactMap { value in
                guard let id = value["id"] as? String,
                      let teamID = value["teamID"] as? String,
                      let signingID = value["signingIdentifier"] as? String,
                      let ruleID = value["ruleID"] as? String,
                      let context = value["contextKey"] as? String,
                      let expiry = value["expiresAt"] as? Double,
                      let incidentIDs = value["confirmedIncidentIDs"] as? [String] else { return nil }
                return ([id, teamID, signingID, ruleID, context, String(expiry)]
                    + incidentIDs.sorted()).joined(separator: "|")
            })
        }
        return !learnedEntries(new).isSubset(of: learnedEntries(old))
    }
}

// MARK: - NickExtensionXPCProtocol (Container App → Extension)

/// XPC protocol exposed **by the extension** to the container app.
///
/// The container app calls these methods to query status or request actions
/// from the System Extension. All reply blocks execute on the caller's queue.
///
/// This protocol is compiled into **both** targets. Add both targets to this
/// file's "Target Membership" in Xcode.
@objc public protocol NickExtensionXPCProtocol {

    /// Returns whether the ES client is initialised and actively subscribed.
    func getStatus(reply: @escaping (Bool) -> Void)

    /// Returns the root-published health snapshot. The app never reads the
    /// privileged health file directly.
    func getExtensionHealth(reply: @escaping (Data) -> Void)

    /// Registers one user-clicked, process-instance-bound Storage operation.
    func registerStorageOperation(_ payload: Data, reply: @escaping (Bool) -> Void)

    /// Consumes the active operation and emits one informational timeline row.
    func completeStorageOperation(
        operationID: String,
        itemCount: Int,
        bytesMoved: Int64,
        reply: @escaping (Bool) -> Void
    )

    /// Re-scans and moves a confirmed threat into Nick's protected vault.
    /// The encoded record lets the app update Quarantine immediately.
    func requestQuarantineFile(
        path: String,
        expectedThreatName: String,
        expectedSHA256: String,
        reply: @escaping (Bool, String?, Data?) -> Void
    )

    /// Clears a stale cached denial and permits the next authorization for the
    /// selected file. This is deliberately one-shot.
    func requestAllowFileOnce(
        path: String,
        authorizationExternalForm: Data?,
        reply: @escaping (Bool) -> Void
    )

    /// Promotes a reviewed heuristic finding to an explicit user block.
    func requestBlockReviewedFile(path: String, reply: @escaping (Bool) -> Void)

    /// Returns a bounded JSON array of important events recorded while the
    /// container app was closed.
    func getPersistedEvents(reply: @escaping (Data) -> Void)

    /// Removes threat events only after the app has durably ingested them.
    /// Event UUIDs make retries idempotent across XPC interruptions.
    func acknowledgePersistedThreats(eventIDs: [String])

    /// Returns the root-owned incident/evidence snapshot. An empty Data value
    /// means no privileged store has been created yet.
    func getIncidentStore(reply: @escaping (Data) -> Void)

    /// Creates the privileged store only when none exists. Repeating the call
    /// returns the existing record without overwriting it.
    func migrateIncidentStore(_ payload: Data, reply: @escaping (Bool, Data) -> Void)

    /// Replaces the privileged snapshot if the caller's revision is current.
    /// The reply always includes the authoritative record when available.
    func replaceIncidentStore(
        _ payload: Data,
        expectedRevision: UInt64,
        authorizationExternalForm: Data?,
        reply: @escaping (Bool, Data) -> Void
    )

    /// Root-owned security preferences. The payload schema belongs to the app;
    /// the extension authenticates the caller and owns persistence/revisions.
    func getSecuritySettings(reply: @escaping (Data) -> Void)
    func migrateSecuritySettings(_ payload: Data, reply: @escaping (Bool, Data) -> Void)
    func replaceSecuritySettings(
        _ payload: Data,
        expectedRevision: UInt64,
        authorizationExternalForm: Data?,
        reply: @escaping (Bool, Data) -> Void
    )

    /// Verifies and atomically promotes a hosted threat-intelligence bundle.
    /// The authenticated app transports bytes only; the root extension owns
    /// signature, expiry, rollback and publish-gate decisions.
    func installThreatIntelligenceBundle(_ data: Data, reply: @escaping (String) -> Void)

    /// Validates the canonical alert ID in the privileged incident store.
    /// Security-reducing verdicts return `authorizationRequired` before the app
    /// prompts, then require a verified right on the second call.
    func validateIncidentVerdictTarget(
        alertID: String,
        action: String,
        authorizationExternalForm: Data?,
        reply: @escaping (String) -> Void
    )

    /// Creates one short-lived, single-use lease for a strictly newer signed
    /// Nick update. The extension verifies the protection right and binds the
    /// lease to the current console user before persisting it root-owned.
    func requestUpdateLease(
        sourceBuild: Int,
        destinationBuild: Int,
        authorizationExternalForm: Data?,
        reply: @escaping (Bool) -> Void
    )

    /// Persists the authorized stop incident and clean marker before the app
    /// submits a system-extension deactivation request.
    func recordAuthorizedProtectionStop(
        reason: String,
        authorizationExternalForm: Data?,
        reply: @escaping (Bool) -> Void
    )

    /// Imports a bounded, user-level observation made while the privileged
    /// extension was unavailable. It corroborates but never replaces root
    /// heartbeat evidence.
    func ingestAppObservedProtectionGap(_ payload: Data, reply: @escaping (Bool) -> Void)

    /// Marks the authenticated container app's next exit as intentional. The
    /// token is short-lived and consumed once by NOTIFY_EXIT.
    func recordIntentionalAppExit(pid: Int32, reason: String, reply: @escaping (Bool) -> Void)

    /// Instructs the extension to rebuild the FIM baseline from the current
    /// state of monitored paths. Used by the "Rebuild Baseline" button in
    /// `IntegrityView`.
    func requestRebuildFIMBaseline(reply: @escaping (Bool) -> Void)

    /// Returns the authoritative root-owned set of pending integrity changes.
    /// This rehydrates the UI after either side of the XPC connection restarts.
    func getPendingFIMViolations(reply: @escaping (Data) -> Void)

    /// Accepts one durable FIM violation and advances its baseline only when
    /// the current file still matches the reviewed evidence.
    func acknowledgeFIMViolation(
        id: String,
        authorizationExternalForm: Data?,
        reply: @escaping (Bool) -> Void
    )

    /// Instructs the extension to deploy ransomware canary files into the
    /// user's common directories (Desktop, Documents, Downloads, Pictures).
    /// Useful when the user manually enables the Ransomware Shield from Smart Scan.
    func requestDeployCanaries(reply: @escaping (Bool) -> Void)

    func requestRestoreQuarantinedFile(
        id: String,
        authorizationExternalForm: Data?,
        reply: @escaping (Bool) -> Void
    )

    func requestDeleteQuarantinedFile(id: String, reply: @escaping (Bool) -> Void)

#if DEBUG
    /// Test hook: verifies that a form which was never granted Nick's right is refused.
    func debugValidateProtectionAuthorization(
        authorizationExternalForm: Data,
        reply: @escaping (Bool) -> Void
    )
#endif
}

// MARK: - NickAppXPCProtocol (Extension → Container App)

/// XPC protocol exposed **by the container app** to the extension.
///
/// The extension calls these methods to push events and status updates to the
/// container app without the app having to poll.
///
/// This protocol is compiled into **both** targets. Add both targets to this
/// file's "Target Membership" in Xcode.
@objc public protocol NickAppXPCProtocol {

    /// Called by the extension for every ES event it observes.
    /// - Parameter eventData: JSON-encoded `ESEvent`.
    func reportEvent(_ eventData: Data)

    /// Called by the extension when it detects a confirmed threat.
    /// - Parameter threatData: JSON-encoded payload (Phase 2+).
    func reportThreat(_ threatData: Data)

    /// Called by the extension after completing the remediation pipeline for a threat.
    /// - Parameter reportData: JSON-encoded `RemediationReport`.
    func reportRemediationAction(_ reportData: Data)

    /// Called by the extension when a File Integrity Monitor violation is detected.
    /// - Parameter violationData: JSON-encoded `IntegrityViolation`.
    func reportIntegrityViolation(_ violationData: Data)

    /// Called by the extension when its running state changes.
    /// - Parameter isActive: `true` if the ES client is running.
    func reportStatusChange(_ isActive: Bool)

    /// Called by the extension when a TCC privacy permission is granted or
    /// revoked for a sensitive service (Phase 5+).
    /// - Parameter alertData: JSON-encoded `PrivacyAlert`.
    func reportPrivacyAlert(_ alertData: Data)

    /// Called by the extension when a threat is found on an external/removable
    /// volume during a background USB scan (Phase 5+).
    /// - Parameter threatData: JSON-encoded `USBThreat`.
    func reportUSBThreat(_ threatData: Data)
}
