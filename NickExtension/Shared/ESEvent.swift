// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Foundation

// MARK: - ESEvent

/// A lightweight, Codable event emitted by the Endpoint Security System Extension
/// and forwarded to the container app via XPC.
///
/// `ESEvent` is intentionally minimal in Phase 1. It carries only the data needed
/// to display a live event log. Heavier correlation (into `ThreatSignal` /
/// `ThreatAlert`) happens inside `SecurityEngine` once Phase 2 wires the two
/// pipelines together.
///
/// This struct is compiled into **both** the `NickExtension` and `Nick` targets.
/// Add both targets to this file's "Target Membership" in Xcode.
///
/// - Note: Using `Int32` for PID matches `audit_token_to_pid` return type and
///   avoids implicit conversions across the XPC boundary.
public struct ESEvent: Codable, Identifiable, Sendable {

    // MARK: - ThreatContext

    /// Bundles the four optional threat-enrichment fields so `ESEvent.init`
    /// stays within the 7-parameter limit while keeping a clean call site.
    public struct ThreatContext: Codable, Sendable {
        public let sha256: String?
        public let threatName: String?
        public let threatFamily: String?
        public let isCodeSigned: Bool?
        public let teamID: String?
        public let signingID: String?
        public let metadata: [String: String]?

        public init(
            sha256: String? = nil,
            threatName: String? = nil,
            threatFamily: String? = nil,
            isCodeSigned: Bool? = nil,
            teamID: String? = nil,
            signingID: String? = nil,
            metadata: [String: String]? = nil
        ) {
            self.sha256 = sha256
            self.threatName = threatName
            self.threatFamily = threatFamily
            self.isCodeSigned = isCodeSigned
            self.teamID = teamID
            self.signingID = signingID
            self.metadata = metadata
        }

        /// Convenience sentinel for events with no threat information.
        public static let none = ThreatContext()
    }

    // MARK: - Properties

    public let id: UUID
    public let timestamp: Date

    /// The ES event category (e.g. `"AUTH_EXEC"`, `"NOTIFY_OPEN"`).
    public let eventType: ESEventType

    /// Absolute path to the executable that triggered the event.
    public let processPath: String

    /// PID of the process that triggered the event.
    public let pid: Int32

    /// Copied from the source event while its process identity is still available.
    var actorInstance: ProcessInstanceIdentity?

    /// PID of the triggering process's parent.
    public let parentPid: Int32

    /// Absolute path of the file involved (nil for process-only events).
    public let filePath: String?

    /// Decision taken for AUTH events; `.notApplicable` for NOTIFY events.
    public let decision: ESDecision

    /// SHA-256 hash of the file involved, if computed by the scanner.
    public let sha256: String?

    /// Human-readable name of the matched threat signature (e.g. `"Trojan.Mac.Genieo"`).
    /// `nil` when no signature matched or scanning was not performed.
    public let threatName: String?

    /// Malware family of the matched threat (e.g. `"Adware"`). `nil` when no match.
    public let threatFamily: String?

    /// Code-signing validity of the process or target binary.
    /// `nil` when signing was not evaluated for this event type.
    public let isCodeSigned: Bool?

    /// Signing identity supplied directly by Endpoint Security, when present.
    public let teamID: String?
    public let signingID: String?
    public let metadata: [String: String]?

    // MARK: - Init

    public init(
        eventType: ESEventType,
        processPath: String,
        pid: Int32,
        parentPid: Int32,
        filePath: String? = nil,
        decision: ESDecision,
        threat: ThreatContext = .none,
        timestamp: Date = Date()
    ) {
        self.id = UUID()
        self.timestamp = timestamp
        self.eventType = eventType
        self.processPath = processPath
        self.pid = pid
        self.parentPid = parentPid
        self.filePath = filePath
        self.decision = decision
        self.sha256 = threat.sha256
        self.threatName = threat.threatName
        self.threatFamily = threat.threatFamily
        self.isCodeSigned = threat.isCodeSigned
        self.teamID = threat.teamID
        self.signingID = threat.signingID
        self.metadata = threat.metadata
    }
}

// MARK: - ESEventType

/// Subset of `es_event_type_t` cases represented as strings for safe XPC transfer.
public enum ESEventType: String, Codable, Sendable {
    case authExec    = "AUTH_EXEC"
    case authOpen    = "AUTH_OPEN"
    case authCopyFile = "AUTH_COPYFILE"
    case authRename = "AUTH_RENAME"
    case notifyOpen  = "NOTIFY_OPEN"
    case notifyFork  = "NOTIFY_FORK"
    case notifyExit  = "NOTIFY_EXIT"
    case notifyWrite = "NOTIFY_WRITE"
    case notifyXProtectMalwareDetected = "NOTIFY_XP_MALWARE_DETECTED"
    case notifyXProtectMalwareRemediated = "NOTIFY_XP_MALWARE_REMEDIATED"
    case notifyBTMLaunchItemAdd = "NOTIFY_BTM_LAUNCH_ITEM_ADD"
    case notifyBTMLaunchItemRemove = "NOTIFY_BTM_LAUNCH_ITEM_REMOVE"
    case notifyGatekeeperUserOverride = "NOTIFY_GATEKEEPER_USER_OVERRIDE"
    case notifyTCCModify = "NOTIFY_TCC_MODIFY"
    case unknown     = "UNKNOWN"
}

// MARK: - ESDecision

/// The AUTH decision taken for an event.
public enum ESDecision: String, Codable, Sendable {
    /// Event was allowed to proceed.
    case allow
    /// Event was denied (process blocked / file access denied).
    case deny
    /// Not applicable — event was a NOTIFY (informational) event.
    case notApplicable
}
