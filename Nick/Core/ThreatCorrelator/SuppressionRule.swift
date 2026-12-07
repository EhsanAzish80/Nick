// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Foundation
import CryptoKit

// MARK: - SuppressionType

/// The dimension along which a suppression rule matches an alert.
enum SuppressionType: String, Codable, CaseIterable {
    /// Suppress all alerts whose contributing signals originate from this process name.
    case processName
    /// Suppress behavioral alerts from one signed executable identity.
    /// The stored value is `teamID|signingIdentifier`.
    case signedProcess
    /// Suppress all alerts whose contributing signals reference this file path prefix.
    case path
    /// Suppress all alerts whose correlation rule name (alert title) matches this value.
    case ruleName

    var displayName: String {
        switch self {
        case .processName: return "Process Name"
        case .signedProcess: return "Signed App"
        case .path:        return "Path"
        case .ruleName:    return "Rule Name"
        }
    }
}

// MARK: - SuppressionRule

/// A user-defined rule that prevents specific alerts from being raised.
///
/// Ordinary rules suppress review-only alerts at incident ingest. Explicit
/// protected-notification preferences instead retain the original protected
/// incident and evidence, and quiet only exactly matching repeat notifications.
struct SuppressionRule: Codable, Identifiable, Equatable {
    let id: UUID
    var type: SuppressionType
    /// The value to match against (case-insensitive substring match).
    var value: String
    /// Optional human-readable note explaining why this rule was added.
    var note: String
    let createdAt: Date
    /// Optional exact behavior context learned when the user approved an alert.
    /// A signed app performing a different action must still be reviewed.
    var behaviorContext: String?
    /// Learned approvals expire so long-running or newly compromised software
    /// cannot retain a permanent blind spot.
    var expiresAt: Date?
    /// Versioned exact context for notification-only preferences. Never an enforcement allow.
    var protectedNotificationContext: String?

    init(
        id: UUID = UUID(),
        type: SuppressionType,
        value: String,
        note: String = "",
        createdAt: Date = Date(),
        behaviorContext: String? = nil,
        expiresAt: Date? = nil
    ) {
        self.id = id
        self.type = type
        self.value = value
        self.note = note
        self.createdAt = createdAt
        self.behaviorContext = behaviorContext
        self.expiresAt = expiresAt
        self.protectedNotificationContext = nil
    }

    var isActive: Bool {
        expiresAt.map { $0 > Date() } ?? true
    }

    /// Deliberately separate from the legacy title/reason fingerprint. Missing,
    /// mixed, unsigned, blocked or confirmed-threat evidence is ineligible.
    /// All target/operation metadata is bound exactly; a changed field requires
    /// a new decision, including stronger evidence or a different target store.
    static func protectedNotificationFingerprint(for alert: ThreatAlert) -> String? {
        guard alert.hasProtectedEvidence, !alert.contributingSignals.isEmpty,
              alert.severity != .critical else { return nil }
        let commandRules: Set<String> = ["mktemp_execute", "system_binary_proxy"]
        let eligibleRules: Set<String> = ["mass_file_rename", "credential_store_access", "keychain_secret_read"]
        var identities = Set<String>()
        var contexts: [String] = []
        for signal in alert.contributingSignals {
            let ruleID = EvidenceRulePolicy.ruleID(for: signal)
            let isCommand = commandRules.contains(ruleID)
            guard (signal.source == .endpointSecurity || (isCommand && signal.source == .process)),
                  signal.severity != .critical, eligibleRules.contains(ruleID) || isCommand,
                  let process = signal.processInfo, process.path.hasPrefix("/"),
                  case .signed(let team, let signingID?) = process.signingStatus,
                  !team.isEmpty, !signingID.isEmpty,
                  (signal.fileInfo?.sha256Hash ?? "").isEmpty,
                  signal.metadata["sha256"] == nil,
                  signal.metadata["remediationStatus"] == nil,
                  signal.metadata["endpointDecision"] == nil || signal.metadata["endpointDecision"] == "allow",
                  signal.metadata["response"] == nil || signal.metadata["response"] == "alert-only"
            else { return nil }
            if isCommand {
                // A signed interpreter alone is not a subject. Bind either its
                // captured argv or the ES command plus exact execution target.
                let captured = LOLBinExecutionPolicy.finding(
                    executablePath: process.path, arguments: process.arguments)?.reason == ruleID
                let command = signal.metadata["matchedCommand"] ?? ""
                let completeKernelContext = !command.isEmpty && command.count < 2_048
                    && !command.contains("<redacted>")
                    && signal.metadata["execTargetPath"] == process.path
                guard captured || completeKernelContext else { return nil }
            } else if ruleID == "mass_file_rename" {
                guard signal.metadata["response"] == "alert-only",
                      signal.metadata["renameSource"]?.hasPrefix("/") == true,
                      signal.metadata["renameDestination"]?.hasPrefix("/") == true else { return nil }
            } else {
                guard signal.metadata["credentialOperation"] == "read",
                      signal.fileInfo?.path.hasPrefix("/") == true,
                      !(signal.metadata["credentialStore"] ?? "").isEmpty,
                      ["inform", "silent"].contains(signal.metadata["deliveryLevel"] ?? "") else { return nil }
            }
            let identity = team + "|" + signingID
            identities.insert(identity)
            var fields = signal.metadata
            fields["scope.actor"] = identity
            fields["scope.executable"] = process.path
            fields["scope.rule"] = ruleID
            fields["scope.file"] = signal.fileInfo?.path ?? ""
            fields["scope.severity"] = String(describing: signal.severity)
            fields["scope.title"] = signal.title
            fields["scope.arguments"] = (try? JSONEncoder().encode(process.arguments)).map { $0.base64EncodedString() } ?? ""
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys]
            guard let data = try? encoder.encode(fields) else { return nil }
            contexts.append(data.base64EncodedString())
        }
        guard identities.count == 1 else { return nil }
        let canonical = [alert.title, String(describing: alert.severity), String(alert.score)] + contexts.sorted()
        guard let data = try? JSONEncoder().encode(canonical) else { return nil }
        return "protected-notifications-v1:" + SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    static func contextFingerprint(for alert: ThreatAlert) -> String {
        let signalContexts = alert.contributingSignals.map { signal in
            let reason = signal.metadata["reason"] ?? signal.title
            return "\(signal.source.rawValue):\(reason.lowercased())"
        }.sorted()
        return ([alert.title.lowercased()] + signalContexts).joined(separator: "|")
    }
}

extension SuppressionRule {
    struct MigrationResult {
        let rules: [SuppressionRule]
        let notices: [String]
        let changed: Bool
    }

    /// Converts the pre-5.0 `teamID|executablePath` representation to the
    /// stable `teamID|signingIdentifier` representation. An unresolved legacy
    /// suppression is dropped fail-closed and surfaced for review.
    static func migrateLegacySignedProcessRules(
        _ rules: [SuppressionRule],
        signingStatus: (String) -> SigningStatus
    ) -> MigrationResult {
        var migrated: [SuppressionRule] = []
        var notices: [String] = []
        var changed = false

        for var rule in rules {
            guard rule.type == .signedProcess else {
                migrated.append(rule)
                continue
            }
            let components = rule.value.split(
                separator: "|", maxSplits: 1, omittingEmptySubsequences: false
            )
            guard components.count == 2 else {
                migrated.append(rule)
                continue
            }
            let teamID = String(components[0]).trimmingCharacters(in: .whitespaces)
            let legacyPath = String(components[1]).trimmingCharacters(in: .whitespaces)
            guard legacyPath.hasPrefix("/") else {
                migrated.append(rule)
                continue
            }

            guard let identity = SigningIdentity(status: signingStatus(legacyPath)),
                  identity.teamID.caseInsensitiveCompare(teamID) == .orderedSame else {
                notices.append("Removed the old signed-app suppression for \(legacyPath) because its signing identity could not be verified.")
                changed = true
                continue
            }
            rule.value = "\(identity.teamID)|\(identity.signingID)"
            migrated.append(rule)
            changed = true
        }
        return MigrationResult(rules: migrated, notices: notices, changed: changed)
    }
}
