// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Foundation

/// Plain-language copy for the Simple alert sheet. It fills the gaps
/// `UserFacingAlertBuilder` leaves (what Nick actually did, the reassurance
/// line, the status word, the one-line technical summary) without changing
/// how alerts are built or scored.
struct SimpleAlertCopy: Equatable {
    enum Tone: Equatable { case danger, warning, safe }

    let title: String
    let subline: String
    let status: IncidentDisplayStatus
    let tone: Tone
    let whatHappened: String
    let whatNickDid: String
    let whatToDo: String
    let isHighRisk: Bool
    /// "rule · confidence · signer", shown collapsed under Technical details.
    let technicalSummary: String

    var badgeText: String {
        isHighRisk && status == .needsReview ? "High risk" : status.rawValue
    }

    static func make(
        alert: ThreatAlert,
        user: UserFacingAlert,
        isQuarantined: Bool,
        fileStillPresent: Bool,
        incident: SecurityIncident? = nil,
        now: Date = Date()
    ) -> SimpleAlertCopy {
        let when = HomeFormatting.dayAndTime(alert.lastSeen, now: now)
        if !isQuarantined, incident?.hasVerifiedReassessment == true {
            return SimpleAlertCopy(
                title: "Nick rechecked this file",
                subline: "\(when) · Earlier finding resolved",
                status: .resolved, tone: .safe,
                whatHappened: "Nick previously reported \(alert.title). The original evidence remains in Activity.",
                whatNickDid: "Re-scanned the recorded content. No signature or actionable file detection was confirmed. The file was not moved or deleted.",
                whatToDo: "No further action is needed for this finding. Protection remains active.",
                isHighRisk: false, technicalSummary: technicalSummary(for: alert))
        }
        let isRenameBurst = alert.contributingSignals.contains { $0.metadata["reason"] == "mass_file_rename" }
        let isContinuity = alert.contributingSignals.contains { $0.metadata["threatFamily"] == "protection-continuity" }
        let processState = isContinuity ? "Protection status recorded" : isRenameBurst ? "Rename activity recorded"
            : (alert.evidenceState() == .processActive ? "Still running" : "The command has finished")
        let behavior = BehaviorIncidentPresentation(alert: alert, incident: incident)

        let status = isQuarantined ? IncidentDisplayStatus.quarantined : behavior.status
        let tone: Tone
        let title: String
        let reassurance: String
        switch (isQuarantined, behavior.status, user.severity) {
        case (true, _, _):
            tone = .danger
            title = "Nick stopped a harmful app"
            reassurance = "It can’t run from Quarantine"
        case (false, .needsReview, _):
            tone = .danger
            title = user.headline
            reassurance = processState
        case (false, _, .critical):
            tone = .danger
            title = user.headline
            reassurance = behavior.isBehavior
                ? (processState)
                : (alert.detectedFilePath == nil
                    ? (processState)
                    : (fileStillPresent ? "Take a look now" : "It’s no longer on your Mac"))
        case (false, _, .warning):
            tone = .warning
            title = user.headline
            reassurance = "Probably fine, but worth a look"
        case (false, _, .safe):
            tone = .safe
            title = user.headline
            reassurance = "No action needed"
        }

        let didText: String
        if isContinuity && !isQuarantined {
            didText = "Recorded the protection status and reconnected."
        } else if isQuarantined {
            didText = "Moved it to Quarantine, where it can’t open or change anything. Nothing was deleted."
        } else if let receipt = alert.contributingSignals.first(where: { $0.metadata["rule"] == "ransomware_writer_containment" }) {
            didText = receipt.description
        } else if alert.contributingSignals.contains(where: { $0.metadata["response"] == "termination-requested" }) {
            didText = "Recorded the activity and requested process containment. The response record shows the outcome."
        } else if !fileStillPresent, alert.isFileRemovalFinding {
            didText = "Noticed it and kept watching. The file has since been removed."
        } else {
            switch user.severity {
            case .critical: didText = "Flagged it and kept watching. Nothing was deleted, so you decide what happens next."
            case .warning:  didText = "Made a note of it and kept watching."
            case .safe:     didText = "Checked it and found nothing to act on."
            }
        }

        let todo: String
        if isQuarantined {
            todo = "Nothing right now. If you don’t recognise the app, delete it."
        } else if !user.recommendedAction.isEmpty {
            todo = user.recommendedAction
        } else {
            todo = user.severity == .critical
                ? "Review the detected file before taking action."
                : "Nothing, unless this surprises you."
        }

        return SimpleAlertCopy(
            title: title,
            subline: "\(when) · \(reassurance)",
            status: status,
            tone: tone,
            whatHappened: user.explanation.isEmpty ? user.headline : user.explanation,
            whatNickDid: didText,
            whatToDo: todo,
            isHighRisk: user.severity == .critical && alert.hasProtectedEvidence,
            technicalSummary: technicalSummary(for: alert)
        )
    }

    static func technicalSummary(for alert: ThreatAlert) -> String {
        let rule = alert.contributingSignals.lazy
            .compactMap { $0.metadata["rule"] ?? $0.metadata["yaraRules"] }
            .first { !$0.isEmpty } ?? alert.title
        let confidence = "\(Int((alert.score * 100).rounded()))%"
        let signer: String
        switch alert.contributingSignals.lazy.compactMap(\.processInfo).first?.signingStatus {
        case .signed(let teamID, _)?: signer = teamID == "APPLE_PLATFORM" ? "Apple" : "Team \(teamID)"
        case .adHoc?:              signer = "ad-hoc"
        case .unsigned?:           signer = "unsigned"
        case .invalid?:            signer = "invalid signature"
        default:                   signer = "signer unknown"
        }
        return [rule, confidence, signer].joined(separator: " · ")
    }
}

private extension ThreatAlert {
    /// Only concrete file detections may claim that a file was removed.
    /// Exec/credential/behavior signals can carry a path for evidence, but
    /// that path is not a remediable detected file.
    var isFileRemovalFinding: Bool {
        contributingSignals.contains { signal in
            guard signal.fileInfo?.path.isEmpty == false else { return false }
            if signal.source == .yara || signal.source == .filesystem { return true }
            let kind = signal.metadata["detectionKind"] ?? ""
            return kind == "file-content"
                || signal.metadata["reason"] == "exact_hash_match"
                || signal.metadata["rule"] == "exact_hash_match"
        }
    }
}
