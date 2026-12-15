// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Foundation

// MARK: - ThreatAlert

/// A correlated, high-confidence threat event produced by `ThreatCorrelator`.
///
/// An alert is synthesised from one or more raw `ThreatSignal` values that
/// collectively satisfy a `CorrelationRule`. The `score` (0–1) reflects the
/// confidence of the rule that fired.
struct ThreatAlert: Identifiable, Sendable, Codable, Equatable {

    /// Stable UUID assigned at creation time.
    let id: UUID

    /// Normalised confidence score in the range [0, 1]. 1.0 = certainty.
    let score: Double

    /// Short human-readable title describing the threat scenario.
    let title: String

    /// Detailed explanation of why this alert was raised.
    let description: String

    /// The most severe signal's severity, promoted where the rule demands it.
    let severity: SignalSeverity

    /// Raw signals that contributed to this alert.
    let contributingSignals: [ThreatSignal]

    /// When the correlation was computed.
    let timestamp: Date

    /// Suggested remediation step for the user.
    let recommendedAction: String

    /// Plain-English explanation generated locally by `AlertExplainer`.
    /// `nil` until the explanation pipeline has run.
    var explanation: String?

    /// First and most recent observation of this logical incident. These values
    /// let the UI group repeat detections without presenting each scan as a new threat.
    let firstSeen: Date
    let lastSeen: Date

    /// Number of times the same evidence-backed incident has been observed.
    let occurrenceCount: Int

    static let observationPressureDescription = "Nick dropped some optional credential-access observations because the analysis queue was full. Credential-access enforcement was unchanged."
    static let observationPressureAction = "Review the recorded load if this repeats. This event does not indicate a protection restart."

    /// Presentation only: old persisted incidents keep their original evidence,
    /// identifiers and lifecycle. Mixed real-gap evidence keeps gap wording.
    var isCredentialObservationPressureOnly: Bool {
        !contributingSignals.isEmpty && contributingSignals.allSatisfy {
            $0.metadata["rule"] == "credential_observation_pressure"
                && $0.metadata["analysisDropped"] == "true"
                && $0.metadata["enforcementUnchanged"] == "true"
        }
    }

    /// Recognizes only the obsolete timestamp-only assessment, not an actual
    /// Apple update result, malware detection or a mixed hardening incident.
    var isLegacyXProtectAgeOnly: Bool {
        title == "System hardening misconfiguration" && severity == .medium
            && !contributingSignals.isEmpty && contributingSignals.allSatisfy {
                $0.source == .systemAudit && $0.processInfo == nil
                    && Set($0.metadata.keys) == ["check", "value"]
                    && $0.metadata["check"] == "xprotect"
                    && $0.metadata["value"]?.range(of: #"^Version [0-9]+ \(updated [0-9]+d ago\)$"#, options: .regularExpression) != nil
            }
    }

    var presentationTitle: String {
        isLegacyXProtectAgeOnly ? "Earlier XProtect age assessment" : title
    }

    var presentationRecommendedAction: String {
        isLegacyXProtectAgeOnly
            ? "Review the current XProtect check in System Audit. The earlier file-age assessment did not verify whether Apple offered an update."
            : recommendedAction
    }

    var presentationExplanation: String {
        if isLegacyXProtectAgeOnly {
            return "An earlier Nick version used a local file timestamp to infer that XProtect was outdated. That timestamp did not establish an available update or a security misconfiguration. The original record is retained; see System Audit for the current Apple update check."
        }
        if !contributingSignals.isEmpty && contributingSignals.allSatisfy({ $0.source == .systemAudit }) {
            return description + " " + recommendedAction
        }
        return isCredentialObservationPressureOnly
            ? Self.observationPressureDescription + " " + Self.observationPressureAction
            : explanation ?? description
    }

    // MARK: - Init

    init(
        id: UUID = UUID(),
        score: Double,
        content: AlertContent,
        contributingSignals: [ThreatSignal],
        timestamp: Date = Date(),
        firstSeen: Date? = nil,
        lastSeen: Date? = nil,
        occurrenceCount: Int = 1
    ) {
        self.id = id
        self.score = max(0, min(1, score)) // clamp to [0, 1]
        self.title = content.title
        self.description = content.description
        self.severity = content.severity
        self.contributingSignals = contributingSignals
        self.timestamp = timestamp
        self.recommendedAction = content.recommendedAction
        self.explanation = content.explanation
        let evidenceDates = contributingSignals.map(\.timestamp)
        let earliestEvidence = evidenceDates.min() ?? timestamp
        let latestEvidence = evidenceDates.max() ?? timestamp
        self.firstSeen = min(firstSeen ?? timestamp, earliestEvidence)
        self.lastSeen = max(lastSeen ?? timestamp, latestEvidence)
        self.occurrenceCount = max(1, occurrenceCount)
    }

    /// Returns a copy of this alert with a different severity level.
    ///
    /// Used by `ThreatCorrelator` to apply trusted-process severity downgrade
    /// after correlation, without mutating the original value.
    func with(severity: SignalSeverity) -> ThreatAlert {
        ThreatAlert(
            id: self.id,
            score: self.score,
            content: AlertContent(
                title: self.title,
                description: self.description,
                severity: severity,
                recommendedAction: self.recommendedAction,
                explanation: self.explanation
            ),
            contributingSignals: self.contributingSignals,
            timestamp: self.timestamp,
            firstSeen: self.firstSeen,
            lastSeen: self.lastSeen,
            occurrenceCount: self.occurrenceCount
        )
    }

    /// Stable key that identifies the same logical threat scenario across scan runs.
    ///
    /// The key deliberately includes executable identity, behavior, file evidence,
    /// ancestry, and network destination. Process names alone are not identities and
    /// would incorrectly merge unrelated shell/developer activity.
    var deduplicationKey: String {
        let evidence = contributingSignals.map(Self.signalFingerprint).sorted()
        return ([title.lowercased()] + evidence).joined(separator: "||")
    }

    /// The most specific on-disk evidence supplied by a monitor.
    var detectedFilePath: String? {
        for signal in contributingSignals {
            if let path = signal.fileInfo?.path, !path.isEmpty { return path }
            if let path = signal.metadata["script_path"], !path.isEmpty { return path }
            if let path = signal.metadata["path"], !path.isEmpty { return path }
        }
        return nil
    }

    /// File remediation is deliberately narrower than general on-disk evidence.
    /// Behavior findings describe an execution, not suspicious contents at the
    /// executable path, and must never turn a platform binary into a Trash target.
    private var remediableFile: FileInfo? {
        for signal in contributingSignals {
            let isBehavior = signal.metadata["class"] == "behavior"
                || signal.metadata["detectionKind"]?.hasSuffix("-behavior") == true
            guard !isBehavior, let file = signal.fileInfo else { continue }
            let path = URL(fileURLWithPath: file.path).standardizedFileURL.path
            guard !LOLBinExecutionPolicy.isProtectedSystemPath(path) else { continue }
            if case .signed(let teamID, _) = file.signingStatus, teamID == "APPLE_PLATFORM" {
                continue
            }
            if let process = signal.processInfo,
               process.path == path,
               case .signed(let teamID, _) = process.signingStatus,
               teamID == "APPLE_PLATFORM" {
                continue
            }
            return file
        }
        return nil
    }

    var remediableFilePath: String? {
        remediableFile.map { URL(fileURLWithPath: $0.path).standardizedFileURL.path }
    }

    /// Keep path and digest from the same signal. Older findings without a
    /// content digest can still be reviewed or scanned again.
    var reviewedQuarantineTarget: (path: String, sha256: String)? {
        guard let file = remediableFile, file.path.hasPrefix("/"),
              let digest = file.sha256Hash?.lowercased(), digest.utf8.count == 64,
              digest.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) })
        else { return nil }
        return (URL(fileURLWithPath: file.path).standardizedFileURL.path, digest)
    }

    /// Evidence protected by policy must remain visible even when consumer copy
    /// would otherwise classify a familiar developer or system workflow as safe.
    var hasProtectedEvidence: Bool {
        contributingSignals.contains {
            EvidenceRulePolicy.tier(for: $0, ruleClass: EvidenceRuleClass(signal: $0))
                == .protectedDetection
        }
    }

    /// One presentation boundary shared by Simple, Home and the menu-bar badge.
    /// A protected finding is never hidden by plain-language severity mapping.
    var isUserVisibleFinding: Bool {
        hasProtectedEvidence
            || UserFacingAlertBuilder.shared.build(from: self).severity != .safe
    }

    /// Manual containment requires a critical finding and the original actor's
    /// exact identity. Older incidents without this evidence remain reviewable.
    var manualProcessTarget: ManualProcessTarget? {
        guard let target = ManualProcessTarget(contributingSignals.first?.processInfo),
              !contributingSignals.contains(where: { $0.source == .avCapture }),
              UserFacingAlertBuilder.shared.build(from: self).severity == .critical else { return nil }
        return target
    }

    /// Revalidates the evidence captured by this incident. The closures make
    /// lifecycle behavior deterministic in tests and avoid treating a snapshot
    /// from an earlier scan as proof that a process or file still exists.
    func evidenceState(
        fileExists: (String) -> Bool = { FileManager.default.fileExists(atPath: $0) },
        processIsRunning: (NickProcessInfo) -> Bool = { expected in
            guard let current = ProcessScanner.quickInfo(pid: expected.pid) else { return false }
            let samePath = expected.path.isEmpty || current.path.isEmpty
                || URL(fileURLWithPath: current.path).standardizedFileURL.path
                    == URL(fileURLWithPath: expected.path).standardizedFileURL.path
            let sameName = expected.name.isEmpty
                || current.name.caseInsensitiveCompare(expected.name) == .orderedSame
            let sameStart = expected.startTime == nil || current.startTime == nil
                || abs(current.startTime!.timeIntervalSince(expected.startTime!)) < 1
            return samePath && sameName && sameStart
        }
    ) -> AlertEvidenceState {
        // Pending FIM records require an explicit authenticated acknowledgement,
        // including deletion violations whose pathname no longer exists.
        if contributingSignals.contains(where: { $0.metadata["fimStatus"] == "pending" }) {
            return .historical
        }
        // A denied tamper operation is durable evidence of a completed block.
        // The protected destination may intentionally not exist, so path
        // revalidation must not demote the incident to non-actionable history.
        if isTamperEvidence {
            return .historical
        }
        if let path = detectedFilePath {
            return fileExists(path) ? .fileAvailable(path) : .fileNoLongerExists(path)
        }

        let processEvidence = contributingSignals.compactMap(\.processInfo)
        if !processEvidence.isEmpty {
            return processEvidence.contains(where: processIsRunning) ? .processActive : .processEnded
        }
        return .historical
    }

    /// Returns one incident containing the newest evidence and an incremented
    /// occurrence count while preserving the original identity and first-seen time.
    func mergingOccurrence(_ newer: ThreatAlert) -> ThreatAlert {
        let reclassifiedAsObserved = !hasProtectedEvidence && !newer.contributingSignals.isEmpty
            && newer.contributingSignals.allSatisfy {
                $0.metadata["ruleTier"] == "observed" && $0.metadata["deliveryLevel"] == "silent"
            }
        let preferred = reclassifiedAsObserved || newer.severity >= severity ? newer : self
        return ThreatAlert(
            id: id,
            score: reclassifiedAsObserved ? newer.score : max(score, newer.score),
            content: AlertContent(
                title: preferred.title,
                description: preferred.description,
                severity: reclassifiedAsObserved ? newer.severity : max(severity, newer.severity),
                recommendedAction: preferred.recommendedAction,
                explanation: preferred.explanation
            ),
            contributingSignals: newer.contributingSignals,
            timestamp: firstSeen,
            firstSeen: min(firstSeen, newer.firstSeen),
            lastSeen: max(lastSeen, newer.lastSeen),
            occurrenceCount: occurrenceCount + max(1, newer.occurrenceCount)
        )
    }

    /// Coalesces two monitors describing the same event while retaining both
    /// evidence sets. This is used for the FIM + BTM views of one launch-item
    /// installation; it must not discard the stronger monitor's tier metadata.
    func mergingRelatedEvidence(_ newer: ThreatAlert) -> ThreatAlert {
        let preferred = newer.severity >= severity ? newer : self
        var seen = Set<UUID>()
        let combinedSignals = (contributingSignals + newer.contributingSignals).filter {
            seen.insert($0.id).inserted
        }
        return ThreatAlert(
            id: id,
            score: max(score, newer.score),
            content: AlertContent(
                title: preferred.title,
                description: preferred.description,
                severity: max(severity, newer.severity),
                recommendedAction: preferred.recommendedAction,
                explanation: preferred.explanation ?? explanation
            ),
            contributingSignals: combinedSignals,
            timestamp: firstSeen,
            firstSeen: min(firstSeen, newer.firstSeen),
            lastSeen: max(lastSeen, newer.lastSeen),
            occurrenceCount: occurrenceCount + max(1, newer.occurrenceCount)
        )
    }

    /// Records a lifecycle transition (for example capture active -> inactive)
    /// while retaining the incident identity and historical risk peak. Unlike a
    /// normal coalesced occurrence, the newest content is always displayed: an
    /// inactive device must not leave an "active" headline behind merely because
    /// the activation carried a higher severity.
    func mergingLifecycleTransition(_ newer: ThreatAlert) -> ThreatAlert {
        ThreatAlert(
            id: id,
            score: max(score, newer.score),
            content: AlertContent(
                title: newer.title,
                description: newer.description,
                severity: newer.severity,
                recommendedAction: newer.recommendedAction,
                explanation: newer.explanation ?? explanation
            ),
            contributingSignals: newer.contributingSignals,
            timestamp: firstSeen,
            firstSeen: min(firstSeen, newer.firstSeen),
            lastSeen: max(lastSeen, newer.lastSeen),
            occurrenceCount: occurrenceCount + max(1, newer.occurrenceCount)
        )
    }

    func withOccurrenceCount(_ count: Int) -> ThreatAlert {
        ThreatAlert(
            id: id,
            score: score,
            content: AlertContent(
                title: title,
                description: description,
                severity: severity,
                recommendedAction: recommendedAction,
                explanation: explanation
            ),
            contributingSignals: contributingSignals,
            timestamp: timestamp,
            firstSeen: firstSeen,
            lastSeen: lastSeen,
            occurrenceCount: max(1, count)
        )
    }

    func withQuarantineFailure(_ failure: QuarantineFailure) -> ThreatAlert {
        let updatedSignals = contributingSignals.map { signal -> ThreatSignal in
            var metadata = signal.metadata
            metadata["remediationStatus"] = failure.reason == .fileGone ? "file-gone" : "quarantine-failed"
            metadata["remediationFailureReason"] = failure.reason.rawValue
            metadata["remediationStatusLine"] = failure.statusLine
            metadata["remediationGuidance"] = failure.guidance
            metadata["remediationErrorDomain"] = failure.errorDomain
            metadata["remediationErrorCode"] = String(failure.errorCode)
            if let volumeName = failure.volumeName { metadata["remediationVolumeName"] = volumeName }
            return ThreatSignal(
                id: signal.id,
                source: signal.source,
                severity: signal.severity,
                timestamp: signal.timestamp,
                title: signal.title,
                description: signal.description,
                context: ThreatSignalContext(
                    processInfo: signal.processInfo,
                    networkInfo: signal.networkInfo,
                    fileInfo: signal.fileInfo,
                    metadata: metadata
                )
            )
        }
        return ThreatAlert(
            id: id,
            score: score,
            content: AlertContent(
                title: title,
                description: description,
                severity: severity,
                recommendedAction: failure.guidance,
                explanation: "\(failure.statusLine). \(failure.guidance)"
            ),
            contributingSignals: updatedSignals,
            timestamp: timestamp,
            firstSeen: firstSeen,
            lastSeen: lastSeen,
            occurrenceCount: occurrenceCount
        )
    }

    func clearingQuarantineFailure() -> ThreatAlert {
        let cleanedSignals = contributingSignals.map { signal -> ThreatSignal in
            let keys = signal.metadata.keys.filter { $0.hasPrefix("remediation") }
            var metadata = signal.metadata
            keys.forEach { metadata.removeValue(forKey: $0) }
            return ThreatSignal(
                id: signal.id, source: signal.source, severity: signal.severity,
                timestamp: signal.timestamp, title: signal.title, description: signal.description,
                context: ThreatSignalContext(
                    processInfo: signal.processInfo, networkInfo: signal.networkInfo,
                    fileInfo: signal.fileInfo, metadata: metadata
                )
            )
        }
        return ThreatAlert(
            id: id, score: score,
            content: AlertContent(
                title: title, description: description, severity: severity,
                recommendedAction: "The file was moved to quarantine.", explanation: explanation
            ),
            contributingSignals: cleanedSignals, timestamp: timestamp,
            firstSeen: firstSeen, lastSeen: lastSeen, occurrenceCount: occurrenceCount
        )
    }

    private static func signalFingerprint(_ signal: ThreatSignal) -> String {
        var parts = [
            signal.source.rawValue.lowercased(),
            (signal.metadata["reason"] ?? signal.title).lowercased()
        ]
        if let process = signal.processInfo {
            let signer: String
            if case .signed(let teamID, _) = process.signingStatus {
                signer = teamID.lowercased()
            } else {
                signer = String(describing: process.signingStatus).lowercased()
            }
            parts += [
                signer,
                normalizedPath(process.path),
                process.name.lowercased(),
                (process.parentName ?? "").lowercased()
            ]
        }
        if let file = signal.fileInfo {
            parts += [file.sha256Hash?.lowercased() ?? normalizedPath(file.path)]
        } else if let path = signal.metadata["script_path"] ?? signal.metadata["path"] {
            parts += [normalizedPath(path)]
        }
        if let operation = signal.metadata["tamperOperation"] {
            parts += [operation.lowercased()]
        }
        if let target = signal.metadata["tamperTarget"] {
            parts += [normalizedPath(target)]
        }
        if let network = signal.networkInfo {
            parts += [
                network.remoteAddress?.lowercased() ?? "local",
                network.remotePort.map { String($0) } ?? "none",
                network.transportProtocol.rawValue.lowercased()
            ]
        }
        return parts.joined(separator: "|")
    }

    private static func normalizedPath(_ path: String) -> String {
        guard !path.isEmpty else { return "" }
        return URL(fileURLWithPath: path).standardizedFileURL.path.lowercased()
    }

    private enum CodingKeys: String, CodingKey {
        case id, score, title, description, severity, contributingSignals
        case timestamp, recommendedAction, explanation
        case firstSeen, lastSeen, occurrenceCount
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(UUID.self, forKey: .id)
        score = try container.decode(Double.self, forKey: .score)
        title = try container.decode(String.self, forKey: .title)
        description = try container.decode(String.self, forKey: .description)
        severity = try container.decode(SignalSeverity.self, forKey: .severity)
        contributingSignals = try container.decode([ThreatSignal].self, forKey: .contributingSignals)
        timestamp = try container.decode(Date.self, forKey: .timestamp)
        recommendedAction = try container.decode(String.self, forKey: .recommendedAction)
        explanation = try container.decodeIfPresent(String.self, forKey: .explanation)
        firstSeen = try container.decodeIfPresent(Date.self, forKey: .firstSeen) ?? timestamp
        lastSeen = try container.decodeIfPresent(Date.self, forKey: .lastSeen) ?? timestamp
        occurrenceCount = max(1, try container.decodeIfPresent(Int.self, forKey: .occurrenceCount) ?? 1)
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id, forKey: .id)
        try container.encode(score, forKey: .score)
        try container.encode(title, forKey: .title)
        try container.encode(description, forKey: .description)
        try container.encode(severity, forKey: .severity)
        try container.encode(contributingSignals, forKey: .contributingSignals)
        try container.encode(timestamp, forKey: .timestamp)
        try container.encode(recommendedAction, forKey: .recommendedAction)
        try container.encodeIfPresent(explanation, forKey: .explanation)
        try container.encode(firstSeen, forKey: .firstSeen)
        try container.encode(lastSeen, forKey: .lastSeen)
        try container.encode(occurrenceCount, forKey: .occurrenceCount)
    }
}

// MARK: - AlertEvidenceState

/// Current actionability of evidence attached to a persisted alert.
enum AlertEvidenceState: Equatable {
    case fileAvailable(String)
    case fileNoLongerExists(String)
    case processActive
    case processEnded
    case historical

    var isActionable: Bool {
        switch self {
        case .fileAvailable, .processActive: true
        case .fileNoLongerExists, .processEnded, .historical: false
        }
    }

    var endedMessage: String? {
        switch self {
        case .fileNoLongerExists:
            "The detected file is no longer on this Mac. No file action is needed."
        case .processEnded:
            "The process has ended. This incident is kept as history, but there is nothing running to terminate."
        case .historical:
            "This is historical evidence. Nick cannot verify a current file or process for it."
        case .fileAvailable, .processActive:
            nil
        }
    }
}

// MARK: - AlertContent

/// Groups the five descriptive fields of a `ThreatAlert` into a single parameter,
/// reducing the initialiser's parameter count to satisfy the 7-parameter limit.
struct AlertContent: Sendable {
    let title: String
    let description: String
    let severity: SignalSeverity
    let recommendedAction: String
    var explanation: String?

    init(
        title: String,
        description: String,
        severity: SignalSeverity,
        recommendedAction: String,
        explanation: String? = nil
    ) {
        self.title = title
        self.description = description
        self.severity = severity
        self.recommendedAction = recommendedAction
        self.explanation = explanation
    }
}
