import Foundation
@testable import Nick

/// Synthetic state only. Future storage adapters must preserve the decoded
/// snapshot, not assume Set encodings have a canonical byte order.
enum IncidentStoreReferenceFixture {
    static let now = Date(timeIntervalSince1970: 2_000_000_000)
    static func id(_ number: Int) -> UUID {
        UUID(uuidString: String(format: "00000000-0000-0000-0000-%012X", number))!
    }
    static func date(_ offset: TimeInterval) -> Date { now.addingTimeInterval(offset) }

    static func snapshot() -> IncidentStoreSnapshot {
        let incidents = (0..<4).map { index -> SecurityIncident in
            let severity: SignalSeverity = index == 0 ? .high : (index == 3 ? .low : .medium)
            let rule = "fixture.reference.\(index)"
            let signal = ThreatSignal(id: id(100 + index), source: .endpointSecurity,
                severity: severity, timestamp: date(-Double(index)),
                title: "Synthetic reference \(index)", description: "No real activity or user data",
                context: .init(metadata: ["rule": rule, "ruleTier": index == 0 ? "protected" : "review"]))
            let evidence = Evidence(id: signal.id, source: signal.source,
                subject: .init(kind: .file, stableIdentifier: "fixture.subject.\(index)"),
                fileIdentity: .init(path: "/synthetic/reference/\(index)", deviceID: 1,
                    inode: UInt64(index + 1), modificationTime: date(-100).timeIntervalSince1970,
                    sha256Hash: String(repeating: "a", count: 64), sizeBytes: 128, entropy: 1.25),
                severity: severity, ruleClass: index == 0 ? .integrity : .behavior,
                ruleID: rule, ruleTier: index == 0 ? .protectedDetection : .review,
                lifecycle: .init(verdict: index == 3 ? .quarantined : .unreviewed,
                    actor: index == 3 ? .user : .automatic, timestamp: date(-20)),
                timestamps: .init(observedAt: signal.timestamp, firstSeen: date(-100), lastSeen: signal.timestamp),
                title: signal.title, summary: signal.description, metadata: signal.metadata)
            let alert = ThreatAlert(id: id(200 + index), score: index == 0 ? 0.9 : 0.35,
                content: .init(title: signal.title, description: signal.description,
                    severity: severity, recommendedAction: "Synthetic reference only", explanation: "Fixture explanation"),
                contributingSignals: [signal], timestamp: signal.timestamp,
                firstSeen: date(-100), lastSeen: signal.timestamp, occurrenceCount: index + 3)
            var action = IncidentActionRecord(action: index == 0 ? .detected : .reviewed,
                actor: index == 0 ? .automatic : .user, timestamp: date(-40), detail: "Fixture action")
            action.recordOccurrence(at: date(-30))
            var incident = SecurityIncident(id: id(300 + index), key: "fixture.incident.\(index)",
                alert: alert, evidence: [evidence], state: index == 0 ? .new : (index == 3 ? .resolved : .reviewed),
                actions: [action], isVisible: true, previouslyDismissedAt: index == 0 ? date(-90) : nil,
                reopenedAfterState: index == 0 ? .resolved : nil,
                reopenedAfterAt: index == 0 ? date(-10) : nil, lastNotifiedAt: date(-5))
            if index == 1 { incident.notificationPreferenceContext = "fixture.notification-context" }
            return incident
        }
        return IncidentStoreSnapshot(incidents: incidents,
            dismissalTombstones: [.init(incidentKey: "fixture.dismissed", alertDeduplicationKey: "fixture.dismissal-key",
                dismissedAt: date(-10), occurrenceCountAtDismissal: 7)],
            expectedCooldowns: ["fixture.cooldown": date(600).timeIntervalSince1970], evictedIncidentCount: 9,
            learnedReviewEntries: [.init(id: id(400), teamID: "FIXTURETEAM", signingIdentifier: "invalid.fixture",
                ruleID: "fixture.review", contextKey: "fixture.context", reason: "Synthetic retained learning history",
                createdAt: date(-200), lastConfirmedAt: date(-100), expiresAt: date(600),
                confirmedIncidentIDs: [id(301), id(302)])],
            networkIngestCursor: .init(initializedAt: date(-300), deliveredEventIDs: [id(500), id(501)]))
    }

    static func encode(_ snapshot: IncidentStoreSnapshot) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(snapshot)
    }
}
