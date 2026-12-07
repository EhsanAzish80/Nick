import XCTest
@testable import Nick

@MainActor
final class NotificationDeliveryPolicyTests: XCTestCase {
    func testOrdinaryObservationsRespectEveryThreshold() {
        for severity in SignalSeverity.allCases where severity != .info {
            for threshold in SignalSeverity.allCases where threshold != .info {
                for reason in ["mass_file_rename", "credential_store_access", "mktemp_execute", "unsigned_launch_daemon"] {
                    let alert = fixture(severity: severity, metadata: ["reason": reason])
                    XCTAssertEqual(NotificationManager.meetsDeliveryThreshold(alert, threshold: threshold),
                        severity >= threshold, "\(reason): \(severity), threshold \(threshold)")
                }
            }
        }
    }

    func testSilentObservationStaysSilentAndExplicitInterruptDoesNotBypassThreshold() {
        XCTAssertFalse(NotificationManager.meetsDeliveryThreshold(
            fixture(severity: .critical, metadata: ["deliveryLevel": "silent"]), threshold: .low))
        XCTAssertFalse(NotificationManager.meetsDeliveryThreshold(
            fixture(metadata: ["deliveryLevel": "interrupt"]), threshold: .critical))
        XCTAssertFalse(NotificationManager.meetsDeliveryThreshold(fixture(severity: .info), threshold: .info))
    }

    func testEssentialNoticesRemainVisibleAtCriticalThreshold() {
        let fixtures = [
            fixture(source: .yara),
            fixture(metadata: ["reason": "exact_hash_match", "deliveryLevel": "silent"]),
            fixture(metadata: ["reason": "protection_continuity"]),
            fixture(metadata: ["endpointDecision": "deny"]),
            fixture(metadata: ["remediationStatus": "blocked"]),
            fixture(metadata: ["remediationStatus": "quarantined"]),
            fixture(metadata: ["remediationStatus": "quarantine-failed"]),
            fixture(metadata: ["rule": "nick_documented_uninstall"]),
            fixture(source: .avCapture, severity: .info, metadata: ["reason": "capture_device_active"])
        ]
        for alert in fixtures {
            XCTAssertTrue(NotificationManager.meetsDeliveryThreshold(alert, threshold: .critical))
        }
    }

    func testFilteringLeavesPersistedIncidentEvidenceAndActionsUnchanged() throws {
        let store = IncidentStore(persistOnInit: false)
        let alert = fixture(metadata: ["reason": "credential_store_access", "ruleTier": "protected"])
        _ = store.ingest([alert])
        let before = store.incidents
        XCTAssertFalse(NotificationManager.meetsDeliveryThreshold(alert, threshold: .critical))
        XCTAssertEqual(store.incidents, before)
        XCTAssertTrue(store.incidents.first?.alert.hasProtectedEvidence == true)
        XCTAssertEqual(store.incidents.first?.alert.occurrenceCount, 1)
    }

    private func fixture(source: MonitorType = .endpointSecurity, severity: SignalSeverity = .medium,
                         metadata: [String: String] = [:]) -> ThreatAlert {
        let signal = ThreatSignal(source: source, severity: severity, title: "Notification fixture",
            description: "Synthetic observation", context: ThreatSignalContext(metadata: metadata))
        return ThreatAlert(score: 0.6,
            content: AlertContent(title: signal.title, description: signal.description,
                severity: severity, recommendedAction: "Review"),
            contributingSignals: [signal], timestamp: signal.timestamp)
    }
}
