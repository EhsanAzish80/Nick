import XCTest
import Observation
@testable import Nick

@MainActor
final class NotificationNavigationRequestTests: XCTestCase {
    func testRequestSurvivesUntilAReceiverExistsAndIsConsumedOnce() {
        let request = NotificationNavigationRequest()
        let id = UUID()
        request.request(id)
        XCTAssertEqual(request.alertID, id)
        XCTAssertEqual(request.take(), id)
        XCTAssertNil(request.take())
    }

    func testLatestRequestWinsAndGenericOpenClearsStaleIntent() {
        let request = NotificationNavigationRequest()
        request.request(UUID())
        let latest = UUID()
        request.request(latest)
        XCTAssertEqual(request.take(), latest)
        request.request(latest)
        request.request(nil)
        XCTAssertNil(request.take())
    }

    func testRequestChangesRemainObservableAfterInitialConsumption() async {
        let request = NotificationNavigationRequest()
        let changed = expectation(description: "Next user request is observable")
        withObservationTracking { _ = request.alertID } onChange: { changed.fulfill() }
        request.request(UUID())
        XCTAssertNotNil(request.take())
        await fulfillment(of: [changed], timeout: 1)
    }

    func testIncidentRequestIsRetainedUntilDurableSnapshotArrives() throws {
        let suite = "NickNotificationNavigationTests.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let engine = SecurityEngine(incidentSeenDefaults: defaults)
        let id = UUID()
        engine.pendingNotificationAlertID = id
        XCTAssertNil(engine.takePendingNotificationAlert())
        XCTAssertEqual(engine.pendingNotificationAlertID, id)
        let alert = ThreatAlert(id: id, score: 0.8,
            content: .init(title: "Synthetic notification", description: "Test-only record", severity: .high,
                           recommendedAction: "Review"),
            contributingSignals: [.init(source: .endpointSecurity, severity: .high,
                title: "Synthetic", description: "No live event", context: .init(metadata: ["ruleTier": "protected"]))])
        let incident = SecurityIncident(key: "synthetic-notification", alert: alert,
            evidence: alert.contributingSignals.map(Evidence.init(signal:)), state: .new)
        let payload = try JSONEncoder().encode(IncidentStoreSnapshot(incidents: [incident],
            dismissalTombstones: [], expectedCooldowns: [:]))
        try engine.installPrivilegedIncidentStore(payload: payload, persistence: { _, _, _ in },
            authorizer: { _, _ in .approved(IncidentActionApproval(authorizationExternalForm: nil)) },
            removeLegacyState: false)
        XCTAssertEqual(engine.pendingNotificationAlert?.id, id)
        XCTAssertEqual(engine.takePendingNotificationAlert()?.id, id)
        XCTAssertNil(engine.takePendingNotificationAlert())
        XCTAssertEqual(engine.displayStatus(for: alert), .needsReview,
                       "Opening a notification must not acknowledge its protected finding")
    }
}
