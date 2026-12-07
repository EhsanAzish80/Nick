import XCTest
import UserNotifications
@testable import Nick

@MainActor
final class NotificationDigestTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 100_000)

    func testCoalescedOccurrencesRefreshPendingDigestWithoutRestartingWindow() throws {
        let alert = fixture(count: 4)
        let request = request(for: alert)
        let updated = try XCTUnwrap(NotificationManager.silentDigestReplacement(for: fixture(id: alert.id, count: 6),
            existing: request, isPending: true, now: now.addingTimeInterval(120)))
        XCTAssertEqual(updated.identifier, request.identifier)
        XCTAssertEqual(updated.content.body, "3 updates from this app")
        XCTAssertEqual((updated.trigger as? UNTimeIntervalNotificationTrigger)?.timeInterval, 480)
        XCTAssertEqual(NotificationDigest(content: updated.content)?.deadline, now.addingTimeInterval(600))
        XCTAssertNil(updated.content.sound)
        XCTAssertEqual(updated.content.interruptionLevel, .passive)
        XCTAssertTrue(NotificationManager.foregroundOptions(for: updated.content).isEmpty)
    }

    func testDeliveredDigestRefreshIsSilentAndDoesNotScheduleAnotherDelivery() throws {
        let alert = fixture()
        let updated = try XCTUnwrap(NotificationManager.silentDigestReplacement(for: fixture(id: alert.id, count: 2),
            existing: request(for: alert), isPending: false, now: now.addingTimeInterval(600)))
        XCTAssertEqual(updated.content.body, "2 updates from this app")
        XCTAssertNil(updated.trigger)
        XCTAssertNil(updated.content.sound)
        XCTAssertTrue(NotificationManager.foregroundOptions(for: updated.content).isEmpty)
        XCTAssertEqual(updated.content.userInfo["alertID"] as? String, alert.id.uuidString)
    }

    func testMultipleIncidentsAggregateMonotonicallyAndDuplicateRefreshIsIgnored() throws {
        let first = fixture(), second = fixture()
        var digest = NotificationDigest(now: now)
        digest.record(first, allowNewIncident: true)
        digest.record(second, allowNewIncident: true)
        let original = request(for: first, digest: digest)
        let next = fixture(id: second.id, count: 3)
        let replacement = try XCTUnwrap(NotificationManager.silentDigestReplacement(for: next,
            existing: original, isPending: true, now: now))
        XCTAssertEqual(replacement.content.body, "4 updates from this app")
        XCTAssertNil(NotificationManager.silentDigestReplacement(for: next,
            existing: replacement, isPending: true, now: now))
        XCTAssertNil(NotificationManager.silentDigestReplacement(for: fixture(id: second.id, count: 2),
            existing: replacement, isPending: true, now: now))
    }

    func testARefreshCannotCreateAnEntryOrCrossAppOrWindowBoundaries() {
        let alert = fixture()
        let existing = request(for: alert)
        XCTAssertNil(NotificationManager.silentDigestReplacement(for: fixture(count: 2),
            existing: existing, isPending: false, now: now))
        XCTAssertNil(NotificationManager.silentDigestReplacement(for: fixture(id: alert.id, count: 2, thread: "other.app"),
            existing: existing, isPending: false, now: now))
        XCTAssertNil(NotificationManager.silentDigestReplacement(for: fixture(id: alert.id, count: 2),
            existing: existing, isPending: false, now: now, latestDigest: NotificationDigest(now: now)))
        let removed = UNNotificationRequest(identifier: UUID().uuidString, content: existing.content, trigger: nil)
        XCTAssertNil(NotificationManager.silentDigestReplacement(for: fixture(id: alert.id, count: 2),
            existing: removed, isPending: false, now: now))
    }

    func testRefreshRebasesOnNewerThreadStateRatherThanOverwritingAnotherIncident() throws {
        let first = fixture(), second = fixture()
        let existing = request(for: first)
        var latest = try XCTUnwrap(NotificationDigest(content: existing.content))
        latest.record(second, allowNewIncident: true)
        let replacement = try XCTUnwrap(NotificationManager.silentDigestReplacement(for: fixture(id: first.id, count: 2),
            existing: existing, isPending: true, now: now, latestDigest: latest))
        XCTAssertEqual(replacement.content.body, "3 updates from this app")
        XCTAssertEqual(NotificationDigest(content: replacement.content)?.occurrences.count, 2)
    }

    func testNewWindowDoesNotCountLifetimeOccurrencesAgainAndTrackingIsBounded() {
        var digest = NotificationDigest(now: now)
        digest.record(fixture(count: 900), allowNewIncident: true)
        XCTAssertEqual(digest.count, 1)
        for _ in 0..<NotificationDigest.maximumIncidents { digest.record(fixture(), allowNewIncident: true) }
        XCTAssertEqual(digest.occurrences.count, NotificationDigest.maximumIncidents)
        XCTAssertFalse(digest.hasExactCount)
        let content = UNMutableNotificationContent()
        digest.apply(to: content, singleBody: "One")
        XCTAssertEqual(content.body, "Updates from this app", "Do not invent a precise count after the tracking bound")
    }

    func testUntrackedIncidentCannotBorrowNewerCountsAndInterruptAlertCannotBecomeDigest() throws {
        let first = fixture()
        let existing = request(for: first)
        var latest = try XCTUnwrap(NotificationDigest(content: existing.content))
        latest.record(fixture(), allowNewIncident: true)
        XCTAssertNil(NotificationManager.silentDigestReplacement(for: fixture(), existing: existing,
            isPending: true, now: now, latestDigest: latest))
        let interrupt = ThreatSignal(source: .yara, severity: .high, title: "Confirmed threat",
            description: "Fixture", context: ThreatSignalContext(metadata: ["responsibleAppBundleID": "fixture.app"]))
        let confirmed = ThreatAlert(id: first.id, score: 0.9,
            content: AlertContent(title: interrupt.title, description: interrupt.description,
                severity: .high, recommendedAction: "Review"), contributingSignals: [interrupt],
            timestamp: now, occurrenceCount: 2)
        XCTAssertNil(NotificationManager.silentDigestReplacement(for: confirmed, existing: existing,
            isPending: false, now: now))
        XCTAssertNil(NotificationDigest(content: UNMutableNotificationContent()))
    }

    func testDigestRefreshIsReleasedOnlyAfterIncidentPersistence() throws {
        let store = IncidentStore(persistOnInit: false, now: { self.now })
        let first = store.ingest([fixture()])
        let id = try XCTUnwrap(first.newlyActionable.first?.id)
        store.markNotificationDelivered(alertID: id, at: now)
        let update = store.ingest([fixture()])
        let generation = try XCTUnwrap(update.outcomes.first?.generation)
        let queue = DurableIncidentNotificationQueue()
        queue.stageRefreshes(update.notificationRefreshes, for: generation)
        XCTAssertTrue(queue.confirmRefreshes(generation: generation - 1).isEmpty)
        let refreshed = try XCTUnwrap(queue.confirmRefreshes(generation: generation).first)
        XCTAssertEqual(refreshed.id, id)
        XCTAssertEqual(refreshed.occurrenceCount, 2)
        XCTAssertEqual(store.incidents.first?.alert.occurrenceCount, 2)
        XCTAssertEqual(store.incidents.first?.lastNotifiedAt, now)
    }

    private func request(for alert: ThreatAlert, digest: NotificationDigest? = nil) -> UNNotificationRequest {
        var state = digest ?? NotificationDigest(now: now)
        if digest == nil { state.record(alert, allowNewIncident: true) }
        let content = UNMutableNotificationContent()
        content.title = "Nick"
        content.threadIdentifier = "fixture.app"
        state.apply(to: content, singleBody: alert.title)
        return UNNotificationRequest(identifier: NotificationManager.digestIdentifier(for: "fixture.app"),
            content: content, trigger: UNTimeIntervalNotificationTrigger(timeInterval: 600, repeats: false))
    }

    private func fixture(id: UUID = UUID(), count: Int = 1, thread: String = "fixture.app") -> ThreatAlert {
        let signal = ThreatSignal(source: .process, severity: .medium, title: "Digest fixture",
            description: "Synthetic observation", context: ThreatSignalContext(metadata: [
                "reason": "review_only", "deliveryLevel": "inform", "responsibleAppBundleID": thread]))
        return ThreatAlert(id: id, score: 0.6,
            content: AlertContent(title: signal.title, description: signal.description,
                severity: .medium, recommendedAction: "Review"), contributingSignals: [signal],
            timestamp: now, occurrenceCount: count)
    }
}
