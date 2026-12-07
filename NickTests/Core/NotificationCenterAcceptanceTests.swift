import XCTest
import UserNotifications
@testable import Nick

/// Local OS acceptance, not a mock delivery receipt or installed-build claim.
/// Never requests permission, changes persisted settings, or removes real entries.
@MainActor
final class NotificationCenterAcceptanceTests: XCTestCase {
    func testPendingAndDeliveredDigestRefreshAndDismissalOnRealCenter() async throws {
        let center = try await authorizedCenter()
        let manager = NotificationManager.shared
        let threshold = manager.notificationThreshold
        manager.notificationThreshold = .medium
        defer { manager.notificationThreshold = threshold }
        let thread = "nick.synthetic.acceptance." + UUID().uuidString
        let first = fixture(thread: thread)
        let identifier = NotificationManager.digestIdentifier(for: thread)
        defer { removeOwnEntries([identifier], center: center) }
        let accepted = await manager.send(for: first)
        XCTAssertTrue(accepted)
        let initialRequests = await center.pendingNotificationRequests()
        let initial = try XCTUnwrap(initialRequests.first { $0.identifier == identifier })
        let initialDigest = try XCTUnwrap(NotificationDigest(content: initial.content))
        await manager.refreshDelivered(for: fixture(id: first.id, count: 3, thread: thread))
        let refreshedRequests = await center.pendingNotificationRequests()
        let pending = try XCTUnwrap(refreshedRequests.first { $0.identifier == identifier })
        XCTAssertEqual(NotificationDigest(content: pending.content)?.count, 3)
        XCTAssertEqual(NotificationDigest(content: pending.content)?.deadline, initialDigest.deadline)
        XCTAssertNil(pending.content.sound)
        XCTAssertEqual(pending.content.interruptionLevel, .passive)

        // Expedite only this synthetic OS request, rather than waiting ten minutes.
        // Product window metadata is kept unchanged; production scheduling is not edited.
        center.removePendingNotificationRequests(withIdentifiers: [identifier])
        let content = try XCTUnwrap(pending.content.mutableCopy() as? UNMutableNotificationContent)
        content.title = "Nick diagnostic notification — synthetic, no threat"
        try await center.add(.init(identifier: identifier, content: content,
            trigger: UNTimeIntervalNotificationTrigger(timeInterval: 1, repeats: false)))
        _ = try await delivered(identifier, center: center)
        await manager.refreshDelivered(for: fixture(id: first.id, count: 5, thread: thread))
        let updated = try await delivered(identifier, center: center, count: 5)
        XCTAssertEqual(updated.content.body, "5 updates from this app")
        XCTAssertNil(updated.content.sound)
        XCTAssertEqual(updated.content.interruptionLevel, .passive)
        XCTAssertTrue(NotificationManager.foregroundOptions(for: updated.content).isEmpty)
        let deliveredEntries = await center.deliveredNotifications()
        XCTAssertEqual(deliveredEntries.filter { $0.request.identifier == identifier }.count, 1)
        removeOwnEntries([identifier], center: center)
        for _ in 0..<50 {
            if !(await center.deliveredNotifications()).contains(where: { $0.request.identifier == identifier }) { break }
            try await Task.sleep(for: .milliseconds(100))
        }
        await manager.refreshDelivered(for: fixture(id: first.id, count: 6, thread: thread))
        let afterDismissal = await center.deliveredNotifications()
        let pendingAfterDismissal = await center.pendingNotificationRequests()
        XCTAssertFalse(afterDismissal.contains { $0.request.identifier == identifier })
        XCTAssertFalse(pendingAfterDismissal.contains { $0.identifier == identifier })
    }

    func testCriticalThresholdFiltersRoutineDeliveryBeforeOSSubmission() async throws {
        let center = try await authorizedCenter()
        let manager = NotificationManager.shared
        let threshold = manager.notificationThreshold
        manager.notificationThreshold = .critical
        defer { manager.notificationThreshold = threshold }
        let thread = "nick.synthetic.threshold." + UUID().uuidString
        let identifier = NotificationManager.digestIdentifier(for: thread)
        defer { removeOwnEntries([identifier], center: center) }
        let accepted = await manager.send(for: fixture(thread: thread))
        XCTAssertFalse(accepted)
        let pending = await center.pendingNotificationRequests()
        let delivered = await center.deliveredNotifications()
        XCTAssertFalse(pending.contains { $0.identifier == identifier })
        XCTAssertFalse(delivered.contains { $0.request.identifier == identifier })
    }

    func testDeliveredProtectedCountReplacesOnlyItsOwnEntrySilently() async throws {
        let center = try await authorizedCenter()
        let id = UUID()
        let identifier = id.uuidString
        defer { removeOwnEntries([identifier], center: center) }
        let signal = ThreatSignal(source: .endpointSecurity, severity: .high,
            title: "Nick diagnostic notification — synthetic, no threat", description: "No filesystem operation performed",
            context: ThreatSignalContext(metadata: ["reason": "endpoint_tamper_observed", "tamperOperation": "unlink",
                                                    "deliveryLevel": "interrupt", "ruleTier": "protected"]))
        let alert = ThreatAlert(id: id, score: 0.9,
            content: AlertContent(title: signal.title, description: signal.description, severity: .high, recommendedAction: "No action needed"),
            contributingSignals: [signal], timestamp: Date(), occurrenceCount: 3)
        let content = UNMutableNotificationContent()
        content.title = signal.title
        content.body = "Synthetic count fixture — no threat"
        content.interruptionLevel = .passive
        content.userInfo = ["alertID": identifier, "nickOccurrenceCount": 1]
        try await center.add(.init(identifier: identifier, content: content,
            trigger: UNTimeIntervalNotificationTrigger(timeInterval: 1, repeats: false)))
        _ = try await delivered(identifier, center: center)
        await NotificationManager.shared.refreshDelivered(for: alert)
        let replacement = try await delivered(identifier, center: center, count: 3)
        XCTAssertTrue(replacement.content.body.contains("attempted 3 times"))
        XCTAssertNil(replacement.content.sound)
        XCTAssertEqual(replacement.content.interruptionLevel, .passive)
        XCTAssertTrue(NotificationManager.foregroundOptions(for: replacement.content).isEmpty)
        let entries = await center.deliveredNotifications()
        XCTAssertEqual(entries.filter { $0.request.identifier == identifier }.count, 1)
    }

    private func authorizedCenter() async throws -> UNUserNotificationCenter {
        // Hosted CI has no interactive notification authorization. A skip must
        // remain visible and must never be reported as OS acceptance evidence.
        guard ProcessInfo.processInfo.environment["CI"] == nil else { throw XCTSkip("Interactive OS notification acceptance is local only") }
        let center = UNUserNotificationCenter.current()
        let settings = await center.notificationSettings()
        guard (settings.authorizationStatus == .authorized || settings.authorizationStatus == .provisional),
              settings.alertStyle != .none else { throw XCTSkip("Existing notification authorization/style unavailable; no permission changes") }
        return center
    }

    private func delivered(_ id: String, center: UNUserNotificationCenter, count: Int? = nil) async throws -> UNNotificationRequest {
        for _ in 0..<100 {
            let entries = await center.deliveredNotifications()
            if let request = entries.first(where: { $0.request.identifier == id })?.request,
               count == nil || (NotificationDigest(content: request.content)?.count
                    ?? request.content.userInfo["nickOccurrenceCount"] as? Int) == count { return request }
            try await Task.sleep(for: .milliseconds(100))
        }
        XCTFail("Synthetic OS notification was not observed; not a pass")
        throw CocoaError(.fileReadUnknown)
    }

    private func removeOwnEntries(_ ids: [String], center: UNUserNotificationCenter) {
        center.removePendingNotificationRequests(withIdentifiers: ids)
        center.removeDeliveredNotifications(withIdentifiers: ids)
    }

    private func fixture(id: UUID = UUID(), count: Int = 1, thread: String) -> ThreatAlert {
        let signal = ThreatSignal(source: .process, severity: .medium,
            title: "Nick diagnostic notification — synthetic, no threat", description: "Notification delivery fixture only",
            context: ThreatSignalContext(metadata: ["reason": "review_only", "deliveryLevel": "inform", "responsibleAppBundleID": thread]))
        return ThreatAlert(id: id, score: 0.6,
            content: AlertContent(title: signal.title, description: signal.description, severity: .medium, recommendedAction: "No action needed"),
            contributingSignals: [signal], timestamp: Date(), occurrenceCount: count)
    }
}
