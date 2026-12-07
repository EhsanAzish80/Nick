import XCTest
@testable import Nick

@MainActor
final class NetworkEventReloadTests: XCTestCase {
    func testSlowReadStaysOffMainAndBurstCoalescesWithoutLosingNewEvents() async {
        let first = event("first.invalid"), second = event("second.invalid")
        let started = expectation(description: "background read entered")
        let gate = ReaderGate(first: [first], next: [first, second], started: started)
        defer { gate.release.signal() }
        let manager = NetworkProtectionManager(eventsURLProvider: { URL(fileURLWithPath: "/synthetic/events") },
            eventReader: { _ in gate.read() })
        manager.activateDurableCursor(deliveredEventIDs: [])
        let delivered = expectation(description: "both events reach unchanged ingestion")
        delivered.expectedFulfillmentCount = 2
        var ids = Set<UUID>()
        manager.findingHandler = { finding in
            XCTAssertTrue(Thread.isMainThread)
            XCTAssertTrue(ids.insert(finding.signal.id).inserted)
            delivered.fulfill()
            return .suppressedByPolicy("synthetic fixture")
        }
        manager.loadEvents()
        await fulfillment(of: [started], timeout: 2)
        // This code can run on MainActor while the disk read is still blocked.
        XCTAssertTrue(manager.isEventReloading)
        for _ in 0..<500 { manager.loadEvents() }
        XCTAssertEqual(gate.calls, 1)
        gate.release.signal()
        await fulfillment(of: [delivered], timeout: 3)
        await settle(manager)
        XCTAssertEqual(gate.calls, 2)
        XCTAssertFalse(gate.readOnMain)
        XCTAssertEqual(manager.currentEventIDs, Set([first.id, second.id]))
    }

    func testClearRejectsSnapshotThatWasReadBeforeClear() async {
        let started = expectation(description: "read held before clear")
        let gate = ReaderGate(first: [event("old.invalid")], next: [], started: started)
        defer { gate.release.signal() }
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString).appendingPathComponent("events")
        let manager = NetworkProtectionManager(eventsURLProvider: { url }, eventReader: { _ in gate.read() })
        manager.loadEvents()
        await fulfillment(of: [started], timeout: 2)
        manager.clearEvents()
        gate.release.signal()
        await settle(manager)
        XCTAssertTrue(manager.blockEvents.isEmpty)
        XCTAssertEqual(manager.reloadSummaryCount, 0, "Stale data must not reach bootstrap or ingestion")
    }

    func testFailedReadDoesNotBootstrapAndSuccessfulEmptyRetryDoes() async {
        let started = expectation(description: "failed read entered")
        let gate = ReaderGate(first: nil, next: [], started: started)
        defer { gate.release.signal() }
        let manager = NetworkProtectionManager(eventsURLProvider: { URL(fileURLWithPath: "/synthetic/events") },
            eventReader: { _ in gate.read() })
        var bootstraps = 0
        let bootstrapped = expectation(description: "successful read creates durable baseline")
        manager.cursorBootstrapHandler = { ids in
            XCTAssertTrue(Thread.isMainThread)
            bootstraps += 1
            bootstrapped.fulfill()
            return ids
        }
        manager.loadEvents()
        await fulfillment(of: [started], timeout: 2)
        gate.release.signal()
        await settle(manager)
        XCTAssertEqual(bootstraps, 0)
        manager.loadEvents()
        await fulfillment(of: [bootstrapped], timeout: 3)
        await settle(manager)
        XCTAssertEqual(bootstraps, 1)
        XCTAssertFalse(gate.readOnMain)
    }

    private func settle(_ manager: NetworkProtectionManager) async {
        for _ in 0..<200 where manager.isEventReloading {
            try? await Task.sleep(for: .milliseconds(10))
        }
        XCTAssertFalse(manager.isEventReloading)
    }

    private func event(_ host: String) -> NetworkBlockEvent {
        NetworkBlockEvent(timestamp: Date(), host: host, appIdentifier: "fixture.app", decision: .observed,
            reason: NetworkObservationReason.knownThreat.rawValue,
            reasonTitle: NetworkObservationReason.knownThreat.userTitle)
    }
}

private final class ReaderGate: @unchecked Sendable {
    let release = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var count = 0
    private var main = false
    private let first: [NetworkBlockEvent]?
    private let next: [NetworkBlockEvent]?
    private let started: XCTestExpectation
    var calls: Int { lock.withLock { count } }
    var readOnMain: Bool { lock.withLock { main } }
    init(first: [NetworkBlockEvent]?, next: [NetworkBlockEvent]?, started: XCTestExpectation) {
        self.first = first; self.next = next; self.started = started
    }
    func read() -> [NetworkBlockEvent]? {
        let number = lock.withLock {
            count += 1; main = main || Thread.isMainThread; return count
        }
        if number == 1 {
            started.fulfill()
            _ = release.wait(timeout: .now() + 3)
            return first
        }
        return next
    }
}
