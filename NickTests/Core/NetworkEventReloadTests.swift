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

    func testSlowHealthReadDoesNotBlockMainActor() async {
        let started = expectation(description: "health reader entered")
        let gate = HealthReaderGate(first: Date(timeIntervalSince1970: 100), next: nil, started: started)
        defer { gate.release.signal() }
        let manager = NetworkProtectionManager(eventsURLProvider: { nil }, healthReader: { let date = gate.read(); return .init(providerVersion: date == nil ? nil : "fixture", updatedAt: date) })
        let read = Task { await manager.refreshHealthDate() }
        await fulfillment(of: [started], timeout: 4)
        XCTAssertFalse(gate.readOnMain, "Health file IO and JSON decoding must not execute on MainActor")
        XCTAssertFalse(gate.finished, "MainActor must resume while the controlled disk read is held")
        gate.release.signal()
        let result = await read.value
        XCTAssertEqual(result, Date(timeIntervalSince1970: 100))
        XCTAssertEqual(manager.healthUpdatedAt, result)
    }

    func testConcurrentHealthRefreshesShareOneReadAndFailedNextReadClearsDate() async {
        let started = expectation(description: "one shared health read")
        let entered = expectation(description: "all refresh tasks entered")
        entered.expectedFulfillmentCount = 32
        let date = Date(timeIntervalSince1970: 100)
        let gate = HealthReaderGate(first: date, next: nil, started: started)
        defer { gate.release.signal() }
        let manager = NetworkProtectionManager(eventsURLProvider: { nil }, healthReader: { let date = gate.read(); return .init(providerVersion: date == nil ? nil : "fixture", updatedAt: date) })
        let reads = (0..<32).map { _ in Task { entered.fulfill(); return await manager.refreshHealthDate() } }
        await fulfillment(of: [started, entered], timeout: 4)
        XCTAssertEqual(gate.calls, 1, "A refresh burst must not create parallel health file reads")
        gate.release.signal()
        for read in reads { let value = await read.value; XCTAssertEqual(value, date) }
        XCTAssertEqual(manager.healthUpdatedAt, date)
        XCTAssertEqual(manager.healthProviderVersion, "fixture")
        let missing = await manager.refreshHealthDate()
        XCTAssertNil(missing)
        XCTAssertNil(manager.healthProviderVersion)
        XCTAssertNil(manager.healthUpdatedAt, "A failed/stale read must not retain a previously healthy timestamp")
        XCTAssertEqual(gate.calls, 2)
    }

    func testFailedHealthReadCanRecoverOnNextRefresh() async {
        let started = expectation(description: "missing health read")
        let date = Date(timeIntervalSince1970: 200)
        let gate = HealthReaderGate(first: nil, next: date, started: started)
        defer { gate.release.signal() }
        let manager = NetworkProtectionManager(eventsURLProvider: { nil }, healthReader: { let date = gate.read(); return .init(providerVersion: date == nil ? nil : "fixture", updatedAt: date) })
        let first = Task { await manager.refreshHealthDate() }
        await fulfillment(of: [started], timeout: 4)
        gate.release.signal()
        let missing = await first.value
        XCTAssertNil(missing)
        let recovered = await manager.refreshHealthDate()
        XCTAssertEqual(recovered, date)
        XCTAssertEqual(manager.healthUpdatedAt, date)
        XCTAssertEqual(gate.calls, 2)
    }

    func testCachedHealthDateExpiresWithoutAnotherFileRead() async {
        let started = expectation(description: "health timestamp loaded")
        let date = Date(timeIntervalSince1970: 100)
        let gate = HealthReaderGate(first: date, next: date, started: started)
        defer { gate.release.signal() }
        let manager = NetworkProtectionManager(eventsURLProvider: { nil }, healthReader: { let date = gate.read(); return .init(providerVersion: date == nil ? nil : "fixture", updatedAt: date) })
        XCTAssertNil(manager.currentHealthDate(now: 100))
        let read = Task { await manager.refreshHealthDate() }
        await fulfillment(of: [started], timeout: 4)
        gate.release.signal()
        _ = await read.value
        XCTAssertEqual(manager.currentHealthDate(now: 100), date)
        XCTAssertEqual(manager.currentHealthDate(now: 130), date)
        XCTAssertNil(manager.currentHealthDate(now: 130.001))
        XCTAssertNil(manager.currentHealthDate(now: 99.999))
        XCTAssertEqual(gate.calls, 1, "Redrawing Diagnostics must not reopen the health file")
    }

    func testObservedProviderBuildRemainsVisibleWithoutClaimingCurrentHealth() async {
        let manager = NetworkProtectionManager(eventsURLProvider: { nil }, healthReader: {
            .init(providerVersion: "older-build", updatedAt: nil)
        })
        let date = await manager.refreshHealthDate()
        XCTAssertNil(date)
        XCTAssertNil(manager.currentHealthDate())
        XCTAssertEqual(manager.healthProviderVersion, "older-build")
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


private final class HealthReaderGate: @unchecked Sendable {
    let release = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var count = 0
    private var main = false
    private var completed = false
    private let first: Date?
    private let next: Date?
    private let started: XCTestExpectation
    var calls: Int { lock.withLock { count } }
    var readOnMain: Bool { lock.withLock { main } }
    var finished: Bool { lock.withLock { completed } }
    init(first: Date?, next: Date?, started: XCTestExpectation) {
        self.first = first; self.next = next; self.started = started
    }
    func read() -> Date? {
        let number = lock.withLock { count += 1; main = main || Thread.isMainThread; return count }
        if number == 1 {
            started.fulfill()
            _ = release.wait(timeout: .now() + 3)
            lock.withLock { completed = true }
            return first
        }
        return next
    }
}
