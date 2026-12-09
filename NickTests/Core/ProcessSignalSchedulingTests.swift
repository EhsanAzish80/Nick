import XCTest
@testable import Nick

@MainActor
final class ProcessSignalSchedulingTests: XCTestCase {
    func testSlowSignalDerivationLeavesMainActorResponsiveAndPreservesResult() async throws {
        let entered = expectation(description: "derivation entered")
        let gate = SignalGate(entered: entered)
        defer { gate.release.signal() }
        let monitor = ProcessMonitor(snapshotProvider: { [] }, signalDeriver: { _, _ in gate.derive() })
        let task = Task { try await monitor.start() }
        await fulfillment(of: [entered], timeout: 3)
        XCTAssertTrue(monitor.isRunning, "MainActor remains available while signature work is held")
        XCTAssertFalse(gate.ranOnMain)
        gate.release.signal()
        try await task.value
        let signals = await monitor.latestSignals()
        XCTAssertEqual(signals.map(\.id), [gate.signal.id])
        XCTAssertFalse(monitor.isRunning)
        await monitor.stop()
    }

    func testStopRejectsSignalResultFromEarlierGeneration() async throws {
        let entered = expectation(description: "old generation entered")
        let gate = SignalGate(entered: entered)
        defer { gate.release.signal() }
        let monitor = ProcessMonitor(snapshotProvider: { [] }, signalDeriver: { _, _ in gate.derive() })
        let task = Task { try await monitor.start() }
        await fulfillment(of: [entered], timeout: 3)
        await monitor.stop()
        gate.release.signal()
        try await task.value
        let signals = await monitor.latestSignals()
        XCTAssertTrue(signals.isEmpty, "Stopped work must not publish stale signals or start backfill")
        XCTAssertFalse(monitor.isRunning)
    }

    func testBackgroundDerivationKeepsExistingScannerEvidenceAndTrustSnapshot() async throws {
        let process = NickProcessInfo(pid: 777, path: "/synthetic/unsigned", name: "fixture",
            parentPID: 1, parentName: "launchd", signingStatus: .unsigned)
        let trust = TrustedProcessList(userTrusted: ["fixture"])
        let expected = ProcessScanner().signals(from: [process], trustedProcessList: trust)
        let monitor = ProcessMonitor(snapshotProvider: { [process] })
        monitor.trustedProcessList = trust
        try await monitor.start()
        let actual = await monitor.latestSignals()
        XCTAssertEqual(actual.map(\.title), expected.map(\.title))
        XCTAssertEqual(actual.map(\.severity), expected.map(\.severity))
        XCTAssertEqual(actual.map(\.metadata), expected.map(\.metadata))
        XCTAssertEqual(monitor.processes.map(\.pid), [process.pid])
        await monitor.stop()
    }

    func testQuickTickKeepsMainActorResponsiveAndPreservesNewProcessEvidence() async {
        let coordinator = MonitorCoordinator(engine: SecurityEngine())
        let fixture = Self.quickTickFixture
        let seeded = await coordinator.collectQuickProcessSignals(
            listPIDs: { [1] }, processInfo: { _ in nil }
        )
        XCTAssertTrue(seeded.isEmpty)

        let entered = expectation(description: "quick process lookup entered")
        let gate = SignalGate(entered: entered)
        defer { gate.release.signal() }
        let tick = Task {
            await coordinator.collectQuickProcessSignals(listPIDs: { [1, fixture.pid] }) { pid in
                guard pid == fixture.pid else { return nil }
                gate.waitForRelease()
                return fixture
            }
        }
        await fulfillment(of: [entered], timeout: 3)
        XCTAssertFalse(gate.ranOnMain, "MainActor must remain available during a process lookup")
        gate.release.signal()

        let signals = await tick.value
        XCTAssertEqual(signals.count, 1)
        XCTAssertEqual(signals.first?.severity, .medium)
        XCTAssertEqual(signals.first?.processInfo, fixture)
        XCTAssertEqual(signals.first?.metadata["reason"], "unsigned_temp_path")
        XCTAssertEqual(signals.first?.metadata["script_path"], fixture.path)

        let repeated = await coordinator.collectQuickProcessSignals(
            listPIDs: { [1, fixture.pid] }, processInfo: { _ in fixture }
        )
        XCTAssertTrue(repeated.isEmpty, "An accepted tick advances the PID baseline")
    }

    func testCancelledQuickTickDiscardsSignalsAndDoesNotAdvanceBaseline() async {
        let coordinator = MonitorCoordinator(engine: SecurityEngine())
        let fixture = Self.quickTickFixture
        _ = await coordinator.collectQuickProcessSignals(listPIDs: { [1] }, processInfo: { _ in nil })

        let entered = expectation(description: "old quick process lookup entered")
        let gate = SignalGate(entered: entered)
        defer { gate.release.signal() }
        let oldTick = Task {
            await coordinator.collectQuickProcessSignals(listPIDs: { [1, fixture.pid] }) { pid in
                guard pid == fixture.pid else { return nil }
                gate.waitForRelease()
                return fixture
            }
        }
        await fulfillment(of: [entered], timeout: 3)
        oldTick.cancel()
        let newTick = Task {
            await coordinator.collectQuickProcessSignals(listPIDs: { [1, fixture.pid] }) { pid in
                pid == fixture.pid ? fixture : nil
            }
        }
        gate.release.signal()

        let dropped = await oldTick.value
        let accepted = await newTick.value
        XCTAssertTrue(dropped.isEmpty, "A cancelled tick cannot publish its evidence")
        XCTAssertEqual(accepted.map(\.processInfo), [fixture])
    }

    private static let quickTickFixture = NickProcessInfo(
        pid: 777, path: "/private/tmp/nick-unsigned-build-fixture", name: "nick-unsigned-build-fixture",
        parentPID: 1, parentName: "launchd", signingStatus: .unsigned
    )
}

private final class SignalGate: @unchecked Sendable {
    let release = DispatchSemaphore(value: 0)
    let signal = ThreatSignal(source: .process, severity: .medium, title: "Synthetic observation",
                             description: "Scheduling fixture", context: ThreatSignalContext(metadata: ["reason": "fixture"]))
    private let entered: XCTestExpectation
    private let lock = NSLock()
    private var onMain = false
    var ranOnMain: Bool { lock.lock(); defer { lock.unlock() }; return onMain }
    init(entered: XCTestExpectation) { self.entered = entered }
    func derive() -> [ThreatSignal] {
        waitForRelease()
        return [signal]
    }
    func waitForRelease() {
        lock.lock(); onMain = Thread.isMainThread; lock.unlock()
        entered.fulfill()
        _ = release.wait(timeout: .now() + 5)
    }
}
