// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Darwin
import XCTest
@testable import Nick

@MainActor
final class ManualProcessTerminationTests: XCTestCase {
    private let pid: Int32 = Int32.max - 1
    private let path = "/Applications/Example.app/Contents/MacOS/Example"

    private func identity(pid: Int32 = Int32.max - 1, seconds: UInt64 = 700,
                          microseconds: UInt64 = 24, version: Int32 = 12) -> Nick.ProcessInstanceIdentity {
        Nick.ProcessInstanceIdentity(pid: pid, startSeconds: seconds, startMicroseconds: microseconds, pidVersion: version)
    }

    private func process(_ instance: Nick.ProcessInstanceIdentity?, pid: Int32 = Int32.max - 1) -> NickProcessInfo {
        NickProcessInfo(pid: pid, path: path, name: "Example", parentPID: 1, parentName: nil,
                        signingStatus: .unknown, metadata: .init(instance: instance))
    }

    private func live(_ instance: Nick.ProcessInstanceIdentity, path: String? = nil) -> ManualProcessTarget.LiveInstance {
        var token = audit_token_t()
        token.val.5 = UInt32(bitPattern: instance.pid)
        token.val.7 = UInt32(bitPattern: instance.pidVersion)
        return .init(instance: instance, path: path ?? self.path, token: token)
    }

    func testReservedMissingAndLegacyIdentitiesCannotOfferAction() throws {
        for pid in [Int32(-1), 0, 1, getpid()] {
            XCTAssertNil(ManualProcessTarget(process(identity(pid: pid), pid: pid)))
        }
        XCTAssertNil(ManualProcessTarget(process(nil)))
        XCTAssertNil(ManualProcessTarget(process(identity(seconds: 0))))
        XCTAssertNil(ManualProcessTarget(process(identity(pid: pid + 1))))
        let encoded = try JSONEncoder().encode(process(nil))
        let historical = try JSONDecoder().decode(NickProcessInfo.self, from: encoded)
        XCTAssertNil(ManualProcessTarget(historical))
    }

    func testBothSignalsBoundToSameVerifiedProcessAndImage() async throws {
        let original = identity()
        let target = try XCTUnwrap(ManualProcessTarget(process(original)))
        var checks = 0
        var signals: [Int32] = []
        let result = await target.request(escalate: true, lookup: { requestedPID in
            XCTAssertEqual(requestedPID, self.pid)
            checks += 1
            return self.live(original)
        }, send: { token, signal in
            XCTAssertEqual(token.val.7, UInt32(original.pidVersion))
            signals.append(signal)
            return 0
        }, wait: {})
        XCTAssertEqual(result, .requested)
        XCTAssertEqual(signals, [SIGTERM, SIGKILL])
        XCTAssertEqual(checks, 2)
    }

    func testMissingExitReusedSameSecondAndWrongImageRefuseBeforeTerm() async throws {
        let target = try XCTUnwrap(ManualProcessTarget(process(identity())))
        let replacements: [ManualProcessTarget.LiveInstance?] = [
            nil, live(identity(microseconds: 25)), live(identity(version: 13)),
            live(identity(), path: "/different"), live(identity(version: 0))
        ]
        for replacement in replacements {
            let result = await target.request(escalate: false, lookup: { _ in replacement },
                                              send: { _, _ in XCTFail("Unexpected signal"); return 0 })
            XCTAssertEqual(result, .unavailable)
        }
    }

    func testEscalationRefusesReusedPIDAndExecAfterTerm() async throws {
        // A process-table sample has precise start time but no exec version until the first lookup.
        let target = try XCTUnwrap(ManualProcessTarget(process(identity(version: 0))))
        let replacements: [ManualProcessTarget.LiveInstance?] = [
            nil, live(identity(microseconds: 25)), live(identity(version: 13)),
            live(identity(), path: "/different")
        ]
        for replacement in replacements {
            var current: ManualProcessTarget.LiveInstance? = live(identity())
            var signals: [Int32] = []
            let result = await target.request(escalate: true, lookup: { _ in current },
                                              send: { _, signal in signals.append(signal); return 0 },
                                              wait: { current = replacement })
            XCTAssertEqual(result, .requested)
            XCTAssertEqual(signals, [SIGTERM])
        }
    }

    func testFailedOrRacedKernelDeliveryCannotReportSuccessOrEscalate() async throws {
        let target = try XCTUnwrap(ManualProcessTarget(process(identity())))
        for code in [EPERM, ESRCH] {
            var signals: [Int32] = []
            let result = await target.request(escalate: true, lookup: { _ in self.live(self.identity()) },
                                              send: { _, signal in signals.append(signal); return code },
                                              wait: { XCTFail("A refused signal cannot start escalation") })
            XCTAssertEqual(result, code == EPERM ? .denied : .unavailable)
            XCTAssertEqual(signals, [SIGTERM])
        }
    }

    func testCapturedEndpointIdentitySurvivesWireIngestionAndPersistence() throws {
        var event = Nick.ESEvent(eventType: .authOpen, processPath: path, pid: pid, parentPid: 1,
                                 decision: .deny, threat: .init(threatName: "Example", teamID: "Example"))
        event.actorInstance = identity()
        let wire = try JSONDecoder().decode(Nick.ESEvent.self, from: JSONEncoder().encode(event))
        let finding = try XCTUnwrap(ExtensionFinding(event: wire))
        let stored = try JSONDecoder().decode(ThreatSignal.self, from: JSONEncoder().encode(finding.signal))
        XCTAssertEqual(ManualProcessTarget(stored.processInfo)?.instance, identity())
    }
}
