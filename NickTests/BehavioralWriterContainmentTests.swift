// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Darwin
import XCTest
@testable import Nick

final class BehavioralWriterContainmentTests: XCTestCase {
    private typealias Response = Nick.RansomwareTerminationPolicy.WriterResponse
    private let pid: Int32 = 731_415
    private var writer: Nick.ProcessInstanceIdentity {
        .init(pid: pid, startSeconds: 1234, startMicroseconds: 56, pidVersion: 9)
    }

    private var token: audit_token_t {
        var value = audit_token_t()
        value.val.5 = UInt32(pid)
        value.val.7 = 9
        return value
    }

    private func event(file: String) -> ESEvent {
        ESEvent(eventType: .notifyWrite, processPath: "/bin/sh", pid: pid, parentPid: 2,
                filePath: file, decision: .notApplicable, threat: .init(threatName: "Possible ransomware behavior"))
    }

    func testBehaviorPreservesDocumentAndRecordsVerifiedWriterResponseAfterDetection() throws {
        let document = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: document) }
        let contents = Data("Document used by the benign writer fixture.".utf8)
        try contents.write(to: document, options: .withoutOverwriting)
        let detection = event(file: document.path)
        var steps: [String] = []
        let outcome = RemediationReport.respondToBehavior(detection, expectedWriter: writer, requested: true) { event in
            XCTAssertEqual(event.id, detection.id)
            XCTAssertEqual(event.filePath, document.path)
            steps.append("record")
        } blockingEnabled: { true } signalWriter: { actorPID, expected in
            Nick.RansomwareTerminationPolicy.containWriter(pid: actorPID, expected: expected, auditToken: token) { deliveredToken in
                XCTAssertEqual(deliveredToken.val.5, self.token.val.5)
                XCTAssertEqual(deliveredToken.val.7, self.token.val.7)
                steps.append("signal")
                return 0
            }
        }
        let report = try XCTUnwrap(outcome.report)
        XCTAssertEqual(steps, ["record", "signal"])
        XCTAssertEqual(outcome.response, .signalSent)
        XCTAssertEqual(report.writer?.eventID, detection.id)
        XCTAssertEqual(report.writer?.pid, pid)
        XCTAssertEqual(report.threatPath, "/bin/sh")
        XCTAssertEqual(report.actions.map(\.type), [.killProcess])
        XCTAssertNil(report.quarantineRecord)
        let encoded = try JSONEncoder().encode(report)
        let finding = ExtensionFinding(report: try JSONDecoder().decode(RemediationReport.self, from: encoded))
        XCTAssertNil(finding.signal.fileInfo)
        XCTAssertNil(finding.signal.metadata["remediationStatus"])
        XCTAssertEqual(finding.signal.metadata["response"], "kill-signal-sent")
        XCTAssertTrue(ExtensionXPCClient.isEnforcementEvidence(finding.signal.metadata))
        XCTAssertEqual(try Data(contentsOf: document), contents)
    }

    func testEmergencyStopStillRecordsDetectionAndWithdrawsPendingRequest() throws {
        for requested in [false, true] {
            var recorded = false
            let outcome = RemediationReport.respondToBehavior(event(file: "/fixture/document"), expectedWriter: writer,
                requested: requested, recordDetection: { _ in recorded = true }, blockingEnabled: { false },
                signalWriter: { _, _ in XCTFail("Disabled containment signaled the writer"); return .signalSent })
            XCTAssertTrue(recorded)
            XCTAssertEqual(outcome.response, .observed)
            if requested {
                let report = try XCTUnwrap(outcome.report)
                XCTAssertTrue(report.actions.isEmpty)
                XCTAssertNil(report.quarantineRecord)
                XCTAssertEqual(ExtensionFinding(report: report).signal.metadata["response"], "alert-only")
            } else {
                XCTAssertNil(outcome.report)
            }
        }
    }

    func testStaleTokenAndFailedSignalCannotBecomePreventionEvidence() throws {
        var wrongImage = token
        wrongImage.val.7 += 1
        let refused = Nick.RansomwareTerminationPolicy.containWriter(pid: pid, expected: writer, auditToken: wrongImage) { _ in
            XCTFail("Mismatched image received a signal"); return 0
        }
        XCTAssertEqual(refused, .unverifiedIdentity)
        for (error, expected) in [(ESRCH, Response.unverifiedIdentity), (EPERM, .signalFailed(EPERM))] {
            let outcome = RemediationReport.respondToBehavior(event(file: "/fixture/document"),
                expectedWriter: writer, requested: true, recordDetection: { _ in }, blockingEnabled: { true },
                signalWriter: { pid, writer in
                    Nick.RansomwareTerminationPolicy.containWriter(pid: pid, expected: writer, auditToken: self.token) { _ in error }
                })
            XCTAssertEqual(outcome.response, expected)
            let report = try XCTUnwrap(outcome.report)
            XCTAssertEqual(report.actions.map(\.success), [false])
            let finding = ExtensionFinding(report: report)
            XCTAssertFalse(ExtensionXPCClient.isEnforcementEvidence(finding.signal.metadata))
            XCTAssertNil(finding.signal.metadata["remediationStatus"])
            XCTAssertNil(finding.signal.fileInfo)
        }
    }
}
