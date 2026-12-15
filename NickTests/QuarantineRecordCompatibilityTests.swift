// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import XCTest
@testable import Nick

final class QuarantineRecordCompatibilityTests: XCTestCase {
    func testLegacyRemediationDecodeAndNewEvidenceRoundTrip() throws {
        let old = Data(#"{"timestamp":100,"threatPath":"/synthetic/archive","threatName":"fixture","actions":[]}"#.utf8)
        var report = try JSONDecoder().decode(RemediationReport.self, from: old)
        XCTAssertNil(report.sourceEventID)
        XCTAssertNil(report.sourceSHA256)
        report.sourceEventID = UUID()
        report.sourceSHA256 = String(repeating: "a", count: 64)
        let copy = try JSONDecoder().decode(RemediationReport.self, from: JSONEncoder().encode(report))
        XCTAssertEqual(copy.sourceEventID, report.sourceEventID)
        XCTAssertEqual(copy.sourceSHA256, report.sourceSHA256)
        let finding = ExtensionFinding(report: copy)
        XCTAssertEqual(finding.signal.fileInfo?.sha256Hash, report.sourceSHA256)
        XCTAssertEqual(finding.signal.metadata["sourceEventID"], report.sourceEventID?.uuidString)
    }

    func testLegacyJournalRecoveryRequiresExactFailureAndUnambiguousDetectorEvidence() throws {
        let hash = String(repeating: "a", count: 64)
        let path = "/synthetic/archive"
        let title = "YARA:fixture"
        let time = Date(timeIntervalSinceReferenceDate: 819006623.173175)
        func detector(_ digest: String, offset: Double = -0.019759, kind: PersistedExtensionFinding.Kind = .threat) throws -> PersistedExtensionFinding {
            let event = ESEvent(eventType: .notifyWrite, processPath: "/synthetic/git", pid: 1, parentPid: 0,
                                filePath: path, decision: .notApplicable,
                                threat: .init(sha256: digest, threatName: title), timestamp: time.addingTimeInterval(offset))
            return .init(kind: kind, timestamp: event.timestamp, payload: try JSONEncoder().encode(event))
        }
        let failure = RemediationReport(timestamp: time, threatPath: path, threatName: title,
            quarantineRecord: nil, actions: [.init(type: .quarantineFile, target: path, success: false, detail: "Original failure")])
        let remediation = PersistedExtensionFinding(kind: .remediation, timestamp: time, payload: try JSONEncoder().encode(failure))
        let detection = try detector(hash)
        func journal(_ rows: [PersistedExtensionFinding]) throws -> Data {
            var data = Data()
            for row in rows { data.append(try JSONEncoder().encode(row)); data.append(10) }
            return data
        }
        func recover(_ bytes: Data, timestamp: Date? = nil) -> LegacyReassessmentReceipt? {
            LegacyReassessmentReceipt.recover(journal: bytes, path: path, threatName: title, timestamp: timestamp ?? time)
        }
        let bytes = try journal([detection, remediation, detector(hash, offset: 71, kind: .endpointEvent)])
        let receipt = try XCTUnwrap(recover(bytes))
        XCTAssertEqual(receipt.sha256, hash)
        XCTAssertEqual(receipt.detectionFindingID, detection.id)
        XCTAssertEqual(receipt.remediationFindingID, remediation.id)
        XCTAssertNil(recover(bytes, timestamp: time.addingTimeInterval(0.001)))
        XCTAssertNil(recover(try journal([detection])))
        XCTAssertNil(recover(try journal([remediation])))
        XCTAssertNil(recover(try journal([detection, remediation, detector(String(repeating: "b", count: 64), offset: 71)])))
        XCTAssertNil(recover(try journal([detection, remediation, detector(hash, offset: -0.5)])))
        XCTAssertNil(recover(try journal([remediation, detector(hash, offset: -2)])))
        XCTAssertNil(recover(Data(bytes.dropLast())))
        XCTAssertNil(recover(Data(repeating: 10, count: 8 * 1024 * 1024 + 1)))
        var acknowledged = bytes
        acknowledged.append(Data(("{\"acknowledgedFindingIDs\":[\"" + detection.id.uuidString + "\"]}\n").utf8))
        XCTAssertNotNil(recover(acknowledged), "Lookup must not replay or discard acknowledged original evidence")
    }



    func test_decodesLegacyRecordWithoutFileMetadata() throws {
        let id = UUID()
        let json = """
        {
          "id": "\(id.uuidString)",
          "originalPath": "/Users/test/Downloads/sample",
          "quarantinedPath": "/Library/Application Support/com.ehsanazish.nick/Quarantine/sample",
          "hash": "abc",
          "threatName": "test",
          "severity": "critical",
          "quarantinedAt": 0,
          "processPath": "",
          "pid": 0
        }
        """

        let record = try JSONDecoder().decode(
            QuarantineRecord.self,
            from: Data(json.utf8)
        )

        XCTAssertEqual(record.id, id)
        XCTAssertNil(record.originalOwnerID)
        XCTAssertNil(record.originalGroupID)
        XCTAssertNil(record.originalPermissions)
    }

    func test_roundTripsOriginalFileMetadata() throws {
        let record = QuarantineRecord(
            id: UUID(),
            originalPath: "/Users/test/Downloads/sample",
            quarantinedPath: "/Library/Application Support/com.ehsanazish.nick/Quarantine/sample",
            hash: "abc",
            threatName: "test",
            severity: "critical",
            quarantinedAt: Date(timeIntervalSince1970: 1_790_000_000),
            processPath: "",
            pid: 0,
            originalOwnerID: 501,
            originalGroupID: 20,
            originalPermissions: 0o750
        )

        let decoded = try JSONDecoder().decode(
            QuarantineRecord.self,
            from: JSONEncoder().encode(record)
        )

        XCTAssertEqual(decoded.originalOwnerID, 501)
        XCTAssertEqual(decoded.originalGroupID, 20)
        XCTAssertEqual(decoded.originalPermissions, 0o750)
    }

    func test_legacyMacOSAliasesResolveBelowPrivate() {
        XCTAssertEqual(
            QuarantineRestorePolicy.canonicalPathForLegacyRecord("/tmp/sample"),
            "/private/tmp/sample"
        )
        XCTAssertEqual(
            QuarantineRestorePolicy.canonicalPathForLegacyRecord("/var/folders/sample"),
            "/private/var/folders/sample"
        )
        XCTAssertEqual(
            QuarantineRestorePolicy.canonicalPathForLegacyRecord("/etc/hosts"),
            "/private/etc/hosts"
        )
        XCTAssertEqual(
            QuarantineRestorePolicy.canonicalPathForLegacyRecord("/Users/test/sample"),
            "/Users/test/sample"
        )
    }

    func test_restoreNeverReappliesSetIDBits() {
        XCTAssertEqual(QuarantineRestorePolicy.restoredPermissions(0o6755), 0o755)
        XCTAssertEqual(QuarantineRestorePolicy.restoredPermissions(0o1755), 0o1755)
        XCTAssertEqual(QuarantineRestorePolicy.restoredPermissions(nil), 0o600)
    }

    func test_quarantineMoveRequiresReviewedIdentityAndHashBeforeMove() throws {
        let file = FileManager.default.temporaryDirectory
            .appendingPathComponent("NickQuarantineIdentity-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: file) }
        try Data("reviewed".utf8).write(to: file)
        let reviewed = try XCTUnwrap(FileIdentity(path: file.path))

        XCTAssertTrue(QuarantineMovePolicy.matchesReviewedFile(
            reviewedIdentity: reviewed,
            reviewedHash: "reviewed-hash",
            currentIdentity: reviewed,
            currentHash: "reviewed-hash"
        ))
        XCTAssertFalse(QuarantineMovePolicy.matchesReviewedFile(
            reviewedIdentity: reviewed,
            reviewedHash: "reviewed-hash",
            currentIdentity: reviewed,
            currentHash: "replacement-hash"
        ))

        try Data("replacement".utf8).write(to: file)
        let replaced = try XCTUnwrap(FileIdentity(path: file.path))
        XCTAssertFalse(QuarantineMovePolicy.matchesReviewedFile(
            reviewedIdentity: reviewed,
            reviewedHash: "reviewed-hash",
            currentIdentity: replaced,
            currentHash: "reviewed-hash"
        ))
    }
}
