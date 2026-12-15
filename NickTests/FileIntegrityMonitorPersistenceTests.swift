// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Foundation
import XCTest
@testable import Nick

final class FileIntegrityMonitorPersistenceTests: XCTestCase {
    func testReviewedBatchSurvivesInterruptedPendingCleanup() throws {
        try Data("original".utf8).write(to: file)
        let service = monitor()
        XCTAssertTrue(service.buildBaseline())
        try Data("changed".utf8).write(to: file)
        let finding = try XCTUnwrap(service.check(path: file.path))
        let review = try XCTUnwrap(service.prepareReview(ids: [finding.id]))
        let stale = try Data(contentsOf: pending)
        try fm.removeItem(at: pending)
        try fm.createDirectory(at: pending, withIntermediateDirectories: false)
        XCTAssertTrue(service.acknowledgeReview(id: review.id))
        try fm.removeItem(at: pending)
        try stale.write(to: pending)
        XCTAssertEqual(monitor().pendingViolationCount, 0)
        let history = try JSONDecoder().decode([FIMReviewPreview].self,
            from: Data(contentsOf: URL(fileURLWithPath: pending.path + ".review-history")))
        XCTAssertEqual(history.first?.violations, [finding])
    }

    func testReviewedBatchBaselineFailureDoesNotRemovePendingEvidence() throws {
        try Data("original".utf8).write(to: file)
        let service = monitor()
        XCTAssertTrue(service.buildBaseline())
        try Data("changed".utf8).write(to: file)
        let finding = try XCTUnwrap(service.check(path: file.path))
        let review = try XCTUnwrap(service.prepareReview(ids: [finding.id]))
        let saved = try Data(contentsOf: baseline)
        try fm.removeItem(at: baseline)
        try fm.createDirectory(at: baseline, withIntermediateDirectories: false)
        XCTAssertFalse(service.acknowledgeReview(id: review.id))
        XCTAssertEqual(service.pendingViolationSnapshot(), [finding])
        try fm.removeItem(at: baseline)
        try saved.write(to: baseline)
        XCTAssertEqual(monitor().pendingViolationSnapshot(), [finding])
    }

    func testReviewCannotRetireEvidenceWhenHistoryCannotBeSaved() throws {
        try Data("original".utf8).write(to: file)
        let service = monitor()
        XCTAssertTrue(service.buildBaseline())
        try Data("modified".utf8).write(to: file)
        let finding = try XCTUnwrap(service.check(path: file.path))
        let review = try XCTUnwrap(service.prepareReview(ids: [finding.id]))
        try fm.createDirectory(atPath: pending.path + ".review-history", withIntermediateDirectories: false)
        XCTAssertFalse(service.acknowledgeReview(id: review.id))
        XCTAssertEqual(service.pendingViolationSnapshot(), [finding])
        XCTAssertEqual(monitor().pendingViolationSnapshot(), [finding])
    }

    func testHistoricalReviewAcceptsRestoredAndRemovedFilesButKeepsUnselectedEvidence() throws {
        try Data("original".utf8).write(to: file)
        let service = monitor()
        XCTAssertTrue(service.buildBaseline())
        try Data("temporary test change".utf8).write(to: file)
        let modified = try XCTUnwrap(service.check(path: file.path))
        try Data("original".utf8).write(to: file)
        let createdFile = directory.appendingPathComponent("test.plist")
        try Data("temporary fixture".utf8).write(to: createdFile)
        let created = try XCTUnwrap(service.check(path: createdFile.path))
        try fm.removeItem(at: createdFile)
        let untouched = directory.appendingPathComponent("unreviewed.plist")
        try Data("keep pending".utf8).write(to: untouched)
        let other = try XCTUnwrap(service.check(path: untouched.path))
        XCTAssertFalse(service.acknowledgeViolation(id: modified.id))
        XCTAssertFalse(service.acknowledgeViolation(id: created.id))
        XCTAssertFalse(service.buildBaseline(), "Pending changes must still block a whole-baseline rebuild")
        let before = service.pendingViolationSnapshot()
        let review = try XCTUnwrap(service.prepareReview(ids: [modified.id, created.id]))
        XCTAssertEqual(Set(service.pendingViolationSnapshot().map(\.id)), Set(before.map(\.id)))
        XCTAssertNil(review.states.first { $0.path == createdFile.path }?.sha256)
        XCTAssertTrue(service.acknowledgeReview(id: review.id))
        XCTAssertEqual(service.pendingViolationSnapshot().map(\.id), [other.id])
        XCTAssertFalse(service.acknowledgeReview(id: review.id), "A review is single-use")
        XCTAssertNil(service.check(path: file.path), "Only reviewed current state becomes the reference")
        let history = try JSONDecoder().decode([FIMReviewPreview].self,
            from: Data(contentsOf: URL(fileURLWithPath: pending.path + ".review-history")))
        XCTAssertEqual(history.first?.violations, review.violations, "Original hashes, timestamps and IDs survive")
        let restarted = monitor()
        XCTAssertEqual(restarted.pendingViolationSnapshot().map(\.id), [other.id])
        try Data("a future change".utf8).write(to: file)
        XCTAssertNotNil(restarted.check(path: file.path), "Acknowledgment never suppresses future changes")
    }

    func testReviewRejectsChangedAgainExpiredUnknownAndUnreadableTargets() throws {
        try Data("original".utf8).write(to: file)
        let service = monitor()
        XCTAssertTrue(service.buildBaseline())
        try Data("review me".utf8).write(to: file)
        let finding = try XCTUnwrap(service.check(path: file.path))
        let review = try XCTUnwrap(service.prepareReview(ids: [finding.id]))
        try Data("changed during review".utf8).write(to: file)
        XCTAssertFalse(service.acknowledgeReview(id: review.id))
        XCTAssertEqual(service.pendingViolationCount, 1)
        XCTAssertNil(service.prepareReview(ids: [UUID()]))
        XCTAssertNil(service.prepareReview(ids: [finding.id, finding.id]))
        XCTAssertNil(service.prepareReview(ids: []))
        let old = Date(timeIntervalSince1970: 100)
        let expired = try XCTUnwrap(service.prepareReview(ids: [finding.id], now: old))
        XCTAssertFalse(service.acknowledgeReview(id: expired.id, now: old.addingTimeInterval(301)))
        try fm.removeItem(at: file)
        try fm.createDirectory(at: file, withIntermediateDirectories: false)
        XCTAssertNil(service.prepareReview(ids: [finding.id]), "Unreadable/non-file never means absent")
        XCTAssertEqual(service.pendingViolationCount, 1)
    }

    func testReviewDoesNotConsumeNewEvidenceArrivingAfterPreview() throws {
        try Data("original".utf8).write(to: file)
        let service = monitor()
        XCTAssertTrue(service.buildBaseline())
        try Data("first change".utf8).write(to: file)
        let first = try XCTUnwrap(service.check(path: file.path))
        let review = try XCTUnwrap(service.prepareReview(ids: [first.id]))
        try Data("second change".utf8).write(to: file)
        let second = try XCTUnwrap(service.check(path: file.path))
        try Data("first change".utf8).write(to: file)
        XCTAssertTrue(service.acknowledgeReview(id: review.id))
        XCTAssertEqual(service.pendingViolationSnapshot().map(\.id), [second.id])
    }


    private let fm = FileManager.default
    private var root: URL!
    private var file: URL { root.appendingPathComponent("profile") }
    private var directory: URL { root.appendingPathComponent("agents") }
    private var baseline: URL { root.appendingPathComponent("baseline.json") }
    private var pending: URL { root.appendingPathComponent("pending.json") }

    override func setUpWithError() throws {
        root = fm.temporaryDirectory.resolvingSymlinksInPath().appendingPathComponent(UUID().uuidString)
        try fm.createDirectory(at: directory, withIntermediateDirectories: true)
        root = URL(fileURLWithPath: try XCTUnwrap(EndpointSecurityPath.canonical(root.path)))
    }

    override func tearDownWithError() throws { if let root { try fm.removeItem(at: root) } }

    private func monitor() -> FileIntegrityMonitor {
        FileIntegrityMonitor(baselinePath: baseline.path, pendingViolationsPath: pending.path,
                             monitoredPaths: [file.path, directory.path], userHomeDirectories: [])
    }

    func testEmptyAndUnavailableAreDistinctFromDeletion() throws {
        try Data("original".utf8).write(to: file)
        let monitor = monitor()
        XCTAssertTrue(monitor.buildBaseline())
        try Data().write(to: file)
        let change = try XCTUnwrap(monitor.check(path: file.path))
        XCTAssertEqual(change.violationType, .modified)
        XCTAssertEqual(change.actualHash, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        try fm.removeItem(at: file)
        try fm.createDirectory(at: file, withIntermediateDirectories: false)
        XCTAssertNil(monitor.check(path: file.path))
        XCTAssertFalse(monitor.acknowledgeViolation(id: change.id))
        try fm.removeItem(at: file)
        let deletion = try XCTUnwrap(monitor.check(path: file.path))
        XCTAssertEqual(deletion.violationType, .deleted)
        try fm.createDirectory(at: file, withIntermediateDirectories: false)
        XCTAssertFalse(monitor.acknowledgeViolation(id: deletion.id))
    }

    func testRestartReportsAdditionsUnderAlreadyCoveredEmptyRoots() throws {
        XCTAssertTrue(monitor().buildBaseline())
        try Data("profile".utf8).write(to: file)
        let agent = directory.appendingPathComponent("example.plist")
        try Data().write(to: agent)
        let findings = monitor().fullScan()
        XCTAssertEqual(Set(findings.map(\.path)), [file.path, agent.path])
        XCTAssertTrue(findings.allSatisfy { $0.violationType == .created })
    }

    func testLegacyEmptyBaselineMigratesWithoutTrustingNewContents() throws {
        let legacy = try JSONSerialization.data(withJSONObject: ["version": 2, "entries": [String: String]()])
        try legacy.write(to: baseline)
        try Data("appeared while stopped".utf8).write(to: file)
        let migrated = monitor()
        let created = try XCTUnwrap(migrated.fullScan().first)
        XCTAssertEqual(created.path, file.path)
        XCTAssertEqual(created.violationType, .created)

        let addedRoot = root.appendingPathComponent("newly-configured")
        try Data("already present".utf8).write(to: addedRoot)
        let expanded = FileIntegrityMonitor(baselinePath: baseline.path, pendingViolationsPath: pending.path,
                                            monitoredPaths: [file.path, directory.path, addedRoot.path], userHomeDirectories: [])
        XCTAssertNil(expanded.check(path: addedRoot.path))
        try Data("edited".utf8).write(to: addedRoot)
        XCTAssertEqual(expanded.check(path: addedRoot.path)?.violationType, .modified)
    }

    func testFailedBaselineCommitKeepsEvidenceForRetryAndRestart() throws {
        try Data("old".utf8).write(to: file)
        let service = monitor()
        XCTAssertTrue(service.buildBaseline())
        try Data("new".utf8).write(to: file)
        let finding = try XCTUnwrap(service.check(path: file.path))
        let savedBaseline = try Data(contentsOf: baseline)
        try fm.removeItem(at: baseline)
        try fm.createDirectory(at: baseline, withIntermediateDirectories: false)
        XCTAssertFalse(service.acknowledgeViolation(id: finding.id))
        XCTAssertEqual(service.pendingViolationCount, 1)
        try fm.removeItem(at: baseline)
        try savedBaseline.write(to: baseline)
        let restarted = monitor()
        XCTAssertEqual(restarted.pendingViolationSnapshot().map(\.id), [finding.id])
        XCTAssertTrue(restarted.acknowledgeViolation(id: finding.id))
        XCTAssertEqual(monitor().pendingViolationCount, 0)
    }

    func testInterruptedPendingCleanupCannotResurrectAcknowledgedEvidence() throws {
        try Data("old".utf8).write(to: file)
        let service = monitor()
        XCTAssertTrue(service.buildBaseline())
        try Data("new".utf8).write(to: file)
        let finding = try XCTUnwrap(service.check(path: file.path))
        let stale = try Data(contentsOf: pending)
        try fm.removeItem(at: pending)
        try fm.createDirectory(at: pending, withIntermediateDirectories: false)
        XCTAssertTrue(service.acknowledgeViolation(id: finding.id))
        try fm.removeItem(at: pending)
        try stale.write(to: pending)
        let restarted = monitor()
        XCTAssertEqual(restarted.pendingViolationCount, 0)
        XCTAssertNil(restarted.check(path: file.path))
    }
}
