// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Foundation
import XCTest
@testable import Nick

final class FileIntegrityMonitorPersistenceTests: XCTestCase {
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
