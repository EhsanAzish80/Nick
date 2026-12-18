// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import CryptoKit
import Foundation
import XCTest
@testable import Nick

final class QuarantineManagerFailureTests: XCTestCase {
    func testUnavailableIndexLeavesOriginalFileAndPermissionsIntact() throws {
        let fixture = try Fixture(contents: Data("plain note".utf8), filename: "note.txt")
        defer { fixture.cleanup() }
        try FileManager.default.createDirectory(at: fixture.support.appendingPathComponent("quarantine.db"),
                                                withIntermediateDirectories: false)
        XCTAssertEqual(chmod(fixture.file.path, 0o640), 0)
        let manager = QuarantineManager(supportDir: fixture.support.path)
        let failure = try XCTUnwrap(manager.quarantineFailure(for: fixture.file, hash: fixture.hash))
        XCTAssertEqual(failure.errorDomain, "SQLite")
        XCTAssertEqual(try String(contentsOf: fixture.file, encoding: .utf8), "plain note")
        let attributes = try FileManager.default.attributesOfItem(atPath: fixture.file.path)
        XCTAssertEqual((attributes[.posixPermissions] as? NSNumber)?.uint16Value, 0o640)
        XCTAssertTrue(try fixture.vaultContents().isEmpty)
    }

    func testCrossDeviceQuarantineCommitsVerifiedCopyBeforeRemovingSource() throws {
        let fixture = try Fixture(contents: Data("external note".utf8), filename: "note.txt")
        defer { fixture.cleanup() }
        let manager = fixture.manager(throwing: POSIXError(.EXDEV))
        let record = try manager.quarantine(filePath: fixture.file.path, hash: fixture.hash,
            threatName: "fixture", severity: "low", processPath: "", pid: 0).get()
        XCTAssertFalse(FileManager.default.fileExists(atPath: fixture.file.path))
        XCTAssertEqual(chmod(record.quarantinedPath, 0o600), 0)
        XCTAssertEqual(try String(contentsOfFile: record.quarantinedPath, encoding: .utf8), "external note")
        XCTAssertFalse(record.isIncomplete)
        XCTAssertEqual(manager.listQuarantined().map(\.id), [record.id])
    }

    func testRestoreRefusesVaultBytesThatNoLongerMatchReceipt() throws {
        let fixture = try Fixture(contents: Data("reviewed note".utf8), filename: "note.txt")
        defer { fixture.cleanup() }
        let manager = QuarantineManager(supportDir: fixture.support.path)
        let record = try manager.quarantine(filePath: fixture.file.path, hash: fixture.hash,
                                            threatName: "fixture", severity: "low", processPath: "", pid: 0).get()
        XCTAssertEqual(chmod(record.quarantinedPath, 0o600), 0)
        try Data("different note".utf8).write(to: URL(fileURLWithPath: record.quarantinedPath))
        XCTAssertFalse(manager.restore(id: record.id))
        XCTAssertFalse(FileManager.default.fileExists(atPath: fixture.file.path))
        XCTAssertEqual(manager.listQuarantined().map(\.id), [record.id])
    }

    func testLostIndexRecoversOwnedSidecarAndHoldsUnverifiedItem() throws {
        let fixture = try Fixture(contents: Data("plain fixture".utf8), filename: "note.txt")
        defer { fixture.cleanup() }
        let record: QuarantineRecord
        do {
            let manager = QuarantineManager(supportDir: fixture.support.path)
            record = try manager.quarantine(filePath: fixture.file.path, hash: fixture.hash, threatName: "fixture",
                                            severity: "low", processPath: "", pid: 0).get()
        }
        try FileManager.default.removeItem(at: fixture.support.appendingPathComponent("quarantine.db"))
        XCTAssertEqual(chmod(record.quarantinedPath, 0o600), 0)
        try Data("changed".utf8).write(to: URL(fileURLWithPath: record.quarantinedPath))
        let reopened = QuarantineManager(supportDir: fixture.support.path)
        let held = try XCTUnwrap(reopened.listQuarantined().first)
        XCTAssertEqual(held.id, record.id)
        XCTAssertTrue(held.isIncomplete)
        XCTAssertFalse(reopened.restore(id: record.id))
        XCTAssertFalse(FileManager.default.fileExists(atPath: fixture.file.path))
    }

    func testRestartFinishesIndexedReservationWithVerifiedCompletedReceipt() throws {
        let fixture = try Fixture(contents: Data("reviewed fixture".utf8), filename: "note.txt")
        defer { fixture.cleanup() }
        // The unprivileged test host can retain this same inode open across the vault lockdown.
        let opened = open(fixture.file.path, O_RDONLY)
        XCTAssertGreaterThanOrEqual(opened, 0)
        defer { close(opened) }
        let manager = QuarantineManager(supportDir: fixture.support.path)
        let record = try manager.quarantine(filePath: fixture.file.path, hash: fixture.hash,
                                            threatName: "fixture", severity: "low", processPath: "", pid: 0).get()
        let db = QuarantineDatabase(dbPath: fixture.support.appendingPathComponent("quarantine.db").path)
        try db.insert(record: record.markingIncomplete())
        let restarted = QuarantineManager(supportDir: fixture.support.path, openVaultForRecovery: { _ in dup(opened) })
        let recovered = try XCTUnwrap(restarted.listQuarantined().first)
        XCTAssertFalse(recovered.isIncomplete)
        XCTAssertTrue(recovered.describesSameItem(as: record))
        XCTAssertFalse(try XCTUnwrap(db.get(id: record.id)).isIncomplete)
    }

    func testRestartKeepsReservationHeldWithMissingIncompleteInconsistentOrUnverifiedReceipt() throws {
        let fixture = try Fixture(contents: Data("reviewed fixture".utf8), filename: "note.txt")
        defer { fixture.cleanup() }
        let opened = open(fixture.file.path, O_RDONLY)
        XCTAssertGreaterThanOrEqual(opened, 0)
        defer { close(opened) }
        let manager = QuarantineManager(supportDir: fixture.support.path)
        let record = try manager.quarantine(filePath: fixture.file.path, hash: fixture.hash,
                                            threatName: "fixture", severity: "low", processPath: "", pid: 0).get()
        let db = QuarantineDatabase(dbPath: fixture.support.appendingPathComponent("quarantine.db").path)
        try db.insert(record: record.markingIncomplete())
        let receipt = URL(fileURLWithPath: record.quarantinedPath).deletingPathExtension().appendingPathExtension("meta.json")
        let completed = try Data(contentsOf: receipt)
        func assertHeld() throws {
            let restarted = QuarantineManager(supportDir: fixture.support.path, openVaultForRecovery: { _ in dup(opened) })
            XCTAssertTrue(try XCTUnwrap(restarted.listQuarantined().first).isIncomplete)
            XCTAssertFalse(restarted.restore(id: record.id))
        }
        try FileManager.default.removeItem(at: receipt)
        try assertHeld()
        try JSONEncoder().encode(record.markingIncomplete()).write(to: receipt)
        try assertHeld()
        var changed = try XCTUnwrap(JSONSerialization.jsonObject(with: completed) as? [String: Any])
        changed["originalPath"] = fixture.root.appendingPathComponent("other.txt").path
        try JSONSerialization.data(withJSONObject: changed).write(to: receipt)
        try assertHeld()
        try completed.write(to: receipt)
        XCTAssertEqual(chmod(record.quarantinedPath, 0o600), 0)
        try assertHeld()
        try Data("different bytes".utf8).write(to: URL(fileURLWithPath: record.quarantinedPath))
        XCTAssertEqual(chmod(record.quarantinedPath, 0), 0)
        try assertHeld()
    }

    func test_restoreCollisionKeepsConcurrentFileAndLockedVaultEntryThenRetries() throws {
        let original = Data("harmless restore fixture".utf8)
        let fixture = try Fixture(contents: original, filename: "restore-fixture.txt")
        defer { fixture.cleanup() }
        let replacement = Data("created by another writer".utf8)
        var collide = true
        let manager = QuarantineManager(supportDir: fixture.support.path, beforeRestoreCommit: {
            if collide {
                try replacement.write(to: fixture.file, options: .withoutOverwriting)
                collide = false
            }
        })
        let record = try manager.quarantine(
            filePath: fixture.file.path, hash: fixture.hash, threatName: "unit fixture",
            severity: "low", processPath: "", pid: 0
        ).get()
        // The extension runs as root. Its unprivileged Xcode test host needs
        // both read access to open the inode and write permission for fsetxattr.
        XCTAssertEqual(chmod(record.quarantinedPath, 0o600), 0)
        XCTAssertFalse(manager.restore(id: record.id))
        guard !collide else { return XCTFail("Restore stopped before the destination collision") }
        XCTAssertEqual(try Data(contentsOf: fixture.file), replacement)
        XCTAssertEqual(manager.listQuarantined().map(\.id), [record.id])
        var vaultStat = stat()
        XCTAssertEqual(lstat(record.quarantinedPath, &vaultStat), 0)
        XCTAssertEqual(vaultStat.st_mode & 0o7777, 0)

        try FileManager.default.removeItem(at: fixture.file)
        XCTAssertEqual(chmod(record.quarantinedPath, 0o600), 0)
        XCTAssertTrue(manager.restore(id: record.id))
        XCTAssertEqual(try Data(contentsOf: fixture.file), original)
        XCTAssertGreaterThan(getxattr(fixture.file.path, "com.apple.quarantine", nil, 0, 0, 0), 0)
        XCTAssertTrue(manager.listQuarantined().isEmpty)
    }

    func test_readOnlyVolumePreflightLeavesVaultEmptyAndOriginalIntact() throws {
        let fixture = try Fixture()
        defer { fixture.cleanup() }
        var moveCalled = false
        let manager = QuarantineManager(
            supportDir: fixture.support.path,
            volumeInfo: { _ in QuarantineVolumeInfo(isReadOnly: true, name: "NickReadOnly") },
            moveItem: { _, _ in moveCalled = true }
        )

        let failure = try XCTUnwrap(manager.quarantineFailure(for: fixture.file, hash: fixture.hash))

        XCTAssertEqual(failure.reason, .readOnlyVolume)
        XCTAssertEqual(failure.errorDomain, NSPOSIXErrorDomain)
        XCTAssertEqual(failure.errorCode, Int(EROFS))
        XCTAssertEqual(failure.volumeName, "NickReadOnly")
        XCTAssertFalse(moveCalled)
        XCTAssertTrue(FileManager.default.fileExists(atPath: fixture.file.path))
        XCTAssertTrue(try fixture.vaultContents().isEmpty)
    }

    func test_copyThenRemoveFailureDeletesVaultCopyAndPreservesOriginal() throws {
        let fixture = try Fixture()
        defer { fixture.cleanup() }
        let manager = QuarantineManager(
            supportDir: fixture.support.path,
            volumeInfo: { _ in QuarantineVolumeInfo(isReadOnly: false, name: "Writable") },
            moveItem: { source, destination in
                try FileManager.default.copyItem(atPath: source, toPath: destination)
                throw CocoaError(.fileWriteVolumeReadOnly)
            }
        )

        let failure = try XCTUnwrap(manager.quarantineFailure(for: fixture.file, hash: fixture.hash))

        XCTAssertEqual(failure.reason, .readOnlyVolume)
        XCTAssertTrue(FileManager.default.fileExists(atPath: fixture.file.path))
        XCTAssertTrue(try fixture.vaultContents().isEmpty)
    }

    func test_sameVolumeMoveFailurePreservesLockedVaultItemWhenOriginalPathWasRecreated() throws {
        let fixture = try Fixture()
        defer { fixture.cleanup() }
        let replacement = Data("replacement file must remain untouched".utf8)
        let manager = QuarantineManager(
            supportDir: fixture.support.path,
            volumeInfo: { _ in QuarantineVolumeInfo(isReadOnly: false, name: "Writable") },
            moveItem: { source, destination in
                try FileManager.default.moveItem(atPath: source, toPath: destination)
                try replacement.write(to: URL(fileURLWithPath: source))
            },
            afterMove: { _ in throw CocoaError(.fileWriteUnknown) }
        )

        let failure = try XCTUnwrap(manager.quarantineFailure(for: fixture.file, hash: fixture.hash))

        XCTAssertEqual(failure.reason, .other)
        XCTAssertEqual(failure.errorDomain, NSCocoaErrorDomain)
        XCTAssertEqual(failure.errorCode, CocoaError.fileWriteUnknown.rawValue)
        XCTAssertEqual(try Data(contentsOf: fixture.file), replacement)

        let records = manager.listQuarantined()
        let record = try XCTUnwrap(records.first)
        XCTAssertEqual(records.count, 1)
        XCTAssertTrue(record.isIncomplete)
        XCTAssertTrue(FileManager.default.fileExists(atPath: record.quarantinedPath))
        let attributes = try FileManager.default.attributesOfItem(atPath: record.quarantinedPath)
        XCTAssertEqual((attributes[.posixPermissions] as? NSNumber)?.uint16Value, 0)
    }

    func test_cocoaReadOnlyVolumeErrorMapsToReadOnlyVolume() throws {
        let fixture = try Fixture()
        defer { fixture.cleanup() }
        let manager = fixture.manager(throwing: CocoaError(.fileWriteVolumeReadOnly))

        XCTAssertEqual(
            try XCTUnwrap(manager.quarantineFailure(for: fixture.file, hash: fixture.hash)).reason,
            .readOnlyVolume
        )
    }

    func test_underlyingPOSIXEROFSMapsToReadOnlyVolume() throws {
        let fixture = try Fixture()
        defer { fixture.cleanup() }
        let underlying = NSError(domain: NSPOSIXErrorDomain, code: Int(EROFS))
        let error = NSError(
            domain: NSCocoaErrorDomain,
            code: CocoaError.fileWriteUnknown.rawValue,
            userInfo: [NSUnderlyingErrorKey: underlying]
        )
        let manager = fixture.manager(throwing: error)

        let failure = try XCTUnwrap(manager.quarantineFailure(for: fixture.file, hash: fixture.hash))
        XCTAssertEqual(failure.reason, .readOnlyVolume)
        XCTAssertEqual(failure.errorDomain, NSPOSIXErrorDomain)
        XCTAssertEqual(failure.errorCode, Int(EROFS))
    }

    func test_hashMismatchReturnsFileChanged() throws {
        let fixture = try Fixture()
        defer { fixture.cleanup() }
        let manager = fixture.manager(throwing: CocoaError(.fileWriteUnknown))

        let failure = try XCTUnwrap(manager.quarantineFailure(
            for: fixture.file,
            hash: String(repeating: "0", count: 64)
        ))

        XCTAssertEqual(failure.reason, .fileChanged)
        XCTAssertEqual(failure.statusLine, "Quarantine failed — the file changed after Nick reviewed it")
        XCTAssertTrue(FileManager.default.fileExists(atPath: fixture.file.path))
        XCTAssertTrue(try fixture.vaultContents().isEmpty)
    }

    func test_inPlaceWriteBetweenHashAndMoveIsRefusedAndRestored() throws {
        let fixture = try Fixture()
        defer { fixture.cleanup() }
        let manager = QuarantineManager(
            supportDir: fixture.support.path,
            volumeInfo: { _ in QuarantineVolumeInfo(isReadOnly: false, name: "Writable") },
            afterMove: { path in
                try Data("content changed after review".utf8).write(to: URL(fileURLWithPath: path))
            }
        )

        let failure = try XCTUnwrap(manager.quarantineFailure(for: fixture.file, hash: fixture.hash))

        XCTAssertEqual(failure.reason, .fileChanged)
        XCTAssertTrue(FileManager.default.fileExists(atPath: fixture.file.path))
        XCTAssertEqual(try String(contentsOf: fixture.file, encoding: .utf8), "content changed after review")
        XCTAssertTrue(try fixture.vaultContents().isEmpty)
    }
}

private extension QuarantineManager {
    func quarantineFailure(for file: URL, hash: String) -> QuarantineFailure? {
        switch quarantine(
            filePath: file.path,
            hash: hash,
            threatName: "EICAR Anti-Malware Test File",
            severity: "high",
            processPath: "",
            pid: 0
        ) {
        case .success:
            XCTFail("Expected quarantine to fail")
            return nil
        case .failure(let failure):
            return failure
        }
    }
}

private final class Fixture {
    let root: URL
    let support: URL
    let file: URL
    let hash: String

    init(contents: Data? = nil, filename: String = "eicar.com") throws {
        root = FileManager.default.temporaryDirectory
            .appendingPathComponent("NickQuarantineManagerTests-\(UUID().uuidString)")
        support = root.appendingPathComponent("support")
        file = root.appendingPathComponent(filename)
        try FileManager.default.createDirectory(at: support, withIntermediateDirectories: true)
        let data = contents ?? Data("X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*".utf8)
        try data.write(to: file)
        hash = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    func manager(throwing error: Error) -> QuarantineManager {
        QuarantineManager(
            supportDir: support.path,
            volumeInfo: { _ in QuarantineVolumeInfo(isReadOnly: false, name: "Writable") },
            moveItem: { _, _ in throw error }
        )
    }

    func vaultContents() throws -> [String] {
        try FileManager.default.contentsOfDirectory(atPath: support.appendingPathComponent("Quarantine").path)
    }

    func cleanup() {
        try? FileManager.default.removeItem(at: root)
    }
}

extension QuarantineManagerFailureTests {
    func testVerifiedVaultCopyPreservesSourceAndRejectsChangedHashOrOccupiedPath() throws {
        let bytes = Data(repeating: 0x41, count: 1024 * 1024 + 31)
        let fixture = try Fixture(contents: bytes, filename: "source.txt")
        defer { fixture.cleanup() }
        let manager = QuarantineManager(supportDir: fixture.support.path)
        let sourceFD = open(fixture.file.path, O_RDONLY | O_NOFOLLOW)
        XCTAssertGreaterThanOrEqual(sourceFD, 0)
        defer { close(sourceFD) }
        let target = fixture.support.appendingPathComponent("Quarantine/copy.quarantine").path
        try manager.prepareVerifiedVaultCopy(sourceFD: sourceFD, expectedHash: fixture.hash, destination: target)
        XCTAssertEqual(try Data(contentsOf: fixture.file), bytes)
        var info = stat()
        XCTAssertEqual(lstat(target, &info), 0)
        XCTAssertEqual(info.st_mode & 0o7777, 0)
        XCTAssertEqual(chmod(target, 0o600), 0)
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: target)), bytes)
        XCTAssertThrowsError(try manager.prepareVerifiedVaultCopy(
            sourceFD: sourceFD, expectedHash: fixture.hash, destination: target))
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: target)), bytes)
        let failed = fixture.support.appendingPathComponent("Quarantine/failed.quarantine").path
        XCTAssertThrowsError(try manager.prepareVerifiedVaultCopy(
            sourceFD: sourceFD, expectedHash: String(repeating: "0", count: 64), destination: failed))
        XCTAssertFalse(FileManager.default.fileExists(atPath: failed))
        XCTAssertEqual(try Data(contentsOf: fixture.file), bytes)
        XCTAssertTrue(manager.listQuarantined().isEmpty, "Preparing a copy cannot claim containment")
    }
}

extension QuarantineManagerFailureTests {
    func testCrossVolumeFailureRollsBackAndRetainsIncompleteCopy() throws {
        let fixture = try Fixture(contents: Data("original".utf8), filename: "source.txt")
        defer { fixture.cleanup() }
        let manager = QuarantineManager(
            supportDir: fixture.support.path,
            moveItem: { _, _ in throw POSIXError(.EXDEV) },
            afterMove: { _ in throw POSIXError(.EIO) }
        )
        XCTAssertNotNil(manager.quarantineFailure(for: fixture.file, hash: fixture.hash))
        XCTAssertEqual(try Data(contentsOf: fixture.file), Data("original".utf8))
        let record = try XCTUnwrap(manager.listQuarantined().first)
        XCTAssertTrue(record.isIncomplete)
        XCTAssertFalse(manager.restore(id: record.id))
        XCTAssertTrue(FileManager.default.fileExists(atPath: record.quarantinedPath))
    }

    func testInterruptedCrossVolumeTransferNeverReplacesNewOriginal() throws {
        let fixture = try Fixture(contents: Data("reviewed".utf8), filename: "source.txt")
        defer { fixture.cleanup() }
        let manager = QuarantineManager(
            supportDir: fixture.support.path,
            moveItem: { _, _ in throw POSIXError(.EXDEV) },
            afterMove: { _ in
                try Data("replacement".utf8).write(to: fixture.file)
                throw POSIXError(.EIO)
            }
        )
        XCTAssertNotNil(manager.quarantineFailure(for: fixture.file, hash: fixture.hash))
        let reopened = QuarantineManager(supportDir: fixture.support.path)
        let record = try XCTUnwrap(reopened.listQuarantined().first)
        XCTAssertTrue(record.isIncomplete)
        XCTAssertEqual(try Data(contentsOf: fixture.file), Data("replacement".utf8))
        let stage = fixture.file.deletingLastPathComponent()
            .appendingPathComponent(".nick-transfer-" + record.id.uuidString).appendingPathComponent("source")
        XCTAssertEqual(try Data(contentsOf: stage), Data("reviewed".utf8))
        try FileManager.default.removeItem(at: fixture.file)
        let recovered = QuarantineManager(supportDir: fixture.support.path)
        XCTAssertTrue(try XCTUnwrap(recovered.listQuarantined().first).isIncomplete)
        XCTAssertEqual(try Data(contentsOf: fixture.file), Data("reviewed".utf8))
        XCTAssertFalse(FileManager.default.fileExists(atPath: stage.path))
    }
}

extension QuarantineManagerFailureTests {
    func testChangedSourceDuringCrossVolumeTransferIsReturnedWithoutDeletion() throws {
        let fixture = try Fixture(contents: Data("reviewed".utf8), filename: "source.txt")
        defer { fixture.cleanup() }
        let manager = QuarantineManager(
            supportDir: fixture.support.path,
            moveItem: { _, _ in throw POSIXError(.EXDEV) },
            afterMove: { _ in
                let names = try FileManager.default.contentsOfDirectory(at: fixture.file.deletingLastPathComponent(),
                    includingPropertiesForKeys: nil)
                let stage = try XCTUnwrap(names.first { $0.lastPathComponent.hasPrefix(".nick-transfer-") })
                try Data("changed".utf8).write(to: stage.appendingPathComponent("source"),
                                              options: [])
            }
        )
        XCTAssertNotNil(manager.quarantineFailure(for: fixture.file, hash: fixture.hash))
        XCTAssertEqual(try Data(contentsOf: fixture.file), Data("changed".utf8))
        XCTAssertTrue(try XCTUnwrap(manager.listQuarantined().first).isIncomplete)
    }
}
