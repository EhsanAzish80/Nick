import XCTest
@testable import Nick

final class IncidentStoreReferenceTests: XCTestCase {
    private func temporaryStoreURL() throws -> URL {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("NickReferenceStore-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        addTeardownBlock { try? FileManager.default.removeItem(at: root) }
        return root.appendingPathComponent("state/incidents.json")
    }

    private func record(_ data: Data) throws -> PrivilegedIncidentStoreRecord {
        try JSONDecoder().decode(PrivilegedIncidentStoreRecord.self, from: data)
    }

    private func snapshot(_ data: Data) throws -> IncidentStoreSnapshot {
        try JSONDecoder().decode(IncidentStoreSnapshot.self, from: data)
    }

    func testReferencePopulatesEverySnapshotSectionAndRoundTripsSemantically() throws {
        let expected = IncidentStoreReferenceFixture.snapshot()
        let bytes = try IncidentStoreReferenceFixture.encode(expected)
        XCTAssertEqual(try snapshot(bytes), expected)
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
        XCTAssertEqual(Set(object.keys), ["schemaVersion", "incidents", "dismissalTombstones",
            "expectedCooldowns", "evictedIncidentCount", "learnedReviewEntries", "networkIngestCursor"])
        XCTAssertEqual(expected.incidents.count, 4)
        XCTAssertEqual(expected.incidents[0].evidence[0].ruleTier, .protectedDetection)
        XCTAssertEqual(expected.incidents[1].notificationPreferenceContext, "fixture.notification-context")
        XCTAssertEqual(expected.incidents[0].actions[0].count, 2)
        XCTAssertEqual(expected.incidents[0].alert.occurrenceCount, 3)
        XCTAssertEqual(expected.dismissalTombstones[0].occurrenceCountAtDismissal, 7)
        XCTAssertEqual(expected.learnedReviewEntries[0].confirmationCount, 2)
        XCTAssertEqual(expected.networkIngestCursor?.deliveredEventIDs.count, 2)
    }

    @MainActor
    func testAllSectionsSurviveDurableWriteReopenAndAppRestoreWithoutExtraSave() throws {
        let url = try temporaryStoreURL()
        let original = IncidentStoreReferenceFixture.snapshot()
        let bytes = try IncidentStoreReferenceFixture.encode(original)
        let disk = PrivilegedIncidentFileStore(fileURL: url)
        let migrated = disk.migrate(payload: bytes)
        XCTAssertTrue(migrated.accepted)
        let first = try record(migrated.record)
        XCTAssertEqual(first.payload, bytes)
        var writes: [(Data, UInt64)] = []
        let app = IncidentStore(persistOnInit: false, now: { IncidentStoreReferenceFixture.now })
        try app.installPrivilegedSnapshot(first.payload) { writes.append(($0, $1)) }
        XCTAssertTrue(writes.isEmpty, "Restore must not manufacture a storage transaction")
        XCTAssertEqual(app.incidents, original.incidents)
        XCTAssertEqual(app.learnedReviewEntries, original.learnedReviewEntries)
        XCTAssertEqual(app.networkIngestCursor, original.networkIngestCursor)
        XCTAssertEqual(app.evictedIncidentCount, original.evictedIncidentCount)
        let timestamp = IncidentStoreReferenceFixture.date(10)
        let generation = try XCTUnwrap(app.markNotificationDelivered(alertID: original.incidents[1].alert.id, at: timestamp))
        XCTAssertEqual(writes.count, 1)
        XCTAssertTrue(app.hasUnconfirmedChanges)
        var expected = original
        expected.incidents[1].lastNotifiedAt = timestamp
        XCTAssertEqual(try snapshot(writes[0].0), expected, "Unrelated snapshot sections must survive a changed-incident save")
        let replaced = disk.replace(payload: writes[0].0, expectedRevision: first.revision)
        XCTAssertTrue(replaced.accepted)
        app.confirmDurablePersistence(generation: generation)
        XCTAssertFalse(app.hasUnconfirmedChanges)
        let reopened = try record(PrivilegedIncidentFileStore(fileURL: url).load())
        XCTAssertEqual(reopened.revision, first.revision + 1)
        XCTAssertEqual(try snapshot(reopened.payload), expected)
        let restored = IncidentStore(persistOnInit: false, now: { IncidentStoreReferenceFixture.now })
        var restoredWrites: [Data] = []
        try restored.installPrivilegedSnapshot(reopened.payload) { payload, _ in restoredWrites.append(payload) }
        XCTAssertTrue(restoredWrites.isEmpty)
        expected.incidents[0].lastNotifiedAt = IncidentStoreReferenceFixture.date(20)
        _ = restored.markNotificationDelivered(alertID: expected.incidents[0].alert.id, at: IncidentStoreReferenceFixture.date(20))
        XCTAssertEqual(restoredWrites.count, 1)
        XCTAssertEqual(try snapshot(restoredWrites[0]), expected)
    }

    func testStaleProposalCannotEraseAnyCommittedReferenceSection() throws {
        let url = try temporaryStoreURL()
        let disk = PrivilegedIncidentFileStore(fileURL: url)
        let initial = IncidentStoreReferenceFixture.snapshot()
        XCTAssertTrue(disk.migrate(payload: try IncidentStoreReferenceFixture.encode(initial)).accepted)
        var changed = initial
        changed.evictedIncidentCount += 1
        changed.incidents[0].lastNotifiedAt = IncidentStoreReferenceFixture.date(30)
        let committed = disk.replace(payload: try IncidentStoreReferenceFixture.encode(changed), expectedRevision: 1)
        XCTAssertTrue(committed.accepted)
        let erasure = IncidentStoreSnapshot(incidents: [], dismissalTombstones: [], expectedCooldowns: [:])
        let rejected = disk.replace(payload: try IncidentStoreReferenceFixture.encode(erasure), expectedRevision: 1)
        XCTAssertFalse(rejected.accepted)
        XCTAssertEqual(try record(rejected.record), try record(committed.record))
        let reopened = try record(PrivilegedIncidentFileStore(fileURL: url).load())
        XCTAssertEqual(try snapshot(reopened.payload), changed)
    }

    @MainActor
    func testUnknownSchemaRestoreLeavesEveryLiveReferenceSectionIntact() throws {
        let original = IncidentStoreReferenceFixture.snapshot()
        let app = IncidentStore(persistOnInit: false, now: { IncidentStoreReferenceFixture.now })
        var writes: [Data] = []
        try app.installPrivilegedSnapshot(try IncidentStoreReferenceFixture.encode(original)) { payload, _ in writes.append(payload) }
        let incompatible = IncidentStoreSnapshot(schemaVersion: 999, incidents: [], dismissalTombstones: [], expectedCooldowns: [:])
        XCTAssertThrowsError(try app.installPrivilegedSnapshot(IncidentStoreReferenceFixture.encode(incompatible)) { _, _ in
            XCTFail("Rejected restore must not install another persistence transport")
        })
        XCTAssertTrue(writes.isEmpty)
        var expected = original
        expected.incidents[0].lastNotifiedAt = IncidentStoreReferenceFixture.date(40)
        _ = app.markNotificationDelivered(alertID: expected.incidents[0].alert.id, at: IncidentStoreReferenceFixture.date(40))
        XCTAssertEqual(writes.count, 1)
        XCTAssertEqual(try snapshot(writes[0]), expected)
    }
}
