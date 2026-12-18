import XCTest
import Compression
import Security
@testable import Nick

final class PrivilegedIncidentFileStoreTests: XCTestCase {
    func testAcknowledgementsDecodeEachRetainedThreatOnceAndKeepMalformedEvidence() throws {
        let event = ESEvent(eventType: .authExec, processPath: "/fixture", pid: 42, parentPid: 1,
                            decision: .deny, threat: .init(threatName: "Fixture", threatFamily: "test"))
        let payload = try JSONEncoder().encode(event)
        let rows = (0..<250).map { _ in PersistedExtensionFinding(kind: .threat, payload: payload) }
        let broken = PersistedExtensionFinding(kind: .threat, payload: Data("{".utf8))
        let other = PersistedExtensionFinding(kind: .endpointEvent, payload: payload)
        var index = ThreatAcknowledgementIndex()
        for _ in 0..<100 {
            XCTAssertTrue(index.matching(rows, eventIDs: [UUID()]).isEmpty)
        }
        XCTAssertEqual(index.decodeCount, 250)
        XCTAssertEqual(index.matching(rows, eventIDs: [event.id]), Set(rows.map(\.id)))
        for row in rows { index.forget(row.id) }
        XCTAssertTrue(index.matching([broken, other], eventIDs: [event.id]).isEmpty)
        XCTAssertTrue(index.matching([broken], eventIDs: [event.id]).isEmpty)
        XCTAssertEqual(index.decodeCount, 251)
        let changed = PersistedExtensionFinding(id: broken.id, kind: .threat, payload: payload)
        XCTAssertEqual(index.matching([changed, rows[0]], eventIDs: [event.id]), [changed.id, rows[0].id])
        XCTAssertEqual(index.decodeCount, 253)
    }

    func test_writeObserverCountsOnlyActualStoreWrites() throws {
        let fileURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("NickWriteMetrics-\(UUID().uuidString)/state/incidents.json")
        var observations: [(writer: String, bytes: Int)] = []
        let store = PrivilegedIncidentFileStore(fileURL: fileURL) { writer, bytes in
            observations.append((writer, bytes))
        }
        defer { try? FileManager.default.removeItem(at: fileURL.deletingLastPathComponent().deletingLastPathComponent()) }
        let payload = try XCTUnwrap("{\"incidents\":[]}".data(using: .utf8))

        let migrated = store.migrate(payload: payload)
        let record = try JSONDecoder().decode(PrivilegedIncidentStoreRecord.self, from: migrated.record)
        _ = store.replace(payload: payload, expectedRevision: record.revision)

        XCTAssertEqual(observations.count, 1)
        XCTAssertEqual(observations.first?.writer, "incident-store")
        XCTAssertGreaterThan(observations.first?.bytes ?? 0, payload.count)
    }

    func testCommittedBytesAreCountedEvenWhenFinalPermissionUpdateFails() throws {
        let url = temporaryDirectory.appendingPathComponent("state/incidents.json")
        let manager = StorePermissionFailureFileManager()
        var observations: [(String, Int)] = []
        let store = PrivilegedIncidentFileStore(fileURL: url, fileManager: manager) {
            observations.append(($0, $1))
        }
        let original = try payload(incidents: [])
        XCTAssertTrue(store.migrate(payload: original).accepted)
        let proposed = try payload(incidents: [["id": UUID().uuidString]])
        manager.rejectedPath = url.path
        let result = store.replace(payload: proposed, expectedRevision: 1)
        XCTAssertFalse(result.accepted, "Permission failure must still be reported as failure")
        let bytesOnDisk = try Data(contentsOf: url)
        let committed = try JSONDecoder().decode(PrivilegedIncidentStoreRecord.self, from: bytesOnDisk)
        XCTAssertEqual(committed.revision, 2)
        XCTAssertEqual(committed.payload, proposed, "The atomic write completed before the injected chmod failure")
        XCTAssertEqual(observations.count, 2, "Completed file writes must not disappear from attribution")
        XCTAssertEqual(observations.last?.0, "incident-store")
        XCTAssertEqual(observations.last?.1, bytesOnDisk.count)
    }

    func testFailureBeforeAtomicWriteDoesNotInventWrittenBytesOrReplaceEvidence() throws {
        let url = temporaryDirectory.appendingPathComponent("state/incidents.json")
        let manager = StorePermissionFailureFileManager()
        var observations: [Int] = []
        let store = PrivilegedIncidentFileStore(fileURL: url, fileManager: manager) { _, bytes in
            observations.append(bytes)
        }
        let original = try payload(incidents: [["id": UUID().uuidString]])
        XCTAssertTrue(store.migrate(payload: original).accepted)
        let before = try Data(contentsOf: url)
        manager.rejectedPath = url.deletingLastPathComponent().path
        XCTAssertFalse(store.replace(payload: try payload(incidents: []), expectedRevision: 1).accepted)
        XCTAssertEqual(try Data(contentsOf: url), before)
        XCTAssertEqual(observations, [before.count])
    }

    func testConcurrentReplacementsFromOneRevisionCommitOneWinnerAndReturnItsEvidence() throws {
        let url = temporaryDirectory.appendingPathComponent("state/incidents.json")
        let writes = LockedStoreValues<Int>()
        let store = PrivilegedIncidentFileStore(fileURL: url) { _, bytes in writes.append(bytes) }
        XCTAssertTrue(store.migrate(payload: try payload(incidents: [])).accepted)
        let proposals = try (0..<32).map { _ in try payload(incidents: [["id": UUID().uuidString]]) }
        let outcomes = LockedStoreValues<(accepted: Bool, record: Data)>()
        DispatchQueue.concurrentPerform(iterations: proposals.count) { index in
            outcomes.append(store.replace(payload: proposals[index], expectedRevision: 1))
        }
        let responses = outcomes.values
        XCTAssertEqual(responses.filter(\.accepted).count, 1)
        let final = try JSONDecoder().decode(PrivilegedIncidentStoreRecord.self, from: store.load())
        XCTAssertEqual(final.revision, 2)
        XCTAssertTrue(proposals.contains(final.payload))
        for response in responses {
            XCTAssertEqual(try JSONDecoder().decode(PrivilegedIncidentStoreRecord.self, from: response.record), final)
        }
        XCTAssertEqual(writes.values.count, 2, "Stale concurrent proposals must perform no writes")
        let reopened = PrivilegedIncidentFileStore(fileURL: url)
        XCTAssertEqual(try JSONDecoder().decode(PrivilegedIncidentStoreRecord.self, from: reopened.load()), final)
    }

    func test_expectedDailyPersistenceWorkloadStaysUnderFiftyMegabytes() {
        // 5076's observed store was about 315 KB. The coalesced design budgets
        // 50 whole-store commits/day, 1,000 small journal records, one compact,
        // and a bounded 30-second heartbeat.
        let projected = ExtensionDiskWriteBudget.projectedDailyBytes(
            healthRecordBytes: 4 * 1_024,
            heartbeatInterval: 30,
            incidentSnapshotBytes: 315 * 1_024,
            incidentWritesPerDay: 50,
            endpointJournalBytesPerDay: 2 * 1_024 * 1_024,
            endpointCompactionBytesPerDay: 315 * 1_024
        )

        XCTAssertLessThanOrEqual(projected, ExtensionDiskWriteBudget.dailyTargetBytes)
    }
    func testPhaseOneLargeSnapshotsStayPlainAndReadableByLegacyBuilds() throws {
        let url = temporaryDirectory.appendingPathComponent("state/incidents.json")
        let original = try payload(incidents: [["id": UUID().uuidString,
            "description": String(repeating: "Retained incident evidence. ", count: 10_000)]])
        let store = PrivilegedIncidentFileStore(fileURL: url)
        let result = store.migrate(payload: original)
        XCTAssertTrue(result.accepted)
        let disk = try Data(contentsOf: url)
        XCTAssertNil((try JSONSerialization.jsonObject(with: disk) as? [String: Any])?["payloadEncoding"])
        let legacy = try JSONDecoder().decode(LegacyPlainIncidentRecord.self, from: disk)
        XCTAssertEqual(legacy.payload, original)
        XCTAssertEqual(legacy.revision, 1)
        XCTAssertNoThrow(try JSONSerialization.jsonObject(with: legacy.payload))
        let reopened = PrivilegedIncidentFileStore(fileURL: url)
        let decoded = try JSONDecoder().decode(PrivilegedIncidentStoreRecord.self, from: reopened.load())
        XCTAssertEqual(decoded.payload, original)
        XCTAssertEqual(decoded.revision, 1)
        XCTAssertNil((try JSONSerialization.jsonObject(with: result.record) as? [String: Any])?["payloadEncoding"])
        XCTAssertFalse(reopened.replace(payload: original, expectedRevision: 0).accepted)
    }

    func testPhaseOneReadsCompressedHistoryButNextSaveIsPlainWithoutRevisionReset() throws {
        let url = temporaryDirectory.appendingPathComponent("state/incidents.json")
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        let original = try payload(incidents: [["id": UUID().uuidString,
            "description": String(repeating: "Retained old evidence. ", count: 10_000)]])
        let compressed = try compressedFixture(PrivilegedIncidentStoreRecord(revision: 17, payload: original))
        try compressed.write(to: url)
        let legacy = try JSONDecoder().decode(LegacyPlainIncidentRecord.self, from: compressed)
        XCTAssertThrowsError(try JSONSerialization.jsonObject(with: legacy.payload),
            "The previous loader's payload validation fails; this release must not write that format")
        let store = PrivilegedIncidentFileStore(fileURL: url)
        let restored = try JSONDecoder().decode(PrivilegedIncidentStoreRecord.self, from: store.load())
        XCTAssertEqual(restored.payload, original)
        XCTAssertEqual(restored.revision, 17)
        XCTAssertEqual(try Data(contentsOf: url), compressed, "Loading never rewrites history")
        let changed = try payload(incidents: [["id": UUID().uuidString,
            "description": String(repeating: "New retained evidence. ", count: 1_000)]])
        let result = store.replace(payload: changed, expectedRevision: 17)
        XCTAssertTrue(result.accepted)
        let after = try JSONDecoder().decode(LegacyPlainIncidentRecord.self, from: Data(contentsOf: url))
        XCTAssertEqual(after.revision, 18)
        XCTAssertEqual(after.payload, changed)
        XCTAssertNoThrow(try JSONSerialization.jsonObject(with: after.payload))
    }

    func testCompressedRecordRejectsCorruptionTrailingDataAndInvalidExpansionSizes() throws {
        let record = PrivilegedIncidentStoreRecord(revision: 1, payload: Data(repeating: 65, count: 20_000))
        let encoded = try compressedFixture(record)
        let original = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        XCTAssertEqual(try JSONDecoder().decode(PrivilegedIncidentStoreRecord.self, from: encoded), record)
        for size in [0, 19_999, 20_001, 16 * 1_024 * 1_024 + 1] {
            var bad = original; bad["payloadExpandedBytes"] = size
            XCTAssertThrowsError(try JSONDecoder().decode(PrivilegedIncidentStoreRecord.self,
                from: JSONSerialization.data(withJSONObject: bad)))
        }
        for change in ["trailing", "truncated", "wrong-format"] {
            var bad = original
            var data = try XCTUnwrap(Data(base64Encoded: original["payload"] as! String))
            if change == "trailing" { data.append(0) }
            if change == "truncated" { data.removeLast() }
            bad["payload"] = data.base64EncodedString()
            if change == "wrong-format" { bad["payloadEncoding"] = "unknown" }
            XCTAssertThrowsError(try JSONDecoder().decode(PrivilegedIncidentStoreRecord.self,
                from: JSONSerialization.data(withJSONObject: bad)), change)
        }
    }

    func testLegacySnapshotLoadsAndNextRealChangeStaysPlainWithoutRevisionReset() throws {
        let url = temporaryDirectory.appendingPathComponent("state/incidents.json")
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        let original = try payload(incidents: [])
        try JSONEncoder().encode(PrivilegedIncidentStoreRecord(revision: 17, payload: original)).write(to: url)
        let store = PrivilegedIncidentFileStore(fileURL: url)
        let changed = try payload(incidents: [["id": UUID().uuidString,
            "description": String(repeating: "History preserved. ", count: 1_000)]])
        let result = store.replace(payload: changed, expectedRevision: 17)
        XCTAssertTrue(result.accepted)
        let decoded = try JSONDecoder().decode(PrivilegedIncidentStoreRecord.self, from: result.record)
        XCTAssertEqual(decoded.revision, 18)
        XCTAssertEqual(decoded.payload, changed)
        XCTAssertEqual(try JSONDecoder().decode(PrivilegedIncidentStoreRecord.self, from: Data(contentsOf: url)), decoded)
    }

    private func compressedFixture(_ record: PrivilegedIncidentStoreRecord) throws -> Data {
        // Fixture generation only; no compressed writer is shipped in phase one.
        var packed = Data(count: record.payload.count + 1_024)
        let size = packed.withUnsafeMutableBytes { destination in
            record.payload.withUnsafeBytes { source in
                compression_encode_buffer(destination.bindMemory(to: UInt8.self).baseAddress!, destination.count,
                    source.bindMemory(to: UInt8.self).baseAddress!, source.count, nil, COMPRESSION_ZLIB)
            }
        }
        XCTAssertGreaterThan(size, 0)
        packed.count = size
        return try JSONSerialization.data(withJSONObject: [
            "schemaVersion": record.schemaVersion, "revision": record.revision,
            "payload": packed.base64EncodedString(), "payloadEncoding": "zlib-v1",
            "payloadExpandedBytes": record.payload.count, "payloadStoredBytes": packed.count
        ])
    }

    private var temporaryDirectory: URL!

    override func setUpWithError() throws {
        temporaryDirectory = FileManager.default.temporaryDirectory
            .appendingPathComponent("NickIncidentStoreTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(
            at: temporaryDirectory,
            withIntermediateDirectories: true
        )
    }

    override func tearDownWithError() throws {
        if let temporaryDirectory {
            try? FileManager.default.removeItem(at: temporaryDirectory)
        }
    }

    func test_migrationIsIdempotentAndDoesNotReplaceExistingEvidence() throws {
        let fileURL = temporaryDirectory.appendingPathComponent("state/incidents.json")
        let store = PrivilegedIncidentFileStore(fileURL: fileURL)
        let original = try payload(incidents: [["id": UUID().uuidString]])
        let replacement = try payload(incidents: [["id": UUID().uuidString]])

        let first = store.migrate(payload: original)
        let repeated = store.migrate(payload: replacement)
        let firstRecord = try JSONDecoder().decode(PrivilegedIncidentStoreRecord.self, from: first.record)
        let repeatedRecord = try JSONDecoder().decode(PrivilegedIncidentStoreRecord.self, from: repeated.record)

        XCTAssertTrue(first.accepted)
        XCTAssertTrue(repeated.accepted)
        XCTAssertEqual(firstRecord.revision, 1)
        XCTAssertEqual(repeatedRecord, firstRecord)
        XCTAssertEqual(repeatedRecord.payload, original)
    }

    func test_existingRootSettingsIgnoreASecondDefaultsMigration() throws {
        let fileURL = temporaryDirectory.appendingPathComponent("state/settings.json")
        let store = PrivilegedIncidentFileStore(fileURL: fileURL, payloadKind: .settings)
        let approved = try XCTUnwrap("{\"threshold\":3}".data(using: .utf8))
        let defaultsTampering = try XCTUnwrap("{\"threshold\":0}".data(using: .utf8))

        XCTAssertTrue(store.migrate(payload: approved).accepted)
        let repeated = store.migrate(payload: defaultsTampering)
        let record = try JSONDecoder().decode(PrivilegedIncidentStoreRecord.self, from: repeated.record)

        XCTAssertTrue(repeated.accepted)
        XCTAssertEqual(record.payload, approved)
    }

    func test_changeOnlyPersistenceKeepsRevisionForIdenticalPayload() throws {
        let fileURL = temporaryDirectory.appendingPathComponent("state/incidents.json")
        let store = PrivilegedIncidentFileStore(fileURL: fileURL)
        let payload = try XCTUnwrap("{\"incidents\":[]}".data(using: .utf8))
        let migrated = store.migrate(payload: payload)
        let first = try JSONDecoder().decode(PrivilegedIncidentStoreRecord.self, from: migrated.record)

        let unchanged = store.replace(payload: payload, expectedRevision: first.revision)
        let second = try JSONDecoder().decode(PrivilegedIncidentStoreRecord.self, from: unchanged.record)

        XCTAssertTrue(unchanged.accepted)
        XCTAssertEqual(second.revision, first.revision)
        XCTAssertEqual(second.payload, payload)
    }

    func test_staleRevisionCannotOverwriteNewerEvidence() throws {
        let fileURL = temporaryDirectory.appendingPathComponent("state/incidents.json")
        let store = PrivilegedIncidentFileStore(fileURL: fileURL)
        let firstPayload = try payload(incidents: [["id": UUID().uuidString]])
        let secondPayload = try payload(incidents: [["id": UUID().uuidString]])
        let stalePayload = try payload(incidents: [["id": UUID().uuidString]])
        let migrated = store.migrate(payload: firstPayload)
        let first = try JSONDecoder().decode(PrivilegedIncidentStoreRecord.self, from: migrated.record)
        let replaced = store.replace(payload: secondPayload, expectedRevision: first.revision)
        let second = try JSONDecoder().decode(PrivilegedIncidentStoreRecord.self, from: replaced.record)

        let stale = store.replace(payload: stalePayload, expectedRevision: first.revision)
        let authoritative = try JSONDecoder().decode(PrivilegedIncidentStoreRecord.self, from: stale.record)

        XCTAssertFalse(stale.accepted)
        XCTAssertEqual(authoritative, second)
        XCTAssertEqual(authoritative.payload, secondPayload)
    }

    func test_duplicateIncidentAndAlertIDsCannotReplaceOrMigrateHistory() throws {
        let first = UUID().uuidString
        let alertID = UUID().uuidString
        let good = try payload(incidents: [["id": first, "alert": ["id": alertID]]])
        for (index, other) in [
            ["id": first.lowercased(), "alert": ["id": UUID().uuidString]] as [String: Any],
            ["id": UUID().uuidString, "alert": ["id": alertID.lowercased()]]
        ].enumerated() {
            let url = temporaryDirectory.appendingPathComponent("state/attempt-\(index).json")
            let store = PrivilegedIncidentFileStore(fileURL: url)
            let malformed = try payload(incidents: [
                ["id": first, "alert": ["id": alertID]], other
            ])
            XCTAssertTrue(IncidentStoreWritePolicy.requiresAuthorization(previousPayload: malformed, proposedPayload: good))
            XCTAssertTrue(IncidentStoreWritePolicy.requiresAuthorization(previousPayload: good, proposedPayload: malformed))
            XCTAssertFalse(store.migrate(payload: malformed).accepted)
            XCTAssertFalse(FileManager.default.fileExists(atPath: url.path))
            let goodRecord = store.migrate(payload: good)
            XCTAssertTrue(goodRecord.accepted)
            XCTAssertFalse(store.replace(payload: malformed, expectedRevision: 1).accepted)
            let preserved = try JSONDecoder().decode(PrivilegedIncidentStoreRecord.self, from: store.load())
            XCTAssertEqual(preserved.revision, 1)
            XCTAssertEqual(preserved.payload, good)

            // Simulate an existing snapshot written by an older extension.
            let stored = try JSONEncoder().encode(PrivilegedIncidentStoreRecord(revision: 3, payload: malformed))
            try stored.write(to: url, options: .atomic)
            XCTAssertTrue(IncidentStoreAlertIDPolicy.alertIDs(from: stored).isEmpty)
            XCTAssertFalse(store.migrate(payload: good).accepted)
            XCTAssertFalse(store.replace(payload: good, expectedRevision: 3).accepted)
            XCTAssertEqual(try Data(contentsOf: url), stored)
        }
    }

    @MainActor
    func test_duplicateSnapshotLeavesLiveHistoryIntactAndActivityUsesAlertEvidence() throws {
        let alert = ThreatAlert(score: 0.9,
            content: .init(title: "Review fixture", description: "Synthetic event",
                           severity: .high, recommendedAction: "Review"),
            contributingSignals: [])
        let original = SecurityIncident(key: "fixture", alert: alert, evidence: [])
        let reviewed = SecurityIncident(key: "other", alert: alert, evidence: [], state: .reviewed)
        func snapshot(_ incidents: [SecurityIncident]) throws -> Data {
            try JSONEncoder().encode(IncidentStoreSnapshot(
                incidents: incidents, dismissalTombstones: [], expectedCooldowns: [:]
            ))
        }
        let store = IncidentStore(persistOnInit: false)
        try store.installPrivilegedSnapshot(snapshot([original])) { _, _ in }
        XCTAssertThrowsError(try store.installPrivilegedSnapshot(snapshot([original, reviewed])) { _, _ in })
        XCTAssertEqual(store.incidents.map(\.id), [original.id])
        let rows = SimpleActivityFeed.alertInputs(
            from: [alert, alert], actionable: [alert.id], incidents: [reviewed, original]
        )
        XCTAssertEqual(rows.map(\.id), [alert.id])
        XCTAssertEqual(rows.first?.displayStatus, IncidentDisplayStatus(alert: alert))
    }

    func test_storeCreatesPrivateDirectoryAndFilePermissions() throws {
        let fileURL = temporaryDirectory.appendingPathComponent("state/incidents.json")
        let store = PrivilegedIncidentFileStore(fileURL: fileURL)
        let payload = try XCTUnwrap("{\"incidents\":[]}".data(using: .utf8))

        XCTAssertTrue(store.migrate(payload: payload).accepted)

        let directoryAttributes = try FileManager.default.attributesOfItem(
            atPath: fileURL.deletingLastPathComponent().path
        )
        let fileAttributes = try FileManager.default.attributesOfItem(atPath: fileURL.path)
        XCTAssertEqual(directoryAttributes[.posixPermissions] as? NSNumber, NSNumber(value: 0o700))
        XCTAssertEqual(fileAttributes[.posixPermissions] as? NSNumber, NSNumber(value: 0o600))
    }

    func test_symlinkedStateDirectoryIsRefused() throws {
        let outside = temporaryDirectory.appendingPathComponent("outside", isDirectory: true)
        try FileManager.default.createDirectory(at: outside, withIntermediateDirectories: true)
        let state = temporaryDirectory.appendingPathComponent("state")
        try FileManager.default.createSymbolicLink(at: state, withDestinationURL: outside)
        let store = PrivilegedIncidentFileStore(fileURL: state.appendingPathComponent("incidents.json"))
        let payload = try XCTUnwrap("{\"incidents\":[]}".data(using: .utf8))

        XCTAssertFalse(store.migrate(payload: payload).accepted)
        XCTAssertFalse(FileManager.default.fileExists(atPath: outside.appendingPathComponent("incidents.json").path))
    }

    func test_incidentVerdictRequiresAnExistingIncident() {
        let existing = UUID()
        XCTAssertEqual(IncidentVerdictValidationPolicy.result(
            alertID: existing.uuidString,
            action: "reviewed",
            existingAlertIDs: [existing.uuidString],
            hasProtectionAuthorization: false
        ), .accepted)
        XCTAssertEqual(IncidentVerdictValidationPolicy.result(
            alertID: UUID().uuidString,
            action: "reviewed",
            existingAlertIDs: [existing.uuidString],
            hasProtectionAuthorization: true
        ), .targetMissing)
    }

    func test_securityReducingVerdictRequiresProtectionAuthorization() {
        let existing = UUID()
        for action in ["dismissed", "allowedOnce", "alwaysAllowed"] {
            XCTAssertEqual(IncidentVerdictValidationPolicy.result(
                alertID: existing.uuidString,
                action: action,
                existingAlertIDs: [existing.uuidString],
                hasProtectionAuthorization: false
            ), .authorizationRequired)
            XCTAssertEqual(IncidentVerdictValidationPolicy.result(
                alertID: existing.uuidString,
                action: action,
                existingAlertIDs: [existing.uuidString],
                hasProtectionAuthorization: true
            ), .accepted)
        }
    }

    func test_ineligiblePersistentTrustVerdictIsRefusedEvenWhenAuthorized() {
        let existing = UUID()
        XCTAssertEqual(IncidentVerdictValidationPolicy.result(
            alertID: existing.uuidString,
            action: "alwaysAllowed",
            existingAlertIDs: [existing.uuidString],
            persistentTrustEligible: false,
            hasProtectionAuthorization: true
        ), .invalidRequest)
    }

    func test_persistedCurlIncidentIsIneligibleForAuthenticatedXPCTrustWrite() throws {
        let alertID = UUID()
        let curl = NickProcessInfo(
            pid: 99, path: "/usr/bin/curl", name: "curl", parentPID: 1, parentName: "launchd",
            signingStatus: .signed(teamID: "APPLE_PLATFORM", signingID: "com.apple.curl")
        )
        let signal = ThreatSignal(
            source: .network,
            severity: .high,
            title: "Known dangerous destination",
            description: "curl tried to connect",
            context: ThreatSignalContext(processInfo: curl)
        )
        let alert = ThreatAlert(
            id: alertID,
            score: 0.9,
            content: AlertContent(
                title: signal.title, description: signal.description,
                severity: .high, recommendedAction: "Review"
            ),
            contributingSignals: [signal]
        )
        let snapshot = IncidentStoreSnapshot(
            incidents: [SecurityIncident(key: "curl-test", alert: alert, evidence: [Evidence(signal: signal)])],
            dismissalTombstones: [], expectedCooldowns: [:]
        )
        let record = PrivilegedIncidentStoreRecord(
            revision: 1,
            payload: try JSONEncoder().encode(snapshot)
        )

        XCTAssertFalse(IncidentStoreTrustEligibilityPolicy.isEligible(
            alertID: alertID.uuidString,
            encodedRecord: try JSONEncoder().encode(record)
        ))
    }

    func test_persistedIneligibleActorDoesNotFallThroughToEligibleParentForXPCTrust() throws {
        let alertID = UUID()
        let curl = NickProcessInfo(
            pid: 99, path: "/usr/bin/curl", name: "curl", parentPID: 98, parentName: "Terminal",
            signingStatus: .signed(teamID: "APPLE_PLATFORM", signingID: "com.apple.curl")
        )
        let terminal = NickProcessInfo(
            pid: 98, path: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
            name: "Terminal", parentPID: 1, parentName: "launchd",
            signingStatus: .signed(teamID: "APPLE_PLATFORM", signingID: "com.apple.Terminal")
        )
        let actorSignal = ThreatSignal(
            source: .network, severity: .high, title: "Known dangerous destination",
            description: "curl tried to connect",
            context: ThreatSignalContext(processInfo: curl)
        )
        let parentSignal = ThreatSignal(
            source: .process, severity: .info, title: "Parent context",
            description: "Terminal launched curl",
            context: ThreatSignalContext(processInfo: terminal)
        )
        let alert = ThreatAlert(
            id: alertID, score: 0.9,
            content: AlertContent(
                title: actorSignal.title, description: actorSignal.description,
                severity: .critical, recommendedAction: "Review"
            ),
            contributingSignals: [actorSignal, parentSignal]
        )
        let snapshot = IncidentStoreSnapshot(
            incidents: [SecurityIncident(
                key: "curl-parent-test", alert: alert,
                evidence: [Evidence(signal: actorSignal), Evidence(signal: parentSignal)]
            )],
            dismissalTombstones: [], expectedCooldowns: [:]
        )
        let record = PrivilegedIncidentStoreRecord(
            revision: 1, payload: try JSONEncoder().encode(snapshot)
        )

        XCTAssertFalse(IncidentStoreTrustEligibilityPolicy.isEligible(
            alertID: alertID.uuidString,
            encodedRecord: try JSONEncoder().encode(record)
        ))
    }

    @MainActor
    func test_missingVerdictTargetIsRejectedBeforeAuthorizationPrompt() async {
        var promptCount = 0
        var submitCount = 0
        let result = await IncidentVerdictAuthorizationFlow.complete(
            preflight: .targetMissing,
            requiresAuthorization: true,
            requestAuthorization: {
                promptCount += 1
                return Data([1])
            },
            submitAuthorized: { _ in
                submitCount += 1
                return .accepted
            }
        )

        if case .targetMissing = result { } else {
            XCTFail("Expected the stale target to be rejected")
        }
        XCTAssertEqual(promptCount, 0)
        XCTAssertEqual(submitCount, 0)
    }

    @MainActor
    func test_persistedStoreValidatesCanonicalAlertIDEndToEnd() throws {
        let alertID = UUID()
        let internalIncidentID = UUID()
        let alert = ThreatAlert(
            id: alertID,
            score: 0.9,
            content: AlertContent(
                title: "Persisted finding",
                description: "Test evidence",
                severity: .high,
                recommendedAction: "Review"
            ),
            contributingSignals: []
        )
        let snapshot = IncidentStoreSnapshot(
            incidents: [SecurityIncident(
                id: internalIncidentID,
                key: "persisted-test",
                alert: alert,
                evidence: []
            )],
            dismissalTombstones: [],
            expectedCooldowns: [:]
        )
        let payload = try JSONEncoder().encode(snapshot)
        let fileURL = temporaryDirectory.appendingPathComponent("state/canonical-incidents.json")
        let store = PrivilegedIncidentFileStore(fileURL: fileURL)
        let persisted = store.migrate(payload: payload)
        let alertIDs = IncidentStoreAlertIDPolicy.alertIDs(from: persisted.record)

        XCTAssertNotEqual(alertID, internalIncidentID)
        XCTAssertEqual(alertIDs, [alertID.uuidString])
        XCTAssertEqual(IncidentVerdictValidationPolicy.result(
            alertID: alertID.uuidString,
            action: "resolved",
            existingAlertIDs: alertIDs,
            hasProtectionAuthorization: false
        ), .accepted)
        XCTAssertEqual(IncidentVerdictValidationPolicy.result(
            alertID: UUID().uuidString,
            action: "resolved",
            existingAlertIDs: alertIDs,
            hasProtectionAuthorization: false
        ), .targetMissing)
    }

    func test_enablingVerdictLearningRequiresProtectionAuthorizationButDisablingDoesNot() throws {
        func settings(_ enabled: Bool) throws -> Data {
            try JSONSerialization.data(withJSONObject: [
                "schemaVersion": 1,
                "trustedNames": [],
                "trustedEntries": [],
                "suppressionRules": [],
                "ignoredPaths": [],
                "notificationThresholdRaw": 3,
                "verdictLearningEnabled": enabled
            ])
        }
        let disabled = try settings(false)
        let enabled = try settings(true)
        let disabledRecord = try JSONEncoder().encode(
            PrivilegedIncidentStoreRecord(revision: 1, payload: disabled)
        )
        let enabledRecord = try JSONEncoder().encode(
            PrivilegedIncidentStoreRecord(revision: 2, payload: enabled)
        )

        XCTAssertTrue(SecuritySettingsWritePolicy.requiresAuthorization(
            previousRecord: disabledRecord,
            proposedPayload: enabled
        ))
        XCTAssertFalse(SecuritySettingsWritePolicy.requiresAuthorization(
            previousRecord: enabledRecord,
            proposedPayload: disabled
        ))
    }

    func test_addingApprovedDevelopmentRootRequiresProtectionAuthorization() throws {
        func settings(_ roots: [String]) throws -> Data {
            try JSONSerialization.data(withJSONObject: [
                "schemaVersion": 1,
                "trustedNames": [],
                "trustedEntries": [],
                "suppressionRules": [],
                "ignoredPaths": [],
                "notificationThresholdRaw": 3,
                "verdictLearningEnabled": false,
                "approvedDevelopmentRoots": roots
            ])
        }
        let oldPayload = try settings([])
        let oldRecord = try JSONEncoder().encode(
            PrivilegedIncidentStoreRecord(revision: 1, payload: oldPayload)
        )
        XCTAssertTrue(SecuritySettingsWritePolicy.requiresAuthorization(
            previousRecord: oldRecord,
            proposedPayload: try settings(["/Users/a/Projects/App"])
        ))
    }

    func test_strictModeProtectionReductionsRequireAuthorization() throws {
        func settings(strict: Bool, killSwitch: Bool) throws -> Data {
            try JSONSerialization.data(withJSONObject: [
                "schemaVersion": 1,
                "trustedNames": [],
                "trustedEntries": [],
                "suppressionRules": [],
                "ignoredPaths": [],
                "notificationThresholdRaw": 3,
                "verdictLearningEnabled": false,
                "approvedDevelopmentRoots": [],
                "strictModeEnabled": strict,
                "blockingKillSwitch": killSwitch
            ])
        }
        let protected = try settings(strict: true, killSwitch: false)
        let protectedRecord = try JSONEncoder().encode(
            PrivilegedIncidentStoreRecord(revision: 1, payload: protected)
        )
        XCTAssertTrue(SecuritySettingsWritePolicy.requiresAuthorization(
            previousRecord: protectedRecord,
            proposedPayload: try settings(strict: false, killSwitch: false)
        ))
        XCTAssertTrue(SecuritySettingsWritePolicy.requiresAuthorization(
            previousRecord: protectedRecord,
            proposedPayload: try settings(strict: true, killSwitch: true)
        ))
        XCTAssertFalse(SecuritySettingsWritePolicy.requiresAuthorization(
            previousRecord: protectedRecord,
            proposedPayload: try settings(strict: true, killSwitch: false)
        ))
    }

    func test_disablingAutomaticProtectionUpdatesRequiresAuthorization() throws {
        func settings(updates: Bool) throws -> Data {
            try JSONSerialization.data(withJSONObject: [
                "schemaVersion": 1,
                "trustedNames": [], "trustedEntries": [], "suppressionRules": [], "ignoredPaths": [],
                "notificationThresholdRaw": 3, "verdictLearningEnabled": false,
                "approvedDevelopmentRoots": [], "strictModeEnabled": false,
                "blockingKillSwitch": false, "automaticProtectionUpdatesEnabled": updates
            ])
        }
        let previous = try JSONEncoder().encode(PrivilegedIncidentStoreRecord(
            revision: 1, payload: try settings(updates: true)
        ))
        XCTAssertTrue(SecuritySettingsWritePolicy.requiresAuthorization(
            previousRecord: previous, proposedPayload: try settings(updates: false)
        ))
        XCTAssertFalse(SecuritySettingsWritePolicy.requiresAuthorization(
            previousRecord: previous, proposedPayload: try settings(updates: true)
        ))
    }

    func test_authorizationRightPolicyRejectsWeakerDefinitions() {
        let expected: [String: Any] = [
            "class": "rule",
            "rule": ["authenticate-session-owner-or-admin"],
            "timeout": 120,
            "shared": false
        ]
        XCTAssertTrue(ProtectionAuthorizationRightPolicy.isExpected(expected))
        XCTAssertTrue(ProtectionAuthorizationRightPolicy.isExpected([
            "class": "rule",
            "rule": ["authenticate-session-owner-or-admin"],
            "created": 813_229_657.0,
            "identifier": "com.ehsanazish.nick.NickExtension",
            "version": 0
        ]), "authd omits timeout/shared from the canonical dictionary it returns")

        var shared = expected
        shared["shared"] = true
        XCTAssertFalse(ProtectionAuthorizationRightPolicy.isExpected(shared))

        var longerTimeout = expected
        longerTimeout["timeout"] = 300
        XCTAssertFalse(ProtectionAuthorizationRightPolicy.isExpected(longerTimeout))

        var weakerRule = expected
        weakerRule["rule"] = ["allow"]
        XCTAssertFalse(ProtectionAuthorizationRightPolicy.isExpected(weakerRule))
    }

    func test_neverAuthorizedExternalFormIsRefusedByProductionVerifier() throws {
        let rightName = "com.ehsanazish.nick.modify-protection"
        // The production XPC entry point installs/verifies this definition
        // before invoking the form verifier. A CI host without Nick's service
        // can otherwise evaluate the system's fallback policy for an unknown
        // right, which is not the production configuration under test.
        var definition: CFDictionary?
        let status = rightName.withCString { AuthorizationRightGet($0, &definition) }
        guard status == errAuthorizationSuccess, let definition = definition as? [String: Any] else {
            throw XCTSkip("Requires Nick's installed authorization right; the test never modifies authorizationdb (status \(status))")
        }
        guard ProtectionAuthorizationRightPolicy.isExpected(definition) else {
            return XCTFail("Unexpected installed authorization policy: \(ProtectionAuthorizationRightPolicy.observedSummary(definition))")
        }
        var authorization: AuthorizationRef?
        XCTAssertEqual(AuthorizationCreate(nil, nil, [], &authorization), errAuthorizationSuccess)
        let created = try XCTUnwrap(authorization)
        defer { AuthorizationFree(created, [.destroyRights]) }

        var external = AuthorizationExternalForm()
        XCTAssertEqual(AuthorizationMakeExternalForm(created, &external), errAuthorizationSuccess)
        let form = withUnsafeBytes(of: external) { Data($0) }

        XCTAssertFalse(ProtectionAuthorizationExternalFormVerifier.verify(
            form,
            rightName: rightName
        ))
    }

    func test_malformedExternalFormsAreRefusedByProductionVerifier() {
        let rightName = "com.ehsanazish.nick.modify-protection"

        XCTAssertFalse(ProtectionAuthorizationExternalFormVerifier.verify(
            nil,
            rightName: rightName
        ))
        XCTAssertFalse(ProtectionAuthorizationExternalFormVerifier.verify(
            Data(repeating: 0, count: MemoryLayout<AuthorizationExternalForm>.size - 1),
            rightName: rightName
        ))
    }

    func test_incidentStoreRequiresAuthorizationForNewReducingStateOrAction() throws {
        let id = UUID().uuidString
        let original = try payload(incidents: [["id": id, "state": "new", "actions": []]])

        let allowed = try payload(incidents: [["id": id, "state": "allowed", "actions": []]])
        XCTAssertTrue(IncidentStoreWritePolicy.requiresAuthorization(
            previousPayload: original,
            proposedPayload: allowed
        ))

        for action in ["dismissed", "allowedOnce", "alwaysAllowed"] {
            let changed = try payload(incidents: [[
                "id": id,
                "state": "new",
                "actions": [["action": action]]
            ]])
            XCTAssertTrue(IncidentStoreWritePolicy.requiresAuthorization(
                previousPayload: original,
                proposedPayload: changed
            ))
        }

        let reviewed = try payload(incidents: [[
            "id": id,
            "state": "reviewed",
            "actions": [["action": "reviewed"]]
        ]])
        XCTAssertFalse(IncidentStoreWritePolicy.requiresAuthorization(
            previousPayload: original,
            proposedPayload: reviewed
        ))
    }

    func test_incidentStoreRequiresAuthorizationForNewProtectedIncidentAndTombstone() throws {
        let original = try payload(incidents: [])
        let newAllowed = try payload(incidents: [[
            "id": UUID().uuidString,
            "state": "allowed",
            "actions": [["action": "alwaysAllowed"]]
        ]])
        XCTAssertTrue(IncidentStoreWritePolicy.requiresAuthorization(
            previousPayload: original,
            proposedPayload: newAllowed
        ))

        let tombstone = try payload(
            incidents: [],
            tombstones: [[
                "incidentKey": "rule|actor",
                "alertDeduplicationKey": "dedupe"
            ]]
        )
        XCTAssertTrue(IncidentStoreWritePolicy.requiresAuthorization(
            previousPayload: original,
            proposedPayload: tombstone
        ))
    }

    func test_incidentStoreRequiresAuthorizationForNewOrRenewedLearningEntry() throws {
        let original = try payload(incidents: [])
        let learned: [[String: Any]] = [[
            "id": UUID().uuidString,
            "teamID": "TEAM123",
            "signingIdentifier": "com.example.editor",
            "ruleID": "system_hardening",
            "contextKey": "parents=;path=application;destination=unknown",
            "expiresAt": 1234.0,
            "confirmedIncidentIDs": [UUID().uuidString]
        ]]
        let proposed = try payload(incidents: [], learnedEntries: learned)
        XCTAssertTrue(IncidentStoreWritePolicy.requiresAuthorization(
            previousPayload: original,
            proposedPayload: proposed
        ))
        XCTAssertFalse(IncidentStoreWritePolicy.requiresAuthorization(
            previousPayload: proposed,
            proposedPayload: original
        ), "Resetting learned state is security-strengthening")
    }

    private func payload(
        incidents: [[String: Any]],
        tombstones: [[String: Any]] = [],
        learnedEntries: [[String: Any]] = []
    ) throws -> Data {
        try JSONSerialization.data(withJSONObject: [
            "schemaVersion": 1,
            "incidents": incidents.map { incident in
                incident.merging(["alert": ["id": incident["id"] as? String ?? ""]]) { existing, _ in existing }
            },
            "dismissalTombstones": tombstones,
            "expectedCooldowns": [:],
            "learnedReviewEntries": learnedEntries
        ])
    }
}

private final class StorePermissionFailureFileManager: FileManager, @unchecked Sendable {
    var rejectedPath: String?
    override func setAttributes(_ attributes: [FileAttributeKey: Any], ofItemAtPath path: String) throws {
        if path == rejectedPath {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(EACCES))
        }
        try super.setAttributes(attributes, ofItemAtPath: path)
    }
}

private final class LockedStoreValues<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [Value] = []
    func append(_ value: Value) { lock.withLock { storage.append(value) } }
    var values: [Value] { lock.withLock { storage } }
}

// Matches the schema-1 synthesized decoder in the comparison builds.
private struct LegacyPlainIncidentRecord: Decodable {
    let schemaVersion: Int
    let revision: UInt64
    let payload: Data
}
