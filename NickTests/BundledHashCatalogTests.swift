import SQLite3
import XCTest
@testable import Nick

final class BundledHashCatalogTests: XCTestCase {
    func testSignedSnapshotIsAtomicRetryableAndWithdrawsOnlyItsOwnHashes() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let path = directory.appendingPathComponent("hashes.sqlite").path
        let catalogURL = directory.appendingPathComponent("catalog.json")
        let a = String(repeating: "a", count: 64)
        let b = String(repeating: "b", count: 64)
        let c = String(repeating: "c", count: 64)
        let d = String(repeating: "d", count: 64)
        let catalog = BundledHashCatalog(version: 1, retrievedAt: "2026-01-01T00:00:00Z",
                                         entries: [.init(hash: b, name: "bundled", family: "fixture", severity: "high")])
        try JSONEncoder().encode(catalog).write(to: catalogURL)
        let database = SignatureDatabase(path: path, bundledCatalogURL: catalogURL)
        database.upsert(hash: a, name: "local", family: "fixture", severity: "high")
        func entry(_ hash: String) -> ThreatIntelligenceBundlePayload.HashEntry {
            .init(sha256: hash, name: "signed", family: "fixture", severity: "high")
        }
        var connection: OpaquePointer?
        XCTAssertEqual(sqlite3_open(path, &connection), SQLITE_OK)
        defer { sqlite3_close(connection) }
        let legacy = "INSERT INTO signatures VALUES ('\(d)','legacy','fixture','high','date','known-id')"
        XCTAssertEqual(sqlite3_exec(connection, legacy, nil, nil, nil), SQLITE_OK)
        XCTAssertNotNil(database.lookup(hash: d))
        try database.applySignedHashes([entry(a), entry(b), entry(c)], version: 1)
        XCTAssertEqual(database.lookup(hash: b)?.name, "signed")
        XCTAssertNil(database.lookup(hash: d))
        XCTAssertEqual(database.count, 3)

        let canaries = [a, b, c].enumerated().map { index, hash in
            ThreatIntelligenceBundlePayload.HashEntry(sha256: hash, name: "canary", family: "fixture",
                                                      severity: "high", identifier: "NICK_CANARY_\(index)")
        }
        try database.applySignedHashes(canaries, version: 2)
        XCTAssertEqual(database.lookup(hash: a)?.name, "local")
        XCTAssertEqual(database.lookup(hash: b)?.name, "bundled")
        XCTAssertEqual(database.lookup(hash: c)?.isTestIndicator, true)

        let failCommit = """
            CREATE TRIGGER reject_generation BEFORE INSERT ON metadata
            WHEN NEW.key='signed_snapshot_version'
            BEGIN SELECT RAISE(ABORT, 'injected storage error'); END;
            """
        XCTAssertEqual(sqlite3_exec(connection, failCommit, nil, nil, nil), SQLITE_OK)
        XCTAssertThrowsError(try database.applySignedHashes([], version: 3))
        XCTAssertEqual(database.lookup(hash: c)?.name, "canary")
        let reopened = SignatureDatabase(path: path, bundledCatalogURL: catalogURL)
        XCTAssertEqual(reopened.lookup(hash: c)?.name, "canary")
        XCTAssertEqual(sqlite3_exec(connection, "DROP TRIGGER reject_generation;", nil, nil, nil), SQLITE_OK)
        try reopened.applySignedHashes([], version: 3)
        XCTAssertNil(reopened.lookup(hash: c))
        XCTAssertEqual(reopened.lookup(hash: a)?.name, "local")
        XCTAssertEqual(reopened.lookup(hash: b)?.name, "bundled")
        XCTAssertEqual(reopened.count, 2)
        XCTAssertThrowsError(try reopened.applySignedHashes([entry(c)], version: 1))
        XCTAssertNil(database.lookup(hash: c))
    }

    func test_catalogValidationNormalizesValidEntry() throws {
        let validHash = String(repeating: "A", count: 64)
        let catalog = BundledHashCatalog(version: 2, retrievedAt: "2026-10-09T00:00:00Z", entries: [
            .init(hash: validHash, name: " EICAR test ", family: " Test ", severity: "HIGH"),
        ])

        XCTAssertEqual(try catalog.validatedEntries(), [
            .init(hash: validHash.lowercased(), name: "EICAR test", family: "Test", severity: "high")
        ])
    }

    func test_catalogRejectsMalformedEntryInsteadOfPartiallyLoading() {
        let catalog = BundledHashCatalog(
            version: 2,
            retrievedAt: "2026-10-09T00:00:00Z",
            entries: [.init(hash: "not-a-hash", name: "Bad", family: "Test", severity: "critical")]
        )

        XCTAssertThrowsError(try catalog.validatedEntries()) { error in
            XCTAssertEqual(error as? BundledHashCatalog.ValidationError, .malformedEntry(index: 0))
        }
    }

    func test_catalogRejectsEntriesBeyondTheSizeCap() {
        let entry = BundledHashCatalog.Entry(
            hash: String(repeating: "a", count: 64),
            name: "Fixture",
            family: "Test",
            severity: "low"
        )
        let catalog = BundledHashCatalog(
            version: 2,
            retrievedAt: "2026-10-09T00:00:00Z",
            entries: Array(repeating: entry, count: BundledHashCatalog.maximumEntryCount + 1)
        )

        XCTAssertThrowsError(try catalog.validatedEntries()) { error in
            XCTAssertEqual(
                error as? BundledHashCatalog.ValidationError,
                .tooManyEntries(actual: 5_001, maximum: 5_000)
            )
        }
    }

    func test_bundledCatalogContainsKnownEICARHash() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        let data = try Data(contentsOf: root.appendingPathComponent("NickExtension/known-threat-hashes.json"))
        let catalog = try JSONDecoder().decode(BundledHashCatalog.self, from: data)

        XCTAssertGreaterThan(catalog.version, 0)
        let entries = try catalog.validatedEntries()
        XCTAssertEqual(entries.count, 40)
        XCTAssertEqual(catalog.version, 4)
        XCTAssertEqual(entries.filter { $0.family == "AMOS" }.count, 5)
        XCTAssertTrue(entries.contains {
            $0.hash == "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
                && $0.family == "Test"
                && $0.severity == "low"
        })

        let knownHash = "BBBFE62CF15006014E356885FBC7447E3FD37C3743E0522B1F8320AD5C3791C9"
        let match = try catalog.entry(matchingSHA256: knownHash)
        XCTAssertEqual(match?.family, "DazzleSpy")
        XCTAssertEqual(match?.severity, "high")
    }

    func testV3UpgradeImportsAllTenNewIndicatorsWithoutDroppingEarlierHashes() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        let url = root.appendingPathComponent("NickExtension/known-threat-hashes.json")
        let catalog = try JSONDecoder().decode(BundledHashCatalog.self, from: Data(contentsOf: url))
        let oldFamilies: Set<String> = ["Test", "DazzleSpy", "GMERA", "Keydnap", "CloudMensis", "AMOS"]
        let entries = try catalog.validatedEntries()
        let previous = entries.filter { oldFamilies.contains($0.family) }
        XCTAssertEqual(previous.count, 30)
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let path = directory.appendingPathComponent("isolated.sqlite").path
        let oldURL = directory.appendingPathComponent("previous.json")
        let old = BundledHashCatalog(version: 3, retrievedAt: "2026-12-18T15:55:01Z", entries: previous)
        try JSONEncoder().encode(old).write(to: oldURL)
        let before = SignatureDatabase(path: path, bundledCatalogURL: oldURL)
        for entry in entries where !oldFamilies.contains(entry.family) {
            XCTAssertNil(before.lookup(hash: entry.hash))
        }
        let after = SignatureDatabase(path: path, bundledCatalogURL: url)
        for entry in entries {
            let hit = try XCTUnwrap(after.lookup(hash: entry.hash))
            XCTAssertEqual(hit.family, entry.family)
            if !oldFamilies.contains(entry.family) {
                XCTAssertFalse(hit.isTestIndicator)
                XCTAssertEqual(entry.severity, "high")
            }
        }
        XCTAssertNil(after.lookup(hash: String(repeating: "0", count: 64)))
    }

    func test_provenanceManifestMatchesCatalogAndDocumentsCap() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        let manifestData = try Data(contentsOf: root.appendingPathComponent(
            "NickExtension/known-threat-hashes.provenance.json"
        ))
        let catalogData = try Data(contentsOf: root.appendingPathComponent(
            "NickExtension/known-threat-hashes.json"
        ))
        let manifest = try XCTUnwrap(
            JSONSerialization.jsonObject(with: manifestData) as? [String: Any]
        )
        let catalog = try JSONDecoder().decode(BundledHashCatalog.self, from: catalogData)

        XCTAssertEqual(manifest["catalogVersion"] as? Int, catalog.version)
        XCTAssertEqual(manifest["retrievedAt"] as? String, catalog.retrievedAt)
        XCTAssertEqual(manifest["entryCount"] as? Int, try catalog.validatedEntries().count)
        XCTAssertEqual(manifest["maximumEntries"] as? Int, BundledHashCatalog.maximumEntryCount)

        let sources = try XCTUnwrap(manifest["sources"] as? [[String: Any]])
        let pinned = [
            "GoSearch22": ["b94e5666d0afc1fa49923c7a7faaa664f51f0581ec0192a08218d68fb079f3cf"],
            "BeaverTail": ["0f5f0a3ac843df675168f82021c24180ea22f764f87f82f9f77fe8f0ba0b7132",
                           "d801ad1beeab3500c65434da51326d7648a3c54923d794b2411b7b6a2960f31e"]
        ]
        let published = sources.compactMap { $0["sha256"] as? [String] }.flatMap { $0 }
        let campaign = try XCTUnwrap(sources.first { $0["name"] as? String == "Google Threat Intelligence Group UNC1069" })
        let hashes = try XCTUnwrap(campaign["sha256"] as? [String])
        XCTAssertEqual(Set(hashes).count, 7)
        for hash in hashes {
            XCTAssertEqual(published.filter { $0 == hash }.count, 1)
            let hit = try XCTUnwrap(catalog.entry(matchingSHA256: hash))
            XCTAssertTrue(["DEEPBREATH", "SUGARLOADER", "WAVESHAPER", "HYPERCALL", "CHROMEPUSH", "SILENCELIFT"].contains(hit.family))
        }
        for (family, hashes) in pinned {
            for hash in hashes {
                XCTAssertEqual(published.filter { $0 == hash }.count, 1)
                let match = try XCTUnwrap(catalog.entry(matchingSHA256: hash))
                XCTAssertEqual(match.family, family)
                XCTAssertEqual(match.severity, "high")
            }
        }
        XCTAssertNil(try catalog.entry(matchingSHA256: String(repeating: "0", count: 64)))
        let eset = try XCTUnwrap(sources.first { $0["name"] as? String == "ESET malware-ioc" })
        XCTAssertEqual(eset["licence"] as? String, "BSD-2-Clause")
        XCTAssertEqual(
            eset["commit"] as? String,
            "17baf44964a77368e9149f4f593eb098beddf1c5"
        )
    }

    func test_esetBSDNoticeShipsInsideHostAppResources() throws {
        let noticeURL = try XCTUnwrap(Bundle.main.url(
            forResource: "eset",
            withExtension: "txt",
            subdirectory: "Rules/families/LICENSES"
        ))
        let notice = try String(contentsOf: noticeURL, encoding: .utf8)
        XCTAssertTrue(notice.contains("Redistribution and use in source and binary forms"))
        XCTAssertTrue(notice.contains("Copyright (c) 2014-2018 ESET"))
    }
}
