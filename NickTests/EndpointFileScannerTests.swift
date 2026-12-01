import XCTest
@testable import Nick

final class EndpointFileScannerTests: XCTestCase {
    func testIncompleteScanRetriesAnUnchangedFileAndFindsItsPattern() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("fixture")
        try Data("Nick harmless test marker".utf8).write(to: file)
        let database = SignatureDatabase(path: directory.appendingPathComponent("catalog.db").path, bundledCatalogURL: nil)
        let cache = ScanCache()
        let engine = try YARAEngine(rulesDirectory: directory.path)
        let scanner = FileScanner(signatureDB: database, cache: cache, yaraEngine: engine)

        let incomplete = scanner.scan(filePath: file.path)
        XCTAssertFalse(incomplete.hash.isEmpty)
        XCTAssertFalse(incomplete.patternScanCompleted)
        XCTAssertFalse(incomplete.isThreat)
        XCTAssertNil(cache.lookup(path: file.path))

        let rule = """
        rule nick_fixture_marker {
          meta:
            class = "signature"
            severity = "high"
          strings:
            $marker = "Nick harmless test marker"
          condition:
            $marker
        }
        """
        try rule.write(to: directory.appendingPathComponent("fixture.yar"), atomically: true, encoding: .utf8)
        let result = scanner.scan(filePath: file.path)
        XCTAssertEqual(result.identity, incomplete.identity)
        XCTAssertTrue(result.patternScanCompleted)
        XCTAssertTrue(result.isThreat)
        XCTAssertTrue(try XCTUnwrap(cache.lookup(path: file.path)).patternScanCompleted)

        let clean = directory.appendingPathComponent("other")
        try Data("unrelated".utf8).write(to: clean)
        XCTAssertFalse(scanner.scan(filePath: clean.path).isThreat)
        XCTAssertTrue(try XCTUnwrap(cache.lookup(path: clean.path)).patternScanCompleted)
    }

    func testUnavailablePatternsKeepPositiveHashAndDoNotCacheNegativeHash() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("fixture")
        try Data("Nick exact hash fixture".utf8).write(to: file)
        let database = SignatureDatabase(path: directory.appendingPathComponent("catalog.db").path, bundledCatalogURL: nil)
        let cache = ScanCache()
        let scanner = FileScanner(signatureDB: database, cache: cache)
        let incomplete = scanner.scan(filePath: file.path)
        XCTAssertFalse(incomplete.patternScanCompleted)
        XCTAssertNil(cache.lookup(path: file.path))
        database.upsert(hash: incomplete.hash, name: "fixture", family: "test", severity: "high")
        for _ in 0..<2 {
            let result = scanner.scan(filePath: file.path)
            XCTAssertTrue(result.isThreat)
            XCTAssertTrue(result.mayBlock)
            XCTAssertFalse(result.patternScanCompleted)
        }
        XCTAssertTrue(try XCTUnwrap(cache.lookup(path: file.path)).mayBlock)
    }
}
