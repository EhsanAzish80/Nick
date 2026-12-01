// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Foundation
#if NICK_UNIT_TESTS
@testable import Nick
#endif
import SQLite3
import os


/// `SQLITE_TRANSIENT`: SQLite copies the bound text immediately. Passing `nil`
/// (`SQLITE_STATIC`) told SQLite to keep using a pointer that Swift only
/// guarantees for the duration of the bind call — temporaries such as a
/// formatted date string were already freed when the statement ran.
nonisolated(unsafe) private let sqliteTransient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

// MARK: - SignatureDatabase

/// SQLite-backed store for known-malware SHA-256 hashes.
///
/// The database lives at a path writable by the extension (root-owned):
/// `/Library/Application Support/com.ehsanazish.nick/signatures.db`
///
/// **Schema:**
/// ```sql
/// CREATE TABLE signatures (
///     hash      TEXT PRIMARY KEY,   -- lowercase hex SHA-256
///     name      TEXT NOT NULL,      -- e.g. "Trojan.Mac.Genieo"
///     family    TEXT NOT NULL,      -- e.g. "Trojan"
///     severity  TEXT NOT NULL,      -- "low" | "medium" | "high" | "critical"
///     added_at  TEXT NOT NULL,      -- ISO-8601
///     indicator_id TEXT             -- verified signed-bundle identifier, if any
/// )
/// ```
///
/// A versioned catalog bundled in the signed extension seeds fresh installs.
///
/// All public methods are safe to call from any thread. An internal `NSLock`
/// serialises concurrent reads and writes.
final class SignatureDatabase {

    // MARK: - Types

    struct ThreatMatch {
        let hash: String
        let name: String
        let family: String
        let severity: String   // raw string — maps to ESEvent severity at the caller
        /// Present only when this row came from a verified signed bundle.
        let indicatorIdentifier: String?

        var isTestIndicator: Bool {
            ThreatIntelligenceCanary.isTestIdentifier(indicatorIdentifier)
        }
    }

    // MARK: - Constants

    static let dbDirectory = "/Library/Application Support/com.ehsanazish.nick"
    static let dbPath      = "\(dbDirectory)/signatures.db"

    // MARK: - Private

    private static let logger = Logger(
        subsystem: "com.ehsanazish.nick.NickExtension",
        category: "SignatureDatabase"
    )

    private var db: OpaquePointer?
    private let lock = NSLock()
    // AUTH reads this small publication only. No SQLite or database lock on its path.
    private let catalogState = OSAllocatedUnfairLock(initialState: (available: false, revision: UInt64(0)))
    private var countCache: (revision: Int64, changes: Int64, count: Int)?
    var hasSignatures: Bool { catalogState.withLock { $0.available } }
    var catalogRevision: UInt64 { catalogState.withLock { $0.revision } }
    private(set) var bundledCatalogEntryCount = 0
    private(set) var bundledCatalogRetrievedAt: String?

    // MARK: - Init

    /// Opens (or creates) the signatures database.
    ///
    /// - Parameter path: Path to the SQLite file. Defaults to `SignatureDatabase.dbPath`.
    init(
        path: String = SignatureDatabase.dbPath,
        bundledCatalogURL: URL? = Bundle.main.url(
            forResource: "known-threat-hashes",
            withExtension: "json"
        )
    ) {
        ensureDirectory(at: URL(fileURLWithPath: path).deletingLastPathComponent().path)

        if sqlite3_open(path, &db) != SQLITE_OK {
            let msg = db.map { String(cString: sqlite3_errmsg($0)) } ?? "unknown error"
            Self.logger.critical("Failed to open signature database at \(path): \(msg)")
            return
        }

        applyPragmas()
        createTableIfNeeded()
        createMetadataTableIfNeeded()
        if let available = try? queryInteger("SELECT EXISTS(SELECT 1 FROM effective_signatures);") {
            catalogState.withLock { $0.available = available != 0 }
        }
        loadBundledCatalog(from: bundledCatalogURL)
        Self.logger.info("Signature database ready at \(path)")
    }

    deinit {
        sqlite3_close(db)
    }

    // MARK: - Public API

    /// Looks up `hash` (lowercase SHA-256 hex) in the database.
    ///
    /// - Returns: `ThreatMatch` if the hash is known malware; `nil` otherwise.
    /// - Complexity: O(1) — indexed by primary key.
    func lookup(hash: String) -> ThreatMatch? {
        lookupSnapshot(hash: hash).match
    }

    /// Bind the positive or negative verdict to the same committed generation.
    func lookupSnapshot(hash: String) -> (match: ThreatMatch?, revision: UInt64) {
        lock.withLock { (queryMatch(hash: hash), catalogRevision) }
    }

    private func queryMatch(hash: String) -> ThreatMatch? {
        guard let db else { return nil }

        let sql = """
            SELECT hash, name, family, severity, indicator_id FROM effective_signatures
            WHERE hash = ? ORDER BY source_priority;
            """
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { return nil }
        defer { sqlite3_finalize(stmt) }

        sqlite3_bind_text(stmt, 1, hash, -1, sqliteTransient)
        var testMatch: ThreatMatch?
        while sqlite3_step(stmt) == SQLITE_ROW {
            let match = ThreatMatch(
                hash: columnText(stmt, 0), name: columnText(stmt, 1),
                family: columnText(stmt, 2), severity: columnText(stmt, 3),
                indicatorIdentifier: columnOptionalText(stmt, 4)
            )
            // A validation marker must never downgrade independent protection.
            if !match.isTestIndicator { return match }
            if testMatch == nil { testMatch = match }
        }
        return testMatch
    }

    /// Inserts or replaces a signature entry.
    ///
    /// Thread-safe primitive retained for local catalog maintenance.
    func upsert(hash: String, name: String, family: String, severity: String) {
        bulkUpsert([(hash, name, family, severity)])
    }

    /// Independent local indicators survive replacement of either catalog.
    func bulkUpsert(_ entries: [(hash: String, name: String, family: String, severity: String)]) {
        do {
            try transaction {
                try write(entries.map { .init(sha256: $0.hash, name: $0.name, family: $0.family, severity: $0.severity) },
                          to: .local)
            }
        } catch {
            Self.logger.error("Local signature update failed: \(error.localizedDescription)")
        }
    }

    /// Returns the total number of signatures in the database.
    var count: Int {
        lock.lock()
        defer { lock.unlock() }

        guard let db else { return 0 }
        guard let revision = try? queryInteger("PRAGMA data_version;") else { return 0 }
        let changes = sqlite3_total_changes64(db)
        if let countCache, countCache.revision == revision, countCache.changes == changes { return countCache.count }
        guard let total = try? queryInteger("SELECT COUNT(DISTINCT hash) FROM effective_signatures;") else { return 0 }
        countCache = (revision, changes, Int(total))
        return Int(total)
    }

    // MARK: - Private Helpers

    private func applyPragmas() {
        guard let db else { return }
        // WAL mode for concurrent reads; normal sync for performance (data loss on crash is tolerable here)
        sqlite3_exec(db, "PRAGMA journal_mode=WAL;",       nil, nil, nil)
        sqlite3_exec(db, "PRAGMA synchronous=NORMAL;",     nil, nil, nil)
        sqlite3_exec(db, "PRAGMA cache_size=-8000;",       nil, nil, nil) // ~8 MB page cache
        sqlite3_exec(db, "PRAGMA temp_store=MEMORY;",      nil, nil, nil)
    }

    private func createTableIfNeeded() {
        guard let db else { return }
        for source in [Source.local, .bundled, .signed] {
            let sql = """
                CREATE TABLE IF NOT EXISTS \(source.rawValue) (
                    hash TEXT PRIMARY KEY, name TEXT NOT NULL, family TEXT NOT NULL,
                    severity TEXT NOT NULL, added_at TEXT NOT NULL, indicator_id TEXT
                );
                """
            sqlite3_exec(db, sql, nil, nil, nil)
        }
        if !table("signatures", containsColumn: "indicator_id") {
            sqlite3_exec(db, "ALTER TABLE signatures ADD COLUMN indicator_id TEXT;", nil, nil, nil)
        }
        let view = """
            CREATE VIEW IF NOT EXISTS effective_signatures AS
            SELECT hash, name, family, severity, indicator_id, 0 AS source_priority FROM signed_signatures
            UNION ALL SELECT hash, name, family, severity, indicator_id, 1 FROM signatures
            UNION ALL SELECT hash, name, family, severity, indicator_id, 2 FROM bundled_signatures;
            """
        sqlite3_exec(db, view, nil, nil, nil)
    }

    private func table(_ tableName: String, containsColumn columnName: String) -> Bool {
        guard let db else { return false }
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, "PRAGMA table_info(\(tableName));", -1, &statement, nil)
                == SQLITE_OK else { return false }
        defer { sqlite3_finalize(statement) }
        while sqlite3_step(statement) == SQLITE_ROW {
            if columnText(statement, 1) == columnName { return true }
        }
        return false
    }

    private func createMetadataTableIfNeeded() {
        guard let db else { return }
        sqlite3_exec(
            db,
            "CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);",
            nil,
            nil,
            nil
        )
    }

    private func loadBundledCatalog(from url: URL?) {
        guard let url else { return }
        let catalog: BundledHashCatalog
        let validEntries: [BundledHashCatalog.Entry]
        do {
            let data = try Data(contentsOf: url)
            catalog = try JSONDecoder().decode(BundledHashCatalog.self, from: data)
            validEntries = try catalog.validatedEntries()
        } catch {
            Self.logger.error("Rejected invalid bundled signature catalog: \(error.localizedDescription)")
            return
        }

        do {
            let entries = validEntries.map {
                ThreatIntelligenceBundlePayload.HashEntry(sha256: $0.hash, name: $0.name,
                                                          family: $0.family, severity: $0.severity)
            }
            try transaction {
                guard try version(for: "bundled_snapshot_version") < catalog.version else { return }
                try execute("DELETE FROM bundled_signatures;")
                try write(entries, to: .bundled)
                try setVersion(catalog.version, for: "bundled_snapshot_version")
            }
            bundledCatalogEntryCount = validEntries.count
            bundledCatalogRetrievedAt = catalog.retrievedAt
        } catch {
            Self.logger.error("Could not install bundled hash catalog: \(error.localizedDescription)")
        }
    }

    /// Signed hashes are a complete snapshot. The last committed snapshot
    /// remains queryable if any insert or the final commit fails.
    func applySignedHashes(_ hashes: [ThreatIntelligenceBundlePayload.HashEntry], version generation: Int) throws {
        try transaction {
            let active = try version(for: "signed_snapshot_version")
            guard generation >= active else { throw ThreatIntelligenceBundleValidationError.rollback }
            guard generation > active else { return }
            try execute("DELETE FROM signed_signatures;")
            try write(hashes, to: .signed)
            if active == 0 {
                // Legacy rows carried no source column. Only the verified feed
                // ever wrote an identifier; unmarked rows may be local and must
                // survive. The independently loaded bundled table restores overlap.
                try execute("DELETE FROM signatures WHERE indicator_id IS NOT NULL;")
            }
            try setVersion(generation, for: "signed_snapshot_version")
        }
    }

    private enum Source: String {
        case local = "signatures"
        case bundled = "bundled_signatures"
        case signed = "signed_signatures"
    }

    private func transaction(_ body: () throws -> Void) throws {
        try lock.withLock {
            guard let db else { throw storageError() }
            try execute("BEGIN IMMEDIATE;")
            do {
                let previousChanges = sqlite3_total_changes64(db)
                try body()
                let available = try queryInteger("SELECT EXISTS(SELECT 1 FROM effective_signatures);") != 0
                try execute("COMMIT;")
                let changed = sqlite3_total_changes64(db) != previousChanges
                catalogState.withLock {
                    $0.available = available
                    if changed { $0.revision &+= 1 }
                }
            } catch {
                try? execute("ROLLBACK;")
                throw error
            }
        }
    }

    private func execute(_ sql: String) throws {
        guard let db, sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK else { throw storageError() }
    }

    private func queryInteger(_ sql: String) throws -> Int64 {
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { throw storageError() }
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_step(stmt) == SQLITE_ROW else { throw storageError() }
        return sqlite3_column_int64(stmt, 0)
    }

    private func storageError() -> NSError {
        NSError(domain: "Nick.SignatureDatabase", code: db.map { Int(sqlite3_errcode($0)) } ?? Int(SQLITE_CANTOPEN))
    }

    private func write(_ entries: [ThreatIntelligenceBundlePayload.HashEntry], to source: Source) throws {
        var stmt: OpaquePointer?
        let sql = "INSERT OR REPLACE INTO \(source.rawValue) (hash,name,family,severity,added_at,indicator_id) VALUES (?,?,?,?,?,?);"
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { throw storageError() }
        defer { sqlite3_finalize(stmt) }
        let now = ISO8601DateFormatter().string(from: Date())
        for entry in entries {
            for (index, value) in [entry.sha256.lowercased(), entry.name, entry.family, entry.severity, now].enumerated() {
                guard sqlite3_bind_text(stmt, Int32(index + 1), value, -1, sqliteTransient) == SQLITE_OK
                else { throw storageError() }
            }
            let identifier = entry.identifier.map { sqlite3_bind_text(stmt, 6, $0, -1, sqliteTransient) }
                ?? sqlite3_bind_null(stmt, 6)
            guard identifier == SQLITE_OK, sqlite3_step(stmt) == SQLITE_DONE, sqlite3_reset(stmt) == SQLITE_OK
            else { throw storageError() }
        }
    }

    private func setVersion(_ value: Int, for key: String) throws {
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO metadata (key,value) VALUES (?,?);", -1, &stmt, nil) == SQLITE_OK
        else { throw storageError() }
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_bind_text(stmt, 1, key, -1, sqliteTransient) == SQLITE_OK,
              sqlite3_bind_text(stmt, 2, String(value), -1, sqliteTransient) == SQLITE_OK,
              sqlite3_step(stmt) == SQLITE_DONE else { throw storageError() }
    }

    private func version(for key: String) throws -> Int {
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, "SELECT value FROM metadata WHERE key = ?;", -1, &stmt, nil) == SQLITE_OK
        else { throw storageError() }
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_bind_text(stmt, 1, key, -1, sqliteTransient) == SQLITE_OK else { throw storageError() }
        switch sqlite3_step(stmt) {
        case SQLITE_DONE: return 0
        case SQLITE_ROW:
            guard let value = Int(columnText(stmt, 0)) else { throw storageError() }
            return value
        default: throw storageError()
        }
    }

    private func ensureDirectory(at path: String) {
        var isDir: ObjCBool = false
        if !FileManager.default.fileExists(atPath: path, isDirectory: &isDir) || !isDir.boolValue {
            try? FileManager.default.createDirectory(
                atPath: path,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o755]
            )
        }
    }

    private func columnText(_ stmt: OpaquePointer?, _ index: Int32) -> String {
        guard let stmt, let ptr = sqlite3_column_text(stmt, index) else { return "" }
        return String(cString: ptr)
    }

    private func columnOptionalText(_ stmt: OpaquePointer?, _ index: Int32) -> String? {
        guard let stmt, sqlite3_column_type(stmt, index) != SQLITE_NULL,
              let ptr = sqlite3_column_text(stmt, index) else { return nil }
        return String(cString: ptr)
    }
}
