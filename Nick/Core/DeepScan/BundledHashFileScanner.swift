import CryptoKit
import Foundation
import os

/// Matches manually scanned files against Nick's validated, bundled SHA-256 catalog.
struct BundledHashFileScanner: Sendable {
    enum ScannerError: LocalizedError, Equatable {
        case catalogMissing
        case catalogUnreadable
        case fileUnreadable(String)

        var errorDescription: String? {
            switch self {
            case .catalogMissing:
                return "Nick's exact-hash threat catalog is missing from this build."
            case .catalogUnreadable:
                return "Nick's exact-hash threat catalog could not be validated."
            case .fileUnreadable(let path):
                return "Cannot read file for exact-hash scan: \(path)."
            }
        }
    }

    private let entriesByHash: [String: BundledHashCatalog.Entry]

    init(entries: [BundledHashCatalog.Entry]) {
        entriesByHash = Dictionary(uniqueKeysWithValues: entries.map { ($0.hash, $0) })
    }

    init(bundle: Bundle) throws {
        guard let url = bundle.url(forResource: "known-threat-hashes", withExtension: "json") else {
            throw ScannerError.catalogMissing
        }
        do {
            let catalog = try JSONDecoder().decode(
                BundledHashCatalog.self,
                from: Data(contentsOf: url)
            )
            self.init(entries: try catalog.validatedEntries())
        } catch {
            throw ScannerError.catalogUnreadable
        }
    }

    func scanFile(at url: URL) throws -> YARAMatch? {
        let hash = try sha256(of: url)
        guard let entry = entriesByHash[hash] else { return nil }
        return YARAMatch(
            ruleName: entry.name,
            tags: ["signature", entry.family],
            filePath: url.path,
            metadata: [
                "class": "signature",
                "description": "Exact SHA-256 match for \(entry.name)",
                "family": entry.family,
                "severity": entry.severity,
                "sha256": hash,
            ]
        )
    }

    func scanDirectory(at root: URL) throws -> [YARAMatch] {
        let keys: [URLResourceKey] = [.isDirectoryKey, .isRegularFileKey, .isSymbolicLinkKey]
        guard let enumerator = FileManager.default.enumerator(
            at: root,
            includingPropertiesForKeys: keys,
            options: [.skipsHiddenFiles, .skipsPackageDescendants]
        ) else {
            throw ScannerError.fileUnreadable(root.path)
        }

        var matches: [YARAMatch] = []
        for case let url as URL in enumerator {
            let values = try? url.resourceValues(forKeys: Set(keys))
            if values?.isDirectory == true || values?.isSymbolicLink == true { continue }
            guard values?.isRegularFile == true else { continue }
            if let match = try scanFile(at: url) {
                matches.append(match)
            }
        }
        return matches
    }

    private func sha256(of url: URL) throws -> String {
        guard let handle = try? FileHandle(forReadingFrom: url) else {
            throw ScannerError.fileUnreadable(url.path)
        }
        defer { try? handle.close() }

        var hasher = SHA256()
        do {
            while true {
                let data = try handle.read(upToCount: 1_048_576) ?? Data()
                if data.isEmpty { break }
                hasher.update(data: data)
            }
        } catch {
            throw ScannerError.fileUnreadable(url.path)
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }
}

/// Both checks visit each selected regular file. A partial check can still yield
/// findings, and an unreadable directory counts as one skipped entry.
struct ManualScanOutcome: Sendable {
    var matches: [YARAMatch] = []
    var checkedFiles = 0
    var partiallyCheckedFiles = 0
    var skippedEntries = 0

    var isIncomplete: Bool { partiallyCheckedFiles > 0 || skippedEntries > 0 }

    var coverage: String {
        var counts = ["\(checkedFiles) file\(checkedFiles == 1 ? "" : "s") checked"]
        if partiallyCheckedFiles > 0 { counts.append("\(partiallyCheckedFiles) partially checked") }
        if skippedEntries > 0 { counts.append("\(skippedEntries) unchecked") }
        return counts.joined(separator: ", ")
    }

    static func scanFile(
        _ file: URL, yara: (URL) throws -> [YARAMatch], hash: (URL) throws -> YARAMatch?
    ) -> ManualScanOutcome {
        let pattern = Result { try yara(file) }
        let exact = Result { try hash(file) }
        var outcome = ManualScanOutcome()
        var successfulChecks = 0
        if case .success(let matches) = pattern {
            outcome.matches = matches
            successfulChecks += 1
        }
        if case .success(let match) = exact {
            if let match { outcome.matches.append(match) }
            successfulChecks += 1
        }
        switch successfulChecks {
        case 2: outcome.checkedFiles = 1
        case 1: outcome.partiallyCheckedFiles = 1
        default: outcome.skippedEntries = 1
        }
        return outcome
    }

    static func scanFolder(
        _ root: URL, yara: (URL) throws -> [YARAMatch], hash: (URL) throws -> YARAMatch?
    ) throws -> ManualScanOutcome {
        let walkErrors = OSAllocatedUnfairLock(initialState: 0)
        let keys: Set<URLResourceKey> = [.isRegularFileKey, .isSymbolicLinkKey]
        guard let entries = FileManager.default.enumerator(at: root, includingPropertiesForKeys: Array(keys),
            options: [], errorHandler: { _, _ in
                walkErrors.withLock { $0 += 1 }
                return true
            }) else { throw BundledHashFileScanner.ScannerError.fileUnreadable(root.path) }

        var outcome = ManualScanOutcome()
        for case let url as URL in entries {
            try Task.checkCancellation()
            autoreleasepool {
                guard let values = try? url.resourceValues(forKeys: keys),
                      let regular = values.isRegularFile else {
                    outcome.skippedEntries += 1
                    return
                }
                guard regular, values.isSymbolicLink != true else { return }
                let file = scanFile(url, yara: yara, hash: hash)
                outcome.matches += file.matches
                outcome.checkedFiles += file.checkedFiles
                outcome.partiallyCheckedFiles += file.partiallyCheckedFiles
                outcome.skippedEntries += file.skippedEntries
            }
        }
        outcome.skippedEntries += walkErrors.withLock { $0 }
        return outcome
    }
}
