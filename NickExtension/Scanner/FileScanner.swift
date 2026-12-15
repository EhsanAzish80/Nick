// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import CryptoKit
import Foundation
#if NICK_UNIT_TESTS
@testable import Nick
#endif
import os
import Security

// MARK: - FileScanner

/// Scans files using SHA-256 signature matching AND YARA rule pattern scanning.
///
/// Both techniques run on every cache miss so that:
/// - Known malware is caught by hash even if YARA rules don't cover it yet.
/// - Novel/repacked malware is caught by YARA even when the hash is unknown.
///
/// **Threading:** `scan(filePath:)` is synchronous and may be called from any
/// background queue. Never call it from the ES callback queue directly —
/// always dispatch to `ESEventHandler.dispatchQueue` first.
///
/// **Large file strategy:** Files over 10 MB are hashed via streaming to avoid
/// a single large `Data` allocation. Streaming adds ~20 ms per 100 MB on Apple
/// Silicon and is well within the 60-second AUTH deadline.
final class FileScanner {

    // MARK: - Types

    struct ScanResult {
        let filePath: String
        let identity: FileIdentity?
        let hash: String          // lowercase hex SHA-256, empty string on I/O error
        let isThreat: Bool
        /// True only for evidence strong enough to deny an Endpoint Security
        /// authorization request without asking the user.
        let mayBlock: Bool
        let threatName: String?
        let threatFamily: String?
        /// True only when a verified bundle entry carried NICK_CANARY_*.
        let isTestIndicator: Bool
        let indicatorIdentifier: String?
        var patternScanCompleted = false
        var actionableYARARules: [String] = []
        var attachmentReviewRule: String?
        var hasBlockingHashOrUserApproval = false
        var patternMatchCount = 0
        var remainingSignatureCount = 0

        /// Contextual behavior hints remain recorded, but do not themselves
        /// confirm a context-free malware detection. Any surviving signature,
        /// actionable behavior, mail-context finding or incomplete scan refuses.
        func permitsReassessment(expectedSHA256: String, allRulesLoaded: Bool) -> Bool {
            patternScanCompleted && allRulesLoaded && !isThreat
                && remainingSignatureCount == 0 && attachmentReviewRule == nil
                && !hash.isEmpty && hash == expectedSHA256
        }

        func attachmentReviewEvent(source: String, actorPath: String, pid: Int32, parentPID: Int32) -> ESEvent? {
            guard !isThreat, let rule = attachmentReviewRule else { return nil }
            return ESEvent(
                eventType: .notifyWrite, processPath: actorPath, pid: pid, parentPid: parentPID,
                filePath: filePath, decision: .notApplicable,
                threat: .init(sha256: hash, threatName: "Suspicious email attachment",
                              threatFamily: "email-attachment", metadata: [
                                "reason": "email_attachment_pattern", "rule": rule,
                                "ruleTier": "review", "detectionKind": "email-attachment",
                                "mailSource": source, "response": "alert-only"
                              ])
            )
        }
    }

    // MARK: - Configuration

    /// Files larger than this threshold are hashed via streaming.
    static let streamingThreshold: Int = 10 * 1_024 * 1_024   // 10 MB

    // MARK: - Dependencies

    let cache: ScanCache
    private let signatureDB: SignatureDatabase
    private let strictBlockingPolicy: StrictBlockingPolicy

    /// Optional YARA engine for pattern-based scanning. When non-nil, every
    /// cache-miss file is scanned with compiled YARA rules in addition to the
    /// SHA-256 signature database lookup.
    private let yaraEngine: YARAEngine?

    // MARK: - Private

    private static let logger = Logger(
        subsystem: "com.ehsanazish.nick.NickExtension",
        category: "FileScanner"
    )

    // MARK: - Init

    /// - Parameters:
    ///   - signatureDB: SHA-256 hash database.
    ///   - yaraEngine: Optional pre-initialised YARA engine. Pass `nil` to
    ///     disable YARA scanning (e.g. if rules failed to compile at startup).
    init(
        signatureDB: SignatureDatabase,
        yaraEngine: YARAEngine? = nil,
        strictBlockingPolicy: StrictBlockingPolicy = StrictBlockingPolicy()
    ) {
        self.signatureDB = signatureDB
        self.cache       = ScanCache(currentCatalogRevision: { signatureDB.catalogRevision })
        self.yaraEngine  = yaraEngine
        self.strictBlockingPolicy = strictBlockingPolicy
    }

    /// A reassessment must not certify a negative from a partial rule set.
    var allPatternRulesLoaded: Bool { yaraEngine?.allRuleFilesLoaded == true }

    // MARK: - Public API

    /// Scans `filePath`, returning a cached result if one is fresh.
    ///
    /// On cache miss, hashes the file, queries the signature DB, and stores the
    /// result. Returns a safe (non-threat) result if the file cannot be read.
    ///
    /// - Parameter filePath: Absolute path to the file.
    /// - Returns: `ScanResult` — never throws.
    func scan(filePath: String, maximumBytes: Int64? = nil, bypassCache: Bool = false) -> ScanResult {
        ScanWorkDiagnostics.shared.scanStarted()
        defer { ScanWorkDiagnostics.shared.scanEnded() }
        // 1. Cache hit for the same content — return immediately
        if !bypassCache, let identity = FileIdentity(path: filePath),
           maximumBytes.map({ identity.size <= $0 }) ?? true,
           let entry = cache.lookup(path: filePath, identity: identity),
           entry.identity == identity, entry.isThreat || entry.patternScanCompleted {
            return ScanResult(
                filePath: filePath,
                identity: identity,
                hash: entry.hash,
                isThreat: entry.isThreat,
                mayBlock: allowsEnforcement(of: entry),
                threatName: entry.threatName,
                threatFamily: entry.threatFamily,
                isTestIndicator: entry.isTestIndicator,
                indicatorIdentifier: entry.indicatorIdentifier,
                patternScanCompleted: entry.patternScanCompleted,
                actionableYARARules: entry.actionableYARARules,
                attachmentReviewRule: entry.attachmentReviewRule,
                hasBlockingHashOrUserApproval: entry.mayBlock
            )
        }

        // 2. Read small files once: the same bytes are hashed and YARA-scanned
        //    in memory. Larger files are hashed and scanned on the same descriptor.
        guard let file = OpenedScanFile(path: filePath),
              maximumBytes.map({ file.identity.size <= $0 }) ?? true else {
            return unreadableResult(path: filePath)
        }
        let identity = file.identity
        let contents = try? file.smallContents(limit: Self.streamingThreshold)
        guard let hash = contents.map({ SHA256.hash(data: $0).hexString })
                ?? StreamingFileHasher.sha256(file: file, onChunk: { ScanWorkDiagnostics.shared.hashed(bytes: $0) }) else {
            return unreadableResult(path: filePath)
        }

        if contents == nil, !file.isUnchanged(at: filePath) { return unreadableResult(path: filePath) }
        // 3. YARA pattern scan — always runs regardless of hash result so that
        //    repacked/modified variants are caught even when the hash is unknown.
        var yaraMatches: [YARAMatch] = []
        var patternScanCompleted = false
        if let yaraEngine {
            do {
                if let contents {
                    yaraMatches = try yaraEngine.scanDataBlocking(contents, reportingPath: filePath, requiresCompleteRuleSet: bypassCache)
                } else {
                    try file.handle.seek(toOffset: 0)
                    yaraMatches = try yaraEngine.scanOpenedFile(file.handle, reportingPath: filePath, requiresCompleteRuleSet: bypassCache)
                }
                patternScanCompleted = true
            } catch YARAError.scanTimeout(let p) {
                Self.logger.warning("YARA scan timeout — \(p, privacy: .private)")
            } catch YARAError.fileNotReadable {
                // Silently skip — file may have been deleted between hash and scan.
            } catch {
                Self.logger.error("YARA scan error for \(filePath, privacy: .private): \(error.localizedDescription)")
            }
        }

        guard file.isUnchanged(at: filePath) else { return unreadableResult(path: filePath) }

        // 4. Read the current hash snapshot after potentially slow pattern
        // scanning. Its revision travels with both positive and negative results.
        let snapshot = signatureDB.lookupSnapshot(hash: hash)
        let hashMatch = snapshot.match
        // 5. Merge results with the shared verdict policy. Family signatures
        // at HIGH/CRITICAL are threats; generic behaviour rules need file
        // context this path does not have, so they are logged for review
        // unless their author declared them critical.
        let actionableYARAMatches = yaraMatches.filter {
            YARAVerdictPolicy.isContextFreeThreat(ruleName: $0.ruleName, metadata: $0.metadata, tags: $0.tags)
        }
        let ruleIDs = actionableYARAMatches.map(\.ruleName)
        let attachmentReviewRule = yaraMatches.first { match in
            match.ruleNamespace == EmailAttachmentPolicy.ruleNamespace
                && EmailAttachmentPolicy.ruleFormats[match.ruleName] != nil
                && EmailAttachmentPolicy.isApplicable(match.ruleName, to: filePath)
                && YARAVerdictPolicy.ruleClass(ruleName: match.ruleName, metadata: match.metadata) == .behavior
                && YARAVerdictPolicy.severity(metadata: match.metadata, tags: match.tags) >= .high
        }?.ruleName
        let isThreat = hashMatch != nil || !actionableYARAMatches.isEmpty
        // Exact curated hashes retain their existing enforcement eligibility.
        // A YARA rule becomes eligible only when a signed intelligence bundle
        // marks that exact high-confidence rule blockable and Strict Mode is on.
        let mayBlock = hashMatch != nil || actionableYARAMatches.contains {
            strictBlockingPolicy.allowsRule($0.ruleName)
        }
        let threatName = hashMatch?.name
            ?? actionableYARAMatches.first.map { match in
                // DRL 1.1 rules require the author in messages based on matches.
                "YARA:\(match.ruleName)" + (match.metadata["author"].map { " (by \($0))" } ?? "")
            }
        let threatFamily = hashMatch?.family ?? actionableYARAMatches.first?.tags.first
        let isTestIndicator = hashMatch?.isTestIndicator == true

        if let hashMatch {
            Self.logger.notice("Hash threat: \(filePath, privacy: .private) → \(hashMatch.name) [\(hashMatch.family)]")
        } else if let first = actionableYARAMatches.first {
            Self.logger.notice("YARA threat: \(filePath, privacy: .private) → rule:\(first.ruleName)")
        } else if let first = yaraMatches.first {
            Self.logger.info("YARA heuristic only: \(filePath, privacy: .private) → rule:\(first.ruleName)")
        }

        // An exact hash match stands on its own. Without one, an unavailable
        // or failed pattern scan must retry on the next request for this file.
        if isThreat || patternScanCompleted {
            cache.store(
                path: filePath,
                catalogRevision: snapshot.revision,
                identity: identity,
                hash: hash,
                isThreat: isThreat,
                mayBlock: hashMatch != nil,
                threatName: threatName,
                threatFamily: threatFamily,
                isTestIndicator: isTestIndicator,
                indicatorIdentifier: hashMatch?.indicatorIdentifier,
                actionableYARARules: ruleIDs,
                attachmentReviewRule: attachmentReviewRule,
                patternScanCompleted: patternScanCompleted
            )
        }

        return ScanResult(
            filePath: filePath,
            identity: identity,
            hash: hash,
            isThreat: isThreat,
            mayBlock: mayBlock,
            threatName: threatName,
            threatFamily: threatFamily,
            isTestIndicator: isTestIndicator,
            indicatorIdentifier: hashMatch?.indicatorIdentifier,
            patternScanCompleted: patternScanCompleted,
            actionableYARARules: ruleIDs,
            attachmentReviewRule: attachmentReviewRule,
            hasBlockingHashOrUserApproval: hashMatch != nil,
            patternMatchCount: yaraMatches.count,
            remainingSignatureCount: yaraMatches.filter { YARAVerdictPolicy.ruleClass(ruleName: $0.ruleName, metadata: $0.metadata) == .signature }.count
        )
    }

    /// Computes the current content hash for identity-bound privileged actions.
    /// Callers invoke this only after an explicit user action; it is not part
    /// of the normal Endpoint Security fast path.
    func contentHash(path: String) -> String? {
        computeSHA256Streaming(path: path)
    }

    /// Hash-only check that can run before a first launch is allowed.
    ///
    /// A curated hash match is cached as blockable so the same file is also
    /// denied on open, mmap, and copy. Everything else is left to the full
    /// scan that follows the AUTH response.
    func preLaunchHashMatch(path: String, identity: FileIdentity) -> ScanCache.Entry? {
        guard let hash = computeSHA256Streaming(path: path, identity: identity) else { return nil }
        let snapshot = signatureDB.lookupSnapshot(hash: hash)
        guard let match = snapshot.match else { return nil }
        return cache.store(
            path: path,
            catalogRevision: snapshot.revision,
            identity: identity,
            hash: hash,
            isThreat: true,
            mayBlock: true,
            threatName: match.name,
            threatFamily: match.family,
            isTestIndicator: match.isTestIndicator,
            indicatorIdentifier: match.indicatorIdentifier
        )
    }

    /// Performs only the curated SHA-256 lookup, without running YARA. Used
    /// after completed writes in bounded user intake folders where extension-
    /// based scheduling would miss a known sample saved as text or without an
    /// executable suffix.
    func exactSignatureMatch(path: String, identity: FileIdentity) -> ScanResult? {
        let identityKey = ScanCandidatePolicy.completedWriteSignatureIdentityKey(
            device: identity.device,
            inode: identity.inode,
            size: identity.size,
            modificationSeconds: identity.modificationSeconds,
            modificationNanoseconds: identity.modificationNanoseconds
        )
        if let cached = cache.lookup(path: identityKey, identity: identity) {
            guard cached.isThreat else { return nil }
            return ScanResult(
                filePath: path,
                identity: identity,
                hash: cached.hash,
                isThreat: true,
                mayBlock: allowsEnforcement(of: cached),
                threatName: cached.threatName,
                threatFamily: cached.threatFamily,
                isTestIndicator: cached.isTestIndicator,
                indicatorIdentifier: cached.indicatorIdentifier,
                hasBlockingHashOrUserApproval: cached.mayBlock
            )
        }

        guard let hash = computeSHA256Streaming(path: path, identity: identity) else { return nil }
        let snapshot = signatureDB.lookupSnapshot(hash: hash)
        let match = snapshot.match
        cache.store(
            path: identityKey,
            catalogRevision: snapshot.revision,
            identity: identity,
            hash: hash,
            isThreat: match != nil,
            mayBlock: match != nil,
            threatName: match?.name,
            threatFamily: match?.family,
            isTestIndicator: match?.isTestIndicator == true,
            indicatorIdentifier: match?.indicatorIdentifier
        )
        guard let match else { return nil }
        cache.store(
            path: path,
            catalogRevision: snapshot.revision,
            identity: identity,
            hash: hash,
            isThreat: true,
            mayBlock: true,
            threatName: match.name,
            threatFamily: match.family,
            isTestIndicator: match.isTestIndicator,
            indicatorIdentifier: match.indicatorIdentifier
        )
        return ScanResult(
            filePath: path,
            identity: identity,
            hash: hash,
            isThreat: true,
            mayBlock: true,
            threatName: match.name,
            threatFamily: match.family,
            isTestIndicator: match.isTestIndicator,
            indicatorIdentifier: match.indicatorIdentifier,
            hasBlockingHashOrUserApproval: true
        )
    }

    /// Published after each catalog commit so AUTH callbacks never wait for SQLite.
    var hasSignatures: Bool { signatureDB.hasSignatures }

    func allowsEnforcement(of entry: ScanCache.Entry?) -> Bool {
        guard let entry, cache.isCurrent(entry), strictBlockingPolicy.allowsAnyBlocking else {
            return false
        }
        if entry.mayBlock {
            return !entry.isTestIndicator
                || strictBlockingPolicy.currentConfiguration.strictModeEnabled
        }
        return entry.actionableYARARules.contains(where: strictBlockingPolicy.allowsRule)
    }

    func allowsAutomaticRemediation(of result: ScanResult) -> Bool {
        guard result.mayBlock else { return false }
        if result.hasBlockingHashOrUserApproval {
            if let match = signatureDB.lookup(hash: result.hash) {
                let config = strictBlockingPolicy.currentConfiguration
                return !config.blockingKillSwitch && (!match.isTestIndicator || config.strictModeEnabled)
            }
            if let identity = result.identity,
               let entry = cache.lookup(path: result.filePath, identity: identity),
               entry.userBlocked, entry.hash == result.hash {
                let config = strictBlockingPolicy.currentConfiguration
                return !config.blockingKillSwitch && (!entry.isTestIndicator || config.strictModeEnabled)
            }
        }
        return result.actionableYARARules.contains(where: strictBlockingPolicy.allowsRule)
    }

    var allowsAnyBlocking: Bool { strictBlockingPolicy.allowsAnyBlocking }

    func allowsStrictRule(_ identifier: String) -> Bool {
        strictBlockingPolicy.allowsRule(identifier)
    }

    /// Narrow drop-zone check used only by the AUTH_CREATE observation
    /// heuristic, where a broad definition would report routine app writes.
    /// Exec-time scanning uses `ExecutionTrustPolicy.isHighRiskLocation`.
    func isUntrustedLocation(_ path: String) -> Bool {
        let trusted = ["/Applications/", "/System/", "/usr/", "/Library/Apple/", "/sbin/", "/bin/"]
        if trusted.contains(where: { path.hasPrefix($0) }) { return false }

        let untrusted = ["/tmp/", "/private/tmp/", "/var/tmp/", "/var/folders/"]
        if untrusted.contains(where: { path.hasPrefix($0) }) { return true }

        // Paths under any user's Downloads or Desktop
        if path.contains("/Downloads/") || path.contains("/Desktop/") { return true }

        return false
    }

    // MARK: - Hashing

    private func unreadableResult(path: String) -> ScanResult {
        Self.logger.debug("File unreadable or changed during scan: \(path, privacy: .private)")
        return ScanResult(filePath: path, identity: nil, hash: "", isThreat: false,
                          mayBlock: false, threatName: nil, threatFamily: nil,
                          isTestIndicator: false, indicatorIdentifier: nil)
    }

    private func computeSHA256Streaming(path: String, identity: FileIdentity? = nil) -> String? {
        StreamingFileHasher.sha256(path: path, expectedIdentity: identity) { bytes in
            ScanWorkDiagnostics.shared.hashed(bytes: bytes)
        }
    }

}

// MARK: - Digest Hex Helpers

private extension Digest {
    var hexString: String {
        makeIterator().map { String(format: "%02x", $0) }.joined()
    }
}
