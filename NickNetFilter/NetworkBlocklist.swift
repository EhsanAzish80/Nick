// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Foundation
import CryptoKit
import os

// MARK: - NetworkBlocklist

/// Thread-safe, in-memory blocklist of known malicious domains and IP addresses.
///
/// A verified replacement is prepared separately and swapped in under the lock.
///
/// **Subdomain matching:** `isBlocked(host:)` matches both exact entries and
/// any subdomain — e.g. blocking `evil.com` also blocks `cdn.evil.com`.
final class NetworkBlocklist: @unchecked Sendable {

    typealias Match = NetworkIndicatorSnapshot.Match
    typealias Provenance = NetworkIndicatorSnapshot.Provenance

    static let shared = NetworkBlocklist()

    // MARK: - Private

    private static let logger = Logger(
        subsystem: "com.ehsanazish.nick.NickNetFilter",
        category:  "NetworkBlocklist"
    )

    private var snapshot: NetworkIndicatorSnapshot?
    private var retryReload = false
    private var lastReloadCheck = Date.distantPast
    private var loadedBundleModificationDate: Date?
    private let lock = NSLock()

    // MARK: - Init

    init() {
        reload()
    }

    // MARK: - Public API

    /// Returns `true` if `host` is (or is a subdomain of) a blocked entry.
    func isBlocked(host: String) -> Bool {
        match(host: host) != nil
    }

    /// Returns signed indicator metadata without trusting the requested host
    /// or any event metadata to classify an entry as a canary.
    func match(host: String) -> Match? {
        reloadIfBundleChanged()
        guard let normalized = NetworkDomain.normalized(host) else { return nil }
        return lock.withLock { snapshot?.match(normalizedHost: normalized, at: Date()) }
    }

    var provenance: Provenance? {
        lock.withLock { snapshot?.provenance }
    }

    private func reload() {
        // Capture the file revision BEFORE reading it. A replacement during
        // loading will be noticed on the following check.
        let modificationDate = Self.currentBundleModificationDate()
        let candidate = loadSignedRules()
        lock.withLock {
            snapshot = NetworkIndicatorSnapshot.select(candidate: candidate, previous: snapshot, at: Date())
            retryReload = candidate == nil
            loadedBundleModificationDate = modificationDate
        }
    }

    private func reloadIfBundleChanged() {
        let shouldCheck = lock.withLock { () -> Bool in
            guard Date().timeIntervalSince(lastReloadCheck) >= 60 else { return false }
            lastReloadCheck = Date()
            return true
        }
        guard shouldCheck,
              lock.withLock({ retryReload || (snapshot?.isUsable(at: Date()) == false) })
                || Self.currentBundleModificationDate() != lock.withLock({ loadedBundleModificationDate })
        else { return }
        reload()
    }

    private static func currentBundleModificationDate() -> Date? {
        let url = ThreatIntelligenceBundleTrustAnchor.productionDirectory
            .appendingPathComponent("current.json")
        return try? url.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate
    }

    /// Load a verified candidate without mutating the in-use table.
    private func loadSignedRules() -> NetworkIndicatorSnapshot? {
        let bundleStore = SignedThreatIntelligenceBundleStore(
            directory: ThreatIntelligenceBundleTrustAnchor.productionDirectory,
            publicKey: ThreatIntelligenceBundleTrustAnchor.productionPublicKey,
            updatesEnabled: ThreatIntelligenceBundleTrustAnchor.updatesEnabled
        )
        if let (payload, provenance) = bundleStore.loadBestAvailable() {
            return NetworkIndicatorSnapshot(domains: payload.domains, indicators: payload.domainIndicators,
                ips: payload.ipAddresses, provenance: Provenance(version: provenance.version,
                    issuedAt: provenance.issuedAt, expiresAt: provenance.expiresAt),
                permitsExpiredFallback: provenance.usingLastKnownGood)
        }

        // Legacy 5.0.x envelope fallback. It remains signature-checked and is
        // removed once the 5.1 bundle service is enabled in production.
        guard let listURL = NetworkProtectionSharedStore.signedRulesURL() else { return nil }
        guard let data = try? Data(contentsOf: listURL) else { return nil }
        guard let envelope = try? JSONDecoder().decode(SignedNetworkRuleEnvelope.self, from: data),
              envelope.payload.schemaVersion == 1,
              envelope.payload.expiresAt > Date(),
              envelope.verify(),
              NetworkRuleVersionPolicy.accepts(
                  candidateVersion: envelope.payload.version,
                  highestAcceptedVersion: highestAcceptedVersion()
              )
        else {
            Self.logger.error("NetworkBlocklist: rejected invalid, expired, or downgraded signed rules")
            return nil
        }

        let payload = envelope.payload
        guard let candidate = NetworkIndicatorSnapshot(domains: payload.domains, indicators: [],
            ips: payload.ipAddresses, provenance: Provenance(version: payload.version,
                issuedAt: payload.issuedAt, expiresAt: payload.expiresAt),
            permitsExpiredFallback: false) else { return nil }
        persistHighestAcceptedVersion(payload.version)
        return candidate
    }

    private func highestAcceptedVersion() -> Int? {
        guard let url = NetworkProtectionSharedStore.signedRulesVersionURL(),
              let value = try? String(contentsOf: url, encoding: .utf8),
              let version = Int(value.trimmingCharacters(in: .whitespacesAndNewlines))
        else { return nil }
        return version
    }

    private func persistHighestAcceptedVersion(_ version: Int) {
        guard let url = NetworkProtectionSharedStore.signedRulesVersionURL() else { return }
        do {
            try Data(String(version).utf8).write(to: url, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        } catch {
            Self.logger.error("NetworkBlocklist: could not persist accepted rule version")
        }
    }
}

struct NetworkRulePayload: Codable, Sendable {
    let schemaVersion: Int
    let version: Int
    let issuedAt: Date
    let expiresAt: Date
    let domains: [String]
    let ipAddresses: [String]
}

struct SignedNetworkRuleEnvelope: Codable, Sendable {
    let payload: NetworkRulePayload
    let signature: Data

    // Replace only through a coordinated rule-signing key rotation. The
    // corresponding private key must never ship in Nick.
    private static let productionPublicKey = Data(repeating: 0x42, count: 32)

    func verify(publicKeyData: Data = Self.productionPublicKey) -> Bool {
        guard let message = try? Self.canonicalEncoder.encode(payload),
              let key = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKeyData)
        else { return false }
        return key.isValidSignature(signature, for: message)
    }

    static let canonicalEncoder: JSONEncoder = {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        encoder.dateEncodingStrategy = .millisecondsSince1970
        return encoder
    }()
}
