// Copyright © 2026 Ehsan Azish. Licensed under AGPL-3.0.
import Foundation

/// Observation-only identity enrichment. Never supplies an AUTH verdict.
final class HelperContainingAppCache: @unchecked Sendable {
    private struct Key: Hashable {
        let helperHash: Data
        let appPath: String
    }
    // Observation-only reuse may lag app replacement by at most one minute.
    private let cache = BoundedAttributionCache<Key, CredentialAccessPolicy.ValidatedIdentity>(ttl: 60)

    private let diagnosticsLock = NSLock()
    private var observedImages = Set<Data>()
    private var observedKeys = Set<Key>()
    private var trackingTruncated = false
    private var validationCalls: UInt64 = 0
    private var stampChecks: UInt64 = 0
    private var discardedChanges: UInt64 = 0

    /// No code hashes, application paths or credential paths leave this cache.
    func diagnosticSnapshot() -> [String: Any] {
        var result: [String: Any] = diagnosticsLock.withLock {
            ["validationCalls": validationCalls, "stampChecks": stampChecks,
             "discardedChangedDuringValidation": discardedChanges,
             "observedHelperImages": observedImages.count, "observedHelperKeys": observedKeys.count,
             "distinctTrackingCapacity": cache.capacity, "distinctTrackingTruncated": trackingTruncated,
             "scope": "helper-containing-app observation only; current-process lifetime; 60-second TTL"]
        }
        result["cache"] = cache.snapshot()
        return result
    }

    func identity(helperHash: Data, appPath: String, now: TimeInterval = ProcessInfo.processInfo.systemUptime,
                  stamp: (String) -> String?,
                  validate: (String) -> CredentialAccessPolicy.ValidatedIdentity?) -> CredentialAccessPolicy.ValidatedIdentity? {
        guard !helperHash.isEmpty else { return nil }
        let key = Key(helperHash: helperHash, appPath: appPath)
        switch cache.lookupOrReserve(key, now: now) {
        case .hit(let identity): return identity
        // Production caller is serial: see the DEBUG onQueueAsBarrier guard
        // in ESEventHandler.observeCredentialStoreOpen; revisit before concurrency.
        case .busy: return nil
        case .load:
            diagnosticsLock.withLock {
                if observedImages.contains(helperHash) || observedImages.count < cache.capacity { observedImages.insert(helperHash) }
                else { trackingTruncated = true }
                if observedKeys.contains(key) || observedKeys.count < cache.capacity { observedKeys.insert(key) }
                else { trackingTruncated = true }
                stampChecks &+= 1
            }
            // No filesystem or Security work on hits or single-flight followers.
            guard let before = stamp(appPath) else {
                cache.complete(key, value: nil, now: now)
                return nil
            }
            diagnosticsLock.withLock { validationCalls &+= 1 }
            let identity = validate(appPath)
            diagnosticsLock.withLock { stampChecks &+= 1 }
            let unchanged = stamp(appPath) == before
            if !unchanged { diagnosticsLock.withLock { discardedChanges &+= 1 } }
            cache.complete(key, value: identity, cache: unchanged, now: now)
            return unchanged ? identity : nil
        }
    }
}
