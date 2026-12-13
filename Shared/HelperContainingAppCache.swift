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
            // No filesystem or Security work on hits or single-flight followers.
            guard let before = stamp(appPath) else {
                cache.complete(key, value: nil, now: now)
                return nil
            }
            let identity = validate(appPath)
            let unchanged = stamp(appPath) == before
            cache.complete(key, value: identity, cache: unchanged, now: now)
            return unchanged ? identity : nil
        }
    }
}
