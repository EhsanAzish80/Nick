# Cache invalidation review and regression readiness

Preparatory work for #203; pairs with the [purpose inventory](03-identity-policy-inventory.md). Preserve the current decisions until the service and each migration have independent review. This review does not approve new trust lifetimes or establish a vulnerability.

## Findings to resolve before migration

| Boundary | Current behavior | Required migration evidence |
| --- | --- | --- |
| Attribution image/process changes | ProcessTree uses ES image facts, process start, audit bytes, executable stamp and bundle Info.plist stamp; rechecks key after validation and on a hit | Exercise the actual resolver on PID reuse, re-exec and file/bundle replacement; a synthetic string-key cache test is not evidence for resolver invalidation |
| Attribution result age | Five-second TTL from completion; both a successful result and unknown result expire; capacity and in-flight reservations bounded | Preserve expiry at the boundary, refresh failure becoming unknown, and nonblocking busy/retry semantics |
| Extension Developer ID/distribution/Apple results | Separate cdhash maps have no TTL or count bound; cached result skips Security validation | Choose finite positive/negative age per purpose in the separate policy commit. Verify revocation, expiration, policy-generation and signer/image invalidation. Do not copy current unbounded lifetime into the shared service |
| Extension owning-app preparation | Prepared failures and successful owner results remain keyed by actor hash; no retry age | Define retry after transient failure and app update without permitting an unavailable owner to become trusted |
| App inventory | Five-minute TTL plus device/inode/size/mtime identity; clearCache clears both app signing maps | Preserve replacement detection and explicit clearing; define capacity and whether ctime or additional evidence is needed for the new service |
| App exact-signer cache | cdhash plus requested team/identifier, but no expiry; clearCache clears it | Do not reuse across changed requirement, flags, policy generation or freshness. Bind evidence deliberately rather than relying on a path or hash alone |
| Uncached XPC/TCC/bundle checks | Fresh per-purpose validation | Introducing reuse requires explicit lifetime/invalidation review. Attribution cache results cannot authorize XPC or certify a complete bundle seal |

No cancellation or reset API is being added to the attribution cache. Its current completion assumes one reservation owner. If a future service adds cancellation, overlapping generations or timed-out work, completion must carry a reservation generation so an old worker cannot publish into a newer reservation for the same key. Add that regression with that implementation.

## Executed preparation tests

`CredentialStormTests` now adds these regressions against the existing production `BoundedAttributionCache`, without changing it:

- Positive attribution expires at the exact TTL boundary; a failed refresh publishes unknown rather than recovering the stale positive.
- A changed-image result discarded with `cache: false` releases its reservation and publishes no trust.
- In-flight capacity pressure does not cache a fabricated result or poison a later retry.
- 128 concurrent equivalent misses produce one loader and 127 nonblocking busy results; only completion makes the result available.

Xcode selected `CredentialStormTests`, `SignatureValidatorPolicyTests` and `ProcessTreeBoundsTests`: **30 tests, zero failures**. Result retained locally at `/Volumes/Lacie/AI-Scratch/codex/Nick-PR03-Tests.smJhLzpm/Identity.xcresult`. These are existing cache/policy/process-tree regression tests, not a new shared-service integration result or installed performance measurement.

## Tests still required for the shared service

| Scenario | Required assertion |
| --- | --- |
| Cold/warm equivalent request | Same validated facts and failure classification; one Security call until expiry |
| Different purpose, requirement, flags or generation | No cross-policy hit or cross-request coalescing |
| Running versus static code | No cross-evidence hit; an on-disk replacement cannot authorize the running process or vice versa |
| Same PID, new start/audit/image | Old result unavailable, including while prior validation is in flight |
| Changed signer, file or bundle | New evidence checked; no positive from the former object |
| Revoked/expired/offline/indeterminate | Injected validator results preserve the separately approved per-purpose outcome; no generic fail-open trust |
| Positive/negative expiry and eviction | Revalidate or return existing unknown outcome; never reuse stale affirmative trust |
| Delayed/cancelled work | No stale completion overwriting a new reservation; bounded memory and bounded work |
| Callback/deadline pressure | No Security call or waiting on ES callback; existing response owner and watchdog remain independent |
| Actual Security integration | Real Apple/Developer ID/unsigned/ad-hoc fixtures and replacement tests complement injected policy tests |

Do not label a fabricated request key or an injected successful Security result as proof of certificate validation. Implementation acceptance, full candidate tests, exact-head CI, production equivalence and installed trust-storm evidence remain pending.
