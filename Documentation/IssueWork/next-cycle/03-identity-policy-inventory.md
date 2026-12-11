# Identity validation inventory before migration

Audited against `7657512` on 2026-12-11. This is preparatory evidence for #203, not approval of a new trust policy or a completed service. No installed behavior changes.

## Existing boundaries

| Purpose and source | Evidence and requested validation | Existing reuse |
| --- | --- | --- |
| Developer ID trust, `NickExtension/Remediation/RemediationEngine.swift`, `isValidated` | Static code; Developer ID leaf requirement; skip resource envelope; explicitly force revocation and consider certificate expiration; only success is true | Boolean keyed by observed cdhash; no TTL or capacity bound in this validator |
| Distribution trust, same file, `isValidatedDistribution` | Static code; Developer ID or App Store leaf requirement; same explicit revocation/expiration flags | Separate Boolean cache by cdhash; no TTL or capacity bound |
| Apple image trust, same file, `isAppleImage` | On cache miss, static observed cdhash must equal expected hash; `anchor apple`; skip resource envelope; default revocation/expiration behavior | Separate Boolean cache by expected cdhash; hit precedes disk inspection; no TTL or capacity bound |
| Owning app, same file, `prepareOwningApp` | Actor distribution result plus validated containing app and equal team; signing identifier from signing information | Prepared set and successful owning-app map by actor hash; failures are also marked prepared; no TTL or capacity bound |
| Responsible attribution, `NickExtension/Forensics/ProcessTree.swift` | Dynamic code validity; Apple anchor separately; observed ES image facts checked when available; recheck process/file key before returning | Five-second TTL, 1,024 results, 32 in flight. Key includes process instance, audit bytes, image facts, executable stamp and bundle Info.plist stamp. Busy returns unknown; it does not wait or grant trust |
| Process inventory, `Nick/Core/ProcessMonitor/SignatureValidator.swift`, `evaluate` | Static signature and signing status; skip resource envelope; default certificate checks; platform requirement checked for system paths | Path plus FileIdentity (device, inode, size, mtime), five-minute TTL. No entry-count bound in this map |
| Exact signer, same file, `validatesDeveloperIdentity` | Static code; exact identifier and team under Apple generic anchor; skip resource envelope; default certificate checks. Apple platform branch delegates to inventory | cdhash + requested team + identifier; no TTL or capacity bound in this map |
| Nick bundle, same file, `validateNickAppBundle` | Identity check without resource envelope, followed by strict all-architecture and nested-code validation; distinguishes unrelated from damaged genuine Nick | No result cache at this call site |
| XPC authorization, `NickExtension/XPCServer.swift` | Guest process obtained from connection PID, exact configured team/identifier requirement; static validity for authorized client; dynamic validity plus Developer ID intermediate requirement for `isReleaseContainer` | No local verdict cache in these functions. Connection identity binding requires its own review; do not replace it with file trust |
| Apple executable for XPC operation, same file, `isAppleSystemExecutable` | Static Apple anchor, skip resource envelope, default certificate checks | No local verdict cache |
| TCC affected Apple executable, `NickExtension/EventHandler.swift`, `validatesTCCAppleCode` | Static Apple anchor, strict validation and all architectures; off-callback guard | No local verdict cache |
| Firewall allowlist audit, `Nick/Core/SystemAudit/SystemAuditor.swift` | Static validity with default flags, nil explicit requirement; audit result only | No local verdict cache at validation site |
| File scan signing summary, `Nick/Core/YARAEngine/FileScanSummary.swift` | Static validity with default flags, nil explicit requirement; presentation signer facts | No local verdict cache at validation site |

“Default” does not mean revocation is disabled or an expired certificate is always accepted. Security framework policy, signature details and environment still apply. The current SDK defines forced revocation as bit 30 and consider-expiration as bit 31. `kSecCSNoNetworkAccess` cancels forced revocation; it must not be silently added to reduce latency.

## Required policy decision, separately reviewable

Preserve each purpose's current requirements, flags and failure mapping during the structural migration. A successful signature or attribution result is not a universal authorization verdict. Non-success must never become affirmative trust; preserve each caller's distinction between false, unknown and damaged genuine Nick.

The cache lifetime gaps above are findings to resolve deliberately, not recommended lifetimes. Before a reusable service ships, specify finite positive and negative result ages per purpose, invalidation on policy generation and image/file changes, and revoked/expired/offline/indeterminate behavior. Record whether Security failures are retryable without treating retryability as permission. A cache hit does not perform a fresh revocation or expiration check.

Do not approve a uniform revocation policy, change current-date expiration handling, extend a positive result's lifetime, or convert an offline failure into trust as part of caching. Those changes need their own rationale, executable policy tests and review. No such change is authorized by this inventory.

## Migration and test contract

1. Finish #212/02b and #208, then record the #213/02c decision before migrating consumers. Tonight's #201 reference remains independent.
2. Separate running-process evidence (audit token, process instance and observed exec image) from on-disk evidence. PID, path, bundle name and a cdhash alone are not a universal reusable trust key.
3. Key equivalent work by purpose, exact requirement, validation flags, policy generation, relevant signer/image evidence and freshness. Document how file replacement and re-signing are detected before selecting a key.
4. Keep Security work off AUTH callbacks. Coalescing must preserve existing busy/unknown/deadline behavior; do not introduce an unbounded wait. Cache eviction must trigger validation or the existing unknown path, never a permissive default.
5. Add cold/warm, simultaneous miss, expiry, negative retry, PID reuse, re-exec, file replacement, changed signer/requirement/flags, and policy-generation tests before the first consumer switches. Use injectable validation results for revoked/expired/offline cases and retain separate real Security integration tests.
6. Compare each migrated consumer against its existing decision matrix and #201 protection replay. Review intentional changes explicitly; require installed trust-storm and workload evidence before claiming a performance improvement.

## Limits

This source inventory identifies differing policies and reuse boundaries. It does not prove an exploit, establish certificate-service behavior offline, validate a new cache key, or complete the independent security review. No protection settings, incident history, installed binary or nightly reference kit were changed.
