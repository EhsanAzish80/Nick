# 02a: skip credential identity preparation for non-sensitive opens

## Scope

AUTH_OPEN classified each read target before its credential policy, but still allocated a cdhash,
consulted the validation cache and converted signing tokens when no sensitive store was found.
Gate that identity preparation on the existing classification result. Keep the same non-nil-store
identity preparation, deferral conditions and policy functions. A nil store cannot satisfy any of
the protected credential-store comparisons, so the strict credential branch can reject it first.

This is a source-level cost reduction, not a measured CPU claim. It does not narrow subscriptions,
change client topology, enable kernel response caching or bypass the AUTH_OPEN handler. File threat
cache/one-time allowances, tamper writes, update leases, storage metadata authorization, shell-profile
writes, credential observations, response ownership and response masks remain on their existing paths.

## Equivalence evidence

`CredentialOpenPreparationEquivalenceTests` compares eager and gated credential policy results across
1,600 combinations of paths, validated/unvalidated identities, read/write/regular-file eligibility,
Strict Mode, one-time allowances and cached threats. It compares own-store status, Nick scanner status,
credential denial, combined threat denial and observation eligibility. Other tests require zero identity
resolver calls for 10,000 ordinary opens and exactly one with unchanged identity for every store kind.

These policy tests do not emulate the kernel or measure an installed candidate. The actual shared
policy helper is called by EventHandler. The response call remains outside it. The combined production
replay, full scorecard and candidate performance comparison remain release acceptance gates.

## Acceptance

- [x] Focused Xcode policy/equivalence tests: 43 executed, zero failures.
- [x] Full Xcode suite: 1,276 executed, three skipped, zero failures.
- [ ] Exact-head CI passes before acceptance.
- [ ] Carry the same diagnostic instrumentation as reference 5142 into the eventual candidate.
- [ ] Run PR 201's frozen combined gate once the physical reference and protection inventory exist.
- [ ] Record measured cost against reference variation; do not infer an improvement from skipped work.

Keep this in draft PR 202, separately revertible. No merge or release is authorized.
