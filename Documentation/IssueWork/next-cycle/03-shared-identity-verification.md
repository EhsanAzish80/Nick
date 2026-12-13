# Unify identity verification and record the trust-policy decision

> Current status (13 December 2026): Work in progress; merge and release acceptance remain incomplete. The checklist below is the retained design/evidence record.

After 08 and the 02c decision. The optional response cache is independent of this work. [Engineering plan](../2026-12-10-efficiency-and-trust-plan.md)

## Goal

Give Nick's call sites one consistent way to request verified identity facts for a particular use. Preserve the current trust and failure decisions while avoiding repeated Security framework work.

## Implementation

1. Inventory the process-tree resolver, Developer ID validator and static-file validation callers. Document the evidence and revocation/expiry requirements for each purpose, including missing identity.
2. Make a dedicated trust-policy decision commit with its own rationale and tests for forced revocation and current-date expiry, separately for each validation purpose. Record handling of revoked, expired, offline/unavailable and indeterminate results and the maximum acceptable age of a cached result. Preserve existing semantics unless a deliberate change is independently reviewed and approved.
3. Prefer existing ES exec facts. Identify a running process using its audit token and image identity. Key reusable validation by cdhash, exact requirement, policy generation and freshness. Keep running-process and on-disk evidence distinct.
4. Reuse the bounded caches and share concurrent work only for equivalent requests. Preserve existing AUTH deadline behavior. Migrate one consumer at a time and compare its decision with the reference.

## Acceptance

- [ ] Link the standalone policy-decision commit and rationale. Reviewers can accept the cache/service implementation independently. No cache optimization may weaken or extend a trust decision.

- [ ] Cold and warm lookup, concurrent misses, PID reuse, re-exec, replacement, missing inputs and refresh return the expected results. Concurrent equivalent requests perform one validation.
- [ ] Developer ID, distribution, Apple platform and other existing validation purposes keep their decisions and revocation/current-date expiry behavior.
- [ ] Existing protected and benign fixtures, the trust-storm check, full Xcode suite and exact-head CI pass. Record validations, cache hits and latency under the matched workload.

## Evidence and rollback

Attach the purpose-to-requirement matrix and redacted comparison. Revert an individual caller migration if it changes a decision; preserve its regression case.

## Preparatory audit

The [source inventory and migration contract](03-identity-policy-inventory.md) records the current purpose-specific requirements, cache lifetimes and unresolved policy decisions. This preparation does not satisfy the policy-decision or service acceptance checks above. Consumer migrations remain after the agreed prerequisites.

The [cache invalidation review](03-cache-invalidation-review.md) records current gaps, four executed cache regressions and the remaining shared-service test matrix.
