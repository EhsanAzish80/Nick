# Consolidate identity verification by trust purpose

Step 03 of the [engineering plan](../2026-12-10-efficiency-and-trust-plan.md). Proposed acceptance record for the integration candidate.

## Acceptance

- [ ] Cold and warm lookup, concurrent misses, PID reuse, re-exec, replacement, missing inputs and refresh return the expected results. Concurrent equivalent requests perform one validation.
- [ ] Developer ID, distribution, Apple platform and other existing validation purposes keep their decisions and revocation/current-date expiry behavior.
- [ ] Existing protected and benign fixtures, the trust-storm check, full Xcode suite and exact-head CI pass. Record validations, cache hits and latency under the matched workload.

## Evidence and rollback

Attach the purpose-to-requirement matrix and redacted comparison. Revert an individual caller migration if it changes a decision; preserve its regression case.
