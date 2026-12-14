# Evaluate kernel response caching and invalidation

> Current status (13 December 2026): Deferred plan; no active implementation PR. Reopen only when code exists. The checklist below is the retained design/evidence record.

Optional follow-up after the 02c decision and stable identity/policy semantics. It has no assigned release and cannot block the other steps. [Engineering plan](../2026-12-10-efficiency-and-trust-plan.md)

## Goal

Evaluate whether kernel response caching gives a measured benefit for a strictly invariant verdict.

## Implementation

1. Proceed only after a separate adoption decision. Identify the verdict, requested and authorized flags, caller and policy dependencies, required observations and invalidation mechanism.
2. Compare warm/cold outcomes in both read/write orders and across policy changes, identity/permission changes, replacement, update and restart. Keep mutable, one-use, caller-dependent and observation-required paths uncached.

## Acceptance

- [ ] Document each eligible verdict and its invalidation tests. Fail the gate for stale authorization, loss of required evidence, changed masks or unsupported recovery.
- [ ] Gate 01 and focused cache tests pass, and the improvement exceeds the reference noise. If no case qualifies, record the result and retain the uncached path.

## Evidence and rollback

Optional and unscheduled. Disable the cache path and verify fresh decisions before returning to the prior configuration.
