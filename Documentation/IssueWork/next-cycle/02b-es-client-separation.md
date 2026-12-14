# Separate protection and bulk notification clients

> Current status (13 December 2026): Deferred plan; no active implementation PR. Reopen only when code exists. The checklist below is the retained design/evidence record.

After 02a, land only the client-routing change and measure it independently. [Engineering plan](../2026-12-10-efficiency-and-trust-plan.md)

## Goal

Separate bulk notifications from protection work while preserving Nick’s existing subscriptions and their meaning.

## Implementation

1. Map every event to its client, owner, queue and shared state. Account for the existing target-filtered shell-profile notification client. Keep current AUTH_OPEN coverage and cache policy.
2. Respond on the originating client. Make startup, failed setup, reconfiguration and teardown safe. Account for cross-client ordering in exec ancestry, create/rename, close/open and invalidation.
3. Measure delivered callbacks, queue/reader lag, latency and sequence gaps by client with the same offered and achieved workload.

## Acceptance

- [ ] Compare the currently subscribed set with the new union and verify a single responsible responder per AUTH delivery. Exercise both worker/watchdog completion orders and partial setup failure.
- [ ] Run the combined 01 gate and the full Xcode suite on the exact head. Preserve the verdict, authorized flags, state-dependent observations and durable outcomes.

## Evidence and rollback

Record the client/event matrix, before/after measurements and fallback to the previously validated subscription topology. Extract event families in the following PR.
