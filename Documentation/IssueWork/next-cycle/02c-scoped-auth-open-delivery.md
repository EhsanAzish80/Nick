# Prove AUTH_OPEN coverage before narrowing delivery

> Current status (13 December 2026): Deferred plan; no active implementation PR. Reopen only when code exists. The checklist below is the retained design/evidence record.

After the handler split (08), prove the full delivery map before changing subscriptions. Document a decision to retain broad delivery if any required event would disappear. [Engineering plan](../2026-12-10-efficiency-and-trust-plan.md)

## Goal

Establish which open requests Nick must receive before changing system-wide AUTH_OPEN delivery.

## Implementation

1. Map each current consumer to target, caller, requested flags, verdict, evidence and state transitions. Cover Nick paths and update leases, credential stores, dynamically flagged files at arbitrary locations, shell-profile observations and single-use approvals.
2. Replay the current broad configuration and the proposed union of clients against the same cases. Verify the installed delivery map, including new/renamed/replaced targets, startup, configuration updates, failure and recovery.
3. Use target-filtered delivery only for a demonstrably bounded set. Preserve a broad delivery path for every remaining requirement. If the map cannot establish equivalent coverage, record the decision and retain the existing configuration.

## Acceptance

- [ ] Every required mapping has an exercised positive and control, matching decisions, flags, durable evidence and side effects. Include targets outside listed directories and dynamic changes during reconfiguration.
- [ ] Run the full Xcode suite and gate 01, with physical callback/delivery counters as well as handler replay. A dropped event cannot pass merely because the handler was never called.

## Evidence and rollback

Publish the redacted coverage matrix and measured delivery comparison. Retain the tested broad configuration as the fallback. A documented deferral allows the rest of the train to proceed with full coverage.
