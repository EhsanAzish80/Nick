# Split the Endpoint Security handler by event family

Step 08 of the [engineering plan](../2026-12-10-efficiency-and-trust-plan.md). Proposed acceptance record for the integration candidate.

## Acceptance

- [ ] Reference and candidate produce identical allow/deny decisions, authorized flags, ordered findings and durable outcomes on every replay.
- [ ] Every AUTH path attempts exactly one response. Existing deferred-ownership and watchdog regressions pass.
- [ ] Full Xcode suite and exact-head CI pass. The installed candidate clears the performance and protection checks for the affected paths.

## Evidence and rollback

Attach the event-to-handler map, a redacted before/after comparison and test totals for the tested commit. Revert the affected extraction if its replay diverges, then rerun that family and the full equivalence suite.
