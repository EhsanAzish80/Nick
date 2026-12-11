# Reduce handler cost with equivalent early returns

After 01, measure each cheap-field change with the combined gate. [Engineering plan](../2026-12-10-efficiency-and-trust-plan.md)

## Goal

Reduce the cost per delivered callback using facts already available on entry.

## Implementation

1. Identify a measured hot family and move cheap eligibility checks ahead of path conversion, identity resolution or queue submission where semantics allow it.
2. Keep the current subscribed event set, client topology, reply owner and cache flags. Include diagnostics, recorder and state updates in the comparison.

## Acceptance

- [ ] Run 01 against the parent. At the same achieved workload, show the CPU/lag effect against the reference noise and account for work in the app and network filter.
- [ ] All required scorecard rows and deterministic replay match for decisions, flags, findings and ordering. Every AUTH event gets one response. Check exact-head CI and the full Xcode suite.

## Evidence and rollback

Record the exact before/after commits and revert the individual early return if it removes required work.
