# Catch window-opening delays and main-thread hangs

Step 09 of the [engineering plan](../2026-12-10-efficiency-and-trust-plan.md). Proposed acceptance record for the integration candidate.

## Acceptance

- [ ] A controlled stall in the test host reliably fails CI and identifies the affected route.
- [ ] Each opening route meets its agreed limit on the Studio and M1. The window stays usable without flicker or a blank screen. Notification activation opens the intended incident.
- [ ] Capture the tested build, hardware, workload, timings and any route that could not run. Focused Xcode tests and exact-head CI pass.

## Evidence and rollback

Attach the redacted route-by-route timings and failure diagnostics. If a runtime change regresses navigation, revert that change and retain the regression test to demonstrate the original problem.
