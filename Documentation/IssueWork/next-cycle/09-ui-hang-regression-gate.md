# Catch window-opening delays and main-thread hangs

App track. Start after private-cycle closeout, alongside the extension work and 10. Target the 5.2.2 candidate. [Engineering plan](../2026-12-10-efficiency-and-trust-plan.md)

## Goal

Catch windows that flicker, disappear or take minutes to become usable when opening Nick from the menu bar, Dock or a notification. Earlier work addressed specific activation and scheduling paths. The M1 manual smoke check supplies a starting observation. See #51, #139, #195 and #199.

## Implementation

1. Define a usable window as visible, stable, showing the expected content and accepting input. Set the timing limits and repeat count before measuring a candidate. Exercise each opening route from a closed window and cover the already-visible case.
2. Measure activation, first usable content and the longest main-thread stall during Diagnostics refresh and incident ingestion. Use a test-host watchdog able to report a stall even when the app's main thread stops servicing events.
3. Identify the blocking path from a failing measurement. Make a focused change there and repeat the same workload and routes.

## Acceptance

- [ ] A controlled stall in the test host reliably fails CI and identifies the affected route.
- [ ] Each opening route meets its agreed limit on the Studio and M1. The window stays usable without flicker or a blank screen. Notification activation opens the intended incident.
- [ ] Capture the tested build, hardware, workload, timings and any route that could not run. Focused Xcode tests and exact-head CI pass.

## Evidence and rollback

Attach the redacted route-by-route timings and failure diagnostics. If a runtime change regresses navigation, revert that change and retain the regression test to demonstrate the original problem.
