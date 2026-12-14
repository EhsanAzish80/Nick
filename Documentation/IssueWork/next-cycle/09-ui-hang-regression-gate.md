# Catch window-opening delays and main-thread hangs

> Current status (13 December 2026): Work in progress; merge and release acceptance remain incomplete. The checklist below is the retained design/evidence record.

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

## Independent implementation checkpoint

A test-only watchdog now runs its timer/state on a separate serial queue, with at most one pending main-queue
ping. A stalled main queue cannot delay its failure callback. It checks first usable content, stable visibility,
input handling and ping latency. A controlled stall, blank content or loss of usability fails with a route label.
The watchdog/helper are compiled by NickTests only; they add no shipping timer or extension work.

Pinned test-host limits, declared before these measurements: opening within 2 seconds, no main-queue ping
above 0.75 seconds, 0.3 seconds of stable usability, and a 5-second overall observation limit. Three repetitions
of closed and already-visible cases cover each AppDelegate menu-bar, Dock and notification entry point
(18 observations). The test host uses synthetic content and a button action to establish input servicing.
These are entry-point regressions, not OS-driven clicks or production-content/installed latency acceptance.

The disposable Foundation helper independently demonstrates failure without main-queue cooperation. A
10-second controlled stall reported failure after about 0.25 seconds, while the stall was still active. Blank
content failed its opening deadline and flicker failed stability. Only this disposable helper is terminated by
negative controls. A real watchdog failure in the inert XCTest host reports the route and exits that test host
so CI cannot hang waiting for its blocked main actor. The installed app and extensions are never targeted.
Success/negative-control timings are retained as scalar-only JSON attachments in xcresult, without window
titles, incident content or other-app data.

## Notification route correction

The old ephemeral notification could be posted before a newly created SwiftUI receiver existed. Advanced
Alerts also lacked the pending-incident presentation path. A one-slot observable user request now survives
scene creation, then routes to Activity/Alerts. The shared selection helper retains the ID until the incident
arrives, consumes it once, and marks it seen without acknowledging/downgrading the finding. Simple and
Advanced detail presentation use that same helper. No incident store, protection decision or delivery threshold
is changed. Maintenance/test startup does not need to construct SecurityEngine just to retain navigation.

Regression cases cover late receiver attachment, latest-request replacement, observable repeated requests,
late incident snapshot arrival and unchanged protected review status. An old source-text publisher assertion
was replaced with a behavioral AppDelegate late-receiver test. Test seen-state uses an isolated defaults suite
and in-memory persistence; live history and settings are not edited.

Remaining installed acceptance: actual OS menu-bar/Dock/notification routes with production content on Studio
and M1; Diagnostics refresh and loaded incident-ingestion timings; candidate identity and route evidence.
The current installed 5142 baseline and tonight's frozen performance kit do not include these app changes.
Keep PR 209 draft. No merge, installation or public release is implied by test-host results.


Local validation: final native xcresult reports 1,284 total tests, 1,281 passed, three existing notification-
permission skips and zero failures (the XCTest-only console subtotal is 1,282). All 18 entry-point observations
passed. The four disposable controls behaved as expected. Scalar JSON attachments and a redacted local
summary are retained on LaCie. These totals establish test-host regressions, not installed UI acceptance.


## Diagnostics health read follow-up

Diagnostics rendered the network-health timestamp and provider build through
synchronous file reads/JSON decoding; the main-actor network refresh performed
another synchronous health read. A controlled reader in the extracted refresh
path reproduced main-actor blocking: one native test failed both its off-main
and live-main-actor assertions before the asynchronous change. This identifies
a blocking I/O path; it does not establish the cause of every reported stall.

`NetworkProtectionManager` now coalesces concurrent health refreshes onto one
background task, publishes one decoded provider-version/timestamp snapshot, and
uses a generation check so a late waiter cannot overwrite a newer snapshot or
clear its task. Diagnostics renders those cached values instead of reopening the
health file. A failed read clears the prior timestamp. The observed build remains
available for mismatch diagnostics even when health is not current.

The shared record validator retains the same active, configuration-version,
fail-open, expected-build and 0–30 second freshness requirements. The timestamp
window is a shared pure helper, so cached display values expire on rendering
without another disk read. No new filter configuration, exception, ES subscription,
response decision, protected-store write or notification-history mutation is added.

Seven new regressions cover a held read with a responsive main actor, 32 joined
refreshes sharing one read, missing-data recovery, clearing a previous healthy
snapshot, cached expiry/future timestamps, observed-but-unhealthy provider builds,
single-read decoding, malformed/missing data and unchanged validation requirements.
The preliminary focused run passed 40 tests. On the completed snapshot implementation,
the full native Xcode run passed **1,291 total: 1,288 passed, three existing skips,
zero failures**. Repository metadata validation and whitespace checks passed.
Failing and passing xcresults, native summaries and logs remain on LaCie under
`Nick-PR09-Health.aqhm5llf`.

This is test-host validation, not installed Studio/M1 opening-route or overall
latency acceptance. Those checks remain pending for the next authorized private
candidate. The installed baseline and pinned overnight reference kit are unchanged.
