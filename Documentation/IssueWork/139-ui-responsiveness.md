# Issue #139: Investigate minutes-long UI activation stalls

Related issue: [#139](https://github.com/EhsanAzish80/Nick/issues/139)

## Current status

Focused implementation in progress: remove repeated Home activity presentation work from SwiftUI rendering. This addresses a measured main-thread CPU hotspot; it does not yet establish the cause of every reported minutes-long activation stall. The original issue remains open. Base checkpoint: `171d1a8b3aea0c59628cae5817bc95d98c4b3951`.

## Problem and scope

[Bug]: Recurrent minutes-long UI stalls on notification, menu-bar and Dock activation

Trace notification, menu-bar and Dock activation through main-actor responsiveness, window/scene lifecycle, first render and data readiness. Establish a concrete blocking path or lifecycle race before changing behavior.

## Initial code review targets

These are investigation entry points, not established causes:

- `Nick/App/AppDelegate.swift`
- `Nick/App/MainWindowView.swift`
- `Nick/Core/ThreatCorrelator/IncidentStore.swift`

## Scope boundaries

Do not assume alert-only findings caused the stall, or suppress findings as a workaround. Keep #51 separate unless measurements establish a shared cause.

This PR owns only issue #139. Keep implementation, tests and validation evidence in this branch. If shared code needs an earlier sibling change, document that dependency and rebase explicitly rather than bundling other issues into this PR.

## Acceptance and validation

The issue remains the source of the full report and acceptance criteria. Initial checklist:

- [ ] Reproduce menu-bar and Dock activation from hidden, closed and existing-window states, including before scene-action registration.
- [ ] Check under bounded synthetic incident ingestion without real private evidence or protection changes.
- [ ] Distinguish click delivery, activation, window creation/ordering, first render and data readiness with bounded diagnostics.
- [x] Identify concrete expensive main-thread work before implementing a fix (matched Home CPU reports).
- [ ] Show responsive initial content/loading state and consistent activation from both routes.
- [ ] Add focused Xcode regressions for the proven cause and verify installed behavior.
- [x] Do not suppress findings or weaken protection as a UI workaround.

- [x] Record the measured hotspot, confirmed activation mismatch and scoped implementation here; broader stall attribution remains open.
- [x] Run relevant Xcode tests when implementation exists; do not label the planning commit as a tested fix.
- [x] Review protection and detection impact: only GUI presentation/activation changed.
- [ ] Keep this PR draft until the issue-specific evidence is complete.

No merge, release or additional live workload is requested by this planning checkpoint. Existing evidence and dSYMs remain preserved. Use synthetic fixtures, bounded diagnostics and redacted public evidence; do not post credentials, personal paths or raw private reports.

## Measured main-thread hotspot (2026-11-27)

Two existing macOS `Nick` CPU resource reports, dated November 22 and 23, identify heavy SwiftUI Home-body work. The November 23 report covers build 5118, records 90 CPU seconds over 162 seconds, and has 17 of 20 samples in Home-body evaluation. Its arm64 image UUID `D91BE8E6-BE31-3327-8320-BE74DAA50952` matches the retained 5118 app dSYM.

Symbolication maps app offsets 1526184, 1530556, 1533096, 1538372, 1539180, 1539644, 1558076 and 1523900 to `SimpleHomeView.body`, its layout closures, `activityFeed` and `activity`. This is the GUI application, not the Endpoint Security extension. Reading these existing reports did not attach a profiler to either process.

The activity feed recomputed `HomeActivityLine.recent` for its empty state, rows and animation identity. Each computation rebuilt all alert presentations through `UserFacingAlertBuilder`, including its pattern matching, although `SecurityEngine.userFacingAlerts` already held the current presentation snapshot.

### Implementation

- Home activity consumes the existing engine presentation snapshot, avoiding alert pattern matching during feed rendering.
- Empty state, rows and animation identity share one feed calculation per render.
- The technical-input model entry point remains available for existing callers; both paths retain the same daily summaries, ordering and display limit.
- Reset clears the prepared snapshot together with technical alerts, preventing stale feed content.
- Detection, enforcement, incident persistence, review state and notification policy are unchanged.

### Validation status

The Xcode UI full run `Test-Nick-2026.11.27_12-04-34-+0300.xcresult` completed with 1,093 passed, zero failed and zero skipped. This includes the two new prepared-presentation tests. It reports 13 main-thread runtime warnings; these are not treated as resolved (#51 remains separate). The final focused Xcode run `Test-Nick-2026.11.27_12-12-13-+0300.xcresult` passed all 17 Home model tests, zero failed/skipped and zero runtime warnings, including populated-state reset. The preceding focused attempt caught an invalid empty-evidence test fixture; the corrected fixture uses a synthetic evidence-backed finding. No real command or credential access was executed by that fixture.

No installed build comparison has been performed. The current installed 5119 UI was accessible when inspected, which does not reproduce the historical stall. The full activation/loading acceptance checklist remains open, and this PR must not close #139 on the strength of model tests alone.

## Notification activation mismatch and AppKit regression checks

Notification clicks previously used a second window-opening implementation: set activation policy, call `makeKeyAndOrderFront` on an existing window, and activate. It omitted the shared route's deminiaturization and SwiftUI `openWindow` callback. `NotificationManager` now routes through `AppDelegate.openAlert`, which uses the same `openMainWindow` method as menu-bar and Dock activation before posting the existing alert navigation event. Alert IDs and notification delivery/completion behavior are preserved.

The final Xcode UI full run `Test-Nick-2026.11.27_12-21-36-+0300.xcresult` passed all 1,097 tests, zero failures/skips. It includes AppKit tests using an isolated XCTest-host window for hidden menu-bar entry, hidden Dock reopen, and minimized notification activation with preserved alert ID and scene-open callback. The installed app/extensions were not replaced or profiled. The run still records 13 existing main-thread warnings; #51 is not resolved here.

These are real-window tests of the common app activation methods, not simulated Notification Center clicks, proof of fully recreated SwiftUI first-render behavior, or proof that every historical minutes-long stall is eliminated. Keep #139 open for installed candidate validation. CI must be checked on the final implementation commit before integrating this scoped fix.

## Private 5120 follow-up: existing-window focus and close race (2026-12-01)

Installed 5120 testing reported that the main window flashed on menu-bar activation while Dock activation worked. This follow-up establishes two concrete AppKit defects; it does not claim installed verification or attribute every historical stall.

Matched Xcode UI tests against the unchanged release-branch activation code: seven tests ran, three passed and four failed. Existing hidden/minimized windows unnecessarily invoked the scene-open callback; three repeated activations requested three scene opens; and the 100 ms focus callback made a window visible again after its close delegate hid it. The result is preserved under ignored `build/IssueValidation/139-activation-followup/`.

The fix asks SwiftUI to create a scene only when no main window exists. Deferred focus repair only raises an existing visible, non-minimized window, respecting a user close/hide/minimize after the original click. View disappearance no longer switches application activation policy: SwiftUI view replacement is not a window close; the existing window-close delegate owns close-to-menu-bar behavior. No sensor, finding, notification delivery or persistence policy changed.

The identical focused Xcode UI class passed **7/7**, zero failures/skips/runtime warnings, after the change. Hidden menu/Dock activation and minimized notification activation with preserved alert ID remain covered. These exercise the common activation methods using inert XCTest-host windows, not a physical status-item click or a fully released production SwiftUI scene. Installed combined-candidate validation and current-head CI remain pending; keep #139 open.


## Private activation tracing follow-up (2026-12-01)

Installed 5121 initially opened normally, then the user reported flicker/hide during UI inspection and briefly afterward. A command-only comparison did not reproduce it; normal behavior returned after the agent turn ended. This is correlation, not proof of a sole tool or application cause. The installed acceptance gate remains open.

The follow-up adds observation only, gated by `NICK_PRIVATE_DIAGNOSTICS`. It records scalar application/window state around existing open, close, focus-repair and lifecycle events, plus relevant AppKit notifications. It changes no activation calls, protection decisions or settings. Capture is armed for five seconds per request and bounded to 256 entries for the process lifetime, with an explicit final capacity marker. There is no polling, timer, health-file expansion or custom file writer. Window titles, file paths, alert identifiers and other-app identities are not recorded.

Read traces from the unified log without inspecting Nick's UI, filtering subsystem `com.ehsanazish.nick` and category `WindowActivation`. Keep the log interval short and preserve the installed build and process identity alongside it. A normal public build leaves the recorder disabled.

The Xcode UI run `Test-Nick-2026.12.01_13-57-01-+0300.xcresult` passed all 13 focused tests with zero failures, skips or runtime warnings. Six new tests cover disabled behavior, expiry/rearming and capacity, the absolute lifetime cap, unrelated-window filtering and observer removal, scalar payload privacy/size, and real inert-host Dock/open/close behavior with deferred focus repair. The private-condition app compile also passed. Evidence is preserved under ignored `build/IssueValidation/139-private-activation-diagnostics/`.

This validates the recorder and common AppKit methods, not the cause or resolution of installed flicker. A combined private candidate and a user-operated reproduction captured without UI inspection are still required. No merge or public release.


## Installed 5122 user-operated check (2026-12-01)

Nick.app and both activated/enabled extensions independently report 5122. Without native UI inspection, the user closed/reopened the main window from the menu-bar shield and confirmed “Stays open normally,” then accepted the issue as fixed for this installed check. The trace records two explicit closes followed by reopening the same window; no unexpected hide/close sequence was established. Raw inactive/non-key snapshots in the earlier trace did not prove a visible focus failure, and that interpretation is withdrawn. No additional activation behavior change is justified by this run.

The bounded successful trace and user result are preserved locally in the 5122 archive under `installed-window/successful-recheck.json`. The combined candidate passed 1,150 Xcode tests (zero failures/skips; 11 existing main-thread warnings). This completes the reported menu-bar reopening check; it does not establish that every historical minutes-long UI stall or #51 warning is resolved. No merge/public release.
