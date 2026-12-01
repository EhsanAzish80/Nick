# Private 5.1.7 candidate, build 5121

Local candidate branch: `fix/private-5.1.7-5121`. This copies reviewed issue commits without merging any PR, main or the release integration branch. It includes the existing 5120 changes plus #162 (exact authenticated protected-observation notification preferences), #163 (window activation follow-up), #164 (WhatsApp staging decision counters), #165 (persistence-boundary regression/evidence) and #166 (paired Gradle rollback classification). Private label enabled; synthetic worker-delay admission remains restricted to the old diagnostic build and is not armed here.

Use `PrivateTest.xcconfig` for every component. Expected app/ES/NetFilter build: 5121. Package, dSYMs, exact source commit and input hashes must be retained locally. The package is for Ehsan's installed testing; no appcast, website, GitHub Release or public download.

## Focused installed checks

Preserve protection settings. First verify Nick.app and both active extensions report 5121; watch process identity for unexpected restarts. No full scorecard or soak is needed.

1. Main window: menu-bar activation while visible, hidden/closed and minimized; Dock and notification activation; no flashing, extra window, delayed reopening after an explicit close or lost alert selection.
2. WhatsApp: normal open with no new own-cookie denial; observe an available real updater transition without forcing an update. Compare `updaterRenameDiagnostics` before/after with new incident occurrence times. #130 is diagnostic-only here; its historical cause is not established.
3. Persistence: compare the latest live count, root snapshot revision and unacknowledged journal event IDs at a confirmed generation. A recurrence may wait for the 15-minute batch; a new finding/enforcement must persist immediately. Notification Center count replacement should stay silent and keep the canonical identifier. Do not infer loss from a ten-minute root snapshot alone.
4. Gradle: repeat the tiny offline disposable incremental compile and rollback; compare before/after class hashes and finding IDs/counts. No broad JVM trust was added. Existing Xcode negatives cover wrong roots/tasks/names and encrypted replacements.
5. #161: create/remove an eligible exact notification preference only when intentionally testing its administrator prompt. Evidence, severity, review visibility and enforcement must remain. Unsupported actions and changed contexts must stay loud. No real credentials are needed.
6. Reuse the remaining relevant 5120 installed checklist for natural Time Machine, simulator/XCTest and cloud maintenance workloads when available. Unexercised workloads remain pending, not passes.

For a necessary bounded backup fixture retain the 1 GiB extension-footprint ceiling, 50 GiB free-disk floor and existing swap safeguards. Passive kernel observations only; no attaching heap/leaks/vmmap/footprint/sample to the ES extension. No reporter work is requested.

## Open claims

The historical Backblaze spontaneous deadline-kill cause (#122), the original WhatsApp cookie/updater and SSH fallthroughs, and all earlier UI stalls are not established as resolved. CI, local Xcode results, signed/notarized artifact and installed tests are independent gates. Keep these issues open until their evidence supports closure.
