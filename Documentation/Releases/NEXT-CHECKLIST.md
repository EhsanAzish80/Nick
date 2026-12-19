# Historical 5127 integration checklist

This checklist is retained as historical evidence. It is not the current release
gate or issue disposition. Nick 5.2.0 build 5162 is published, and `release/next`
was merged into `main` and removed. See the [5.2.0 release record](5.2.0-CHECKLIST.md)
and [current roadmap](../ROADMAP.md) for accepted scope and deferred work.

## Original planning context

Integration branch: `release/next`. Main and the public 5.1.7 (5126) distribution
stay unchanged. Each fix retains its separate PR. No public version is selected.

## Open-report disposition

| Report | Code-side work | Combined installed acceptance |
| --- | --- | --- |
| #175 notification threshold/controls | #177/#180 integrated; threshold, essential-notice, exact-context and authorization regressions pass | Real OS Critical-only filtering passed; saved settings/history unchanged by acceptance fixtures |
| #176 digest refresh | #178 integrated; pending/delivered ID, counts and timing regressions pass | Real OS pending/delivered count replacement and dismissal passed; see acceptance record below |
| #49 protected count refresh | Existing durable refresh plus #178's digest sibling coverage | Real OS same-ID protected-count replacement passed; passive/no sound/no duplicate |
| #139 UI stalls | Shipped activation fixes; #179 moves network snapshot/journal reads off MainActor | User-operated opening and rendering while ingestion/Diagnostics refresh run |
| #51 main-thread warning | Background decoder fix and #181 fixture cleanup; #185 also moves process-signal derivation off MainActor | 5127 still emitted 36 actual faults at five-minute intervals; remains open pending follow-up installed attribution |
| #169 health write volume (closed) | Bounded lossless health compression shipped through #171 | 5127 added 32,539 health bytes over ~120 seconds; original health-overhead defect resolved, whole-day process budget not established |
| #137 SSH fallthrough | Exact identity/argv/owner policy and ambiguity regressions already present | Disposable-key Git signing and ssh-add; original fallthrough unproven |
| #129 WhatsApp cookies | Own-container/cold-validation policy and negative regressions already present | Normal launch/own-store access; prior non-reproduction is not a causal fix claim |
| #130 WhatsApp updater | Scoped staging policies and bounded rejection counters already present | Natural updater transition with counter/alert correlation; no signature bypass |
| #122 backup memory/termination | Shipped scoped hash-buffer cleanup, bounded creation history, AUTH ownership/watchdog fixes and termination diagnostics | Retained SMB fixture, recovery, timing and restart evidence; full reporter workload remains a separate limitation |
| #182 release-branch CI | #183 adds automatic PR/push validation without weakening main's corpus gate | No installed acceptance; verify automatic workflow run |

Three local real-OS notification acceptance tests passed in Xcode without skips:
[scope and limitations](../IssueWork/notification-center-acceptance-5127.md).
The 5127 user-operated menu-bar/Diagnostics/WhatsApp-launch checks passed, but SSH
classification remains unverified: its operations succeeded with no matching
finding in either evidence store. A natural WhatsApp updater transition remains
unexercised. Keep #137/#129/#130 and historical #122 causality open on this evidence.

## Before one private candidate

- [ ] Every application/validation PR has passing CI and is integrated separately.
- [ ] Combined source passes the full Xcode suite; save result totals and warnings.
- [ ] Record exact source commit and clean source export; preserve unrelated work.
- [ ] Verify unused build number and all embedded component versions.
- [ ] Sign, notarize, staple and verify the private package; retain dSYMs/source hash.
- [ ] Run only the combined [installed checklist](../../Validation/private-build-5127/README.md)
      after installation, recording unavailable workflows honestly.

## Public release gate

No issue is closed just because a PR merged into this integration branch. Review
installed results first; distinguish fixed behavior, bounded non-reproduction
and unresolved causality. Update public documentation and close only supported
issues when a separately authorized public release actually ships.
