# Next release: code and installed acceptance

Integration branch: `release/next`. Main and the public 5.1.7 (5126) distribution
stay unchanged. Each fix retains its separate PR. No public version is selected.

## Open-report disposition

| Report | Code-side work | Combined installed acceptance |
| --- | --- | --- |
| #175 notification threshold/controls | #177 integrated; #180 exact signed command preferences and clearer Critical-only option pending integration | Threshold matrix, essential notices, exact preference/authentication, unchanged history |
| #176 digest refresh | #178 integrated; pending/delivered ID, counts and timing regressions pass | Notification Center replacement without another banner/sound |
| #49 protected count refresh | Existing durable refresh plus #178's digest sibling coverage | Confirmed-generation count versus delivered request; no resurrection after dismiss |
| #139 UI stalls | Shipped activation fixes; #179 moves network snapshot/journal reads off MainActor | User-operated opening and rendering while ingestion/Diagnostics refresh run |
| #51 main-thread warning | Shipped background decoder; #181 uses it in warning-producing fixtures | Bounded Diagnostics/ingestion log check; historical five-minute warning cause is not inferred |
| #169 write budget | Shipped bounded lossless health compression and writer accounting | Same-interval deltas; short health-only measurements do not establish a whole-day process budget |
| #137 SSH fallthrough | Exact identity/argv/owner policy and ambiguity regressions already present | Disposable-key Git signing and ssh-add; original fallthrough unproven |
| #129 WhatsApp cookies | Own-container/cold-validation policy and negative regressions already present | Normal launch/own-store access; prior non-reproduction is not a causal fix claim |
| #130 WhatsApp updater | Scoped staging policies and bounded rejection counters already present | Natural updater transition with counter/alert correlation; no signature bypass |
| #122 backup memory/termination | Shipped scoped hash-buffer cleanup, bounded creation history, AUTH ownership/watchdog fixes and termination diagnostics | Retained SMB fixture, recovery, timing and restart evidence; full reporter workload remains a separate limitation |
| #182 release-branch CI | #183 adds automatic PR/push validation without weakening main's corpus gate | No installed acceptance; verify automatic workflow run |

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
