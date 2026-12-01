# Issue #49: Refresh delivered counts after persistence

Related: #49. Installed Notification Center validation remains pending on the combined private build.

## Confirmed gap and change

The incident store correctly coalesces protected occurrences inside the 600-second banner throttle, but only newly actionable alerts were staged for post-persistence delivery. Add a separate refresh list and generation queue. Confirmation releases the newest whole-incident snapshot; a new banner for the same ID takes priority. Silent refreshes do not reset lastNotifiedAt or invoke other alert outputs.

NotificationManager queries already-delivered entries and only replaces an existing canonical ID. Removed notifications are not intentionally recreated. The replacement has no sound, passive interruption level and an explicit foreground suppression marker. It preserves the canonical ID and updates the occurrence count. A serial refresh loop coalesces newer pending counts, rejects stale/equal delivered counts and bounds pending incident IDs to 100. Normal urgent notification behavior and the 10-minute reminder remain unchanged.

## Validation

- [x] Xcode UI: 30 IncidentStorePersistenceTests passed; zero failures/skips/warnings (2026-11-27 14:53 local).
- [x] Reproduce 4 to 6 occurrences within throttle: no newly actionable banner, stable incident ID, unchanged notification timestamp; release only after generation confirmation and only once.
- [x] Request has updated count, same ID, no sound, passive priority and empty foreground presentation options; equal counts and unrelated IDs rejected.
- [x] Reminder after the throttle still becomes newly actionable.
- [ ] Fresh CI passes.
- [ ] Combined private-build Notification Center check confirms macOS list replacement and absence of a new banner/sound.

No real system notification was sent by the regressions. Full xcresult and hashes: ignored `build/IssueValidation/49/`. No protection policy change, main merge or public release.

## 2026-12-01 persistence-discrepancy review

The Nov 27 private 5120 passive capture lasted 601.6 seconds. Routine recurrence snapshots deliberately batch for 900 seconds in `ExtensionXPCClient`; existing root-owned event-journal entries remain unacknowledged until the snapshot confirms. The before/after root revisions were 62382/62383. The after snapshot **does contain** the new Git-signing finding (one occurrence). The stored SSH-agent entry remained at four and the prior resolved updater entry remained at 245 while the UI showed newer activity. The updater is a confirmed recurrence of the same incident. The SSH-agent UI capture did not preserve a matching incident/event identifier, so its correlation and durability remain unproven; the old stored row alone does not establish that the new UI activity was a recurrence. The capture ended too early to confirm the updater batch or prove loss. There is no evidence here justifying per-event full-store writes.

A new Xcode regression uses the production incident store, transport writer and file-backed privileged store with disposable paths. It reproduces the expected live count 3 versus durable count 1 before a batch, then verifies that one genuinely new finding forces a whole-snapshot commit containing both incidents and counts [1, 3], clearing unconfirmed state. Existing tests cover batch acknowledgements, rejected root writes, replay and enforcement urgency.

- [x] Xcode UI: 33 ExtensionXPCClientIncidentTests passed, zero failures/skips (Dec 1). Four existing synchronous-constructor main-thread runtime warnings remain; not claimed resolved here.
- [x] Root snapshots reviewed; new Git-signing finding present.
- [ ] Installed candidate: compare live snapshot, root snapshot and pending event IDs after a confirmed generation, not merely at a fixed short timeout.
- [ ] Notification Center replacement remains a separate installed gate.

This follow-up adds regression evidence only; no production persistence, throttle or enforcement change. First fixture run failed because its disposable directory was not prepared; retained alongside the corrected passing run in ignored `build/IssueValidation/49-persistence-boundary/`.
