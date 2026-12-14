# Corrections from final 5146 soak evidence

This records the initial code-correction round; the later 5147 acceptance plan supersedes its build/soak restrictions. No merge or public release is authorized. Test builds use isolated DerivedData on LaCie. Each correction stays in its own commit.

1. Callback blocking: mount admission returns without querying filesystem metadata; classification runs on a serial utility worker. Duplicate mounts coalesce, pending unmount cancels, same-path remount cannot revive an old generation, and rejected volumes never enter external-path containment. A stalled resolver must not stall callback admission or unmount. Replace the observed Foundation size metadata call with POSIX lstat without changing the keychain size bound.
2. Writes: reduce bytes per durable incident snapshot without losing revisions/history or weakening path/permission checks. Reduce heartbeat physical-write overhead without enlarging freshness windows or dropping diagnostics. Existing and new round-trip, revision conflict, legacy migration, corruption, permissions and health payload tests must pass. No 50 MB/day claim without measured evidence.
3. iCloud staging: only verified Apple bird, same-user UUID/numeric FileProvider staging -> exact CloudDocs/session/i synthetic hex file names. Preserve arbitrary document, wrong actor/signature, cross-user, malformed slot and encrypted-rename detections. The exact .py report becomes a positive regression.
4. Pressure wording: retain review severity and integrity signal; describe dropped optional observation analysis and unchanged enforcement. Do not claim reconnection. Cover fresh and legacy stored alerts in Simple and technical text; real protection-gap wording must remain unchanged.

A focused test failure blocks that change. Inconclusive evidence means defer the affected change, never automatically rebuild/repeat an installed round. End with one recommendation for Ehsan to decide.

## Compatibility and measured limits — phase one

This release adds bounded `zlib-v1` reading only. Every disk save and XPC response stays plain schema-1, readable by the older comparison builds. There is no compressed writer in shipping code. Decoder corruption, length and 16 MiB expansion bounds remain tested using test-only compressed fixture generation. A compressed historical fixture can be read losslessly; its next explicit save stays plain without resetting its revision. Loading does not rewrite it.

The prior loader decodes compressed bytes as payload then rejects them as invalid JSON: load returns an empty response and replacement/migration reject the record. Code inspection found no write in that error path. History may appear unavailable even though the disk file remains; phase-one plain writes avoid introducing that problem. Compressed writes are deferred to phase two, after older readers are no longer needed. Whole snapshots are still rewritten: the append-only journal (07) remains the actual structural fix.

Pending mount metadata classification is not yet included in external-volume containment, so any extra scrutiny tied to that classification starts only after eligibility is known. That temporary window is accepted; ordinary AUTH enforcement remains unchanged. The asynchronous scan rechecks its generation after classification and before work, so unmount/remount cannot revive a stale scan.

The diagnostic write target was changed from 50 MiB (52,428,800 bytes) to decimal 50 MB (50,000,000 bytes). Old/new target flags are not directly equivalent. Physical process-write measurements are unchanged; this is a stricter definition, not an optimization. Writes are informational for the 5147 release decision.

Network Filter publication changes from ten to fifteen seconds; the existing thirty-second staleness check is unchanged. No health fields are removed. ES health publication and event journal cadence are unchanged. Fewer publications are expected to lower the heartbeat portion by one third, not necessarily total Network Filter writes. That effect is not yet measured.

The read-only estimate of 56.5 percent smaller compressed snapshots is a future-format estimate only; phase one deliberately realizes none of that write saving. No 50 MB/day pass is claimed. Saved 5146 evidence is a 4.528-hour sample, not a completed soak. Its measured extrapolation is 311.95 MB/day ES + 111.86 MB/day Network Filter = 423.81 MB/day, excluding the app process. The new final candidate needs the explicitly authorized focused mount check followed by one normal-use 24-hour soak.
