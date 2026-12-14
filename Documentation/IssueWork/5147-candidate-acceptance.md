# Private 5147 acceptance — written before build

Scope: 5146 plus asynchronous mount classification and lstat, scoped Apple bird Python staging, accurate credential-pressure wording, compressed snapshot reading only with all writes kept plain, and the 10-to-15-second Network Filter heartbeat correction. No identity-service implementation, journal migration, merge or public release.

## Build pass/fail and inconclusive disposition

Pass: focused native and recorder tests pass; plain disk saves are readable by the legacy schema-1 decoder; compressed historical records round-trip without losing payload/revision and subsequent saves are plain; signed package includes app/both extensions at 5147; payload audit passes; matching dSYMs are preserved; Apple notarization is Accepted and stapled package verification passes. Any failure blocks handoff. Inconclusive means defer, retain artifacts and report the missing evidence; never automatically build again or increment the number.

## Installed sequence

1. User installs 5147. Verify both active extensions at 5147 and save their PID/start identities.
2. One focused mount check, about one hour, within the existing 1 GiB footprint, 50 GiB disk and swap safeguards. Cover a USB stick, a disk image, a slow/stalled network volume and quick unmount/remount. Require no reader stall, no deadline kill (.ips plus Nick counters) and zero AUTH response errors. Record coverage honestly; a missing device/mount case is inconclusive, not a pass. Failure/inconclusive: stop before soak and defer; no automatic rebuild.
3. Only after the mount check passes: one 24-hour normal-use soak on final 5147. No fixtures/load generators. Mark only identified focused-test incidents reviewed, preserve history and record the actual start and initial incident/counter/PID/report inventories.

## Soak gates

No deadline kills; zero AUTH response errors; extension footprint below 1 GiB and recovery near pre-busy baseline (within max(10 MiB,20 percent) of calm-window median); no unexplained needs-review alerts; both extensions 5147 with the same PID/start identities throughout. Missing evidence, incomplete duration, counter resets or absent required recovery windows are inconclusive. Existing disk/swap safeguards remain. Everything else is informational.

Writes are INFORMATION ONLY, normalized to 24 hours, reported by process and compared with 5146's ~424 MB/day extrapolation. 5146 observed 79.95 MB over 4.528 hours across two extensions; app I/O was not sampled. Do not call this a completed daily measurement. Update the release-note figure with 5147's actual 24-hour result and state process coverage. Low-hundreds MB/day is an acknowledged limitation; unexpected GB/day needs a user release decision.

Finish the round with criterion-by-criterion results, every new needs-review alert and one recommendation. Ehsan decides release. No automatic repeat or build. Bootstrap reference follows release on the shipped binary.

Next cycle priorities: incident append-only journal (07), then phase-two compressed writes only when older readers are retired; change-driven Network Filter health publication with a deliberately designed slow heartbeat and unchanged liveness guarantees. Existing 5146 counts do not apportion all physical writes solely to these writers.
