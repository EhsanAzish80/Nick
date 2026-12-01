# Issue #169 — health publication write volume

Separate branch: `fix/issue-169-health-write-budget`. No enforcement, health cadence, diagnostic retention, incident persistence, durable acknowledgement or protection settings change.

## Attributed cause

The saved private 5121 health snapshot serializes to 21,144 compact JSON bytes. Value-only section sizes: full callback timing 6,564; slow AUTH responses 3,934; credential AUTH diagnostics 3,928; credential observations 972. The first three account for roughly 14 KiB. `syntheticWorkerDelayDiagnostics` (210 value bytes) is private-only; the other large sections are emitted by the common code in both modes. This is code attribution and a private installed measurement, not a live public-build regression measurement. Only size summaries are retained in the issue evidence.

## Focused correction

Health publication keeps the 30-second atomic write, 0600 permissions and existing byte accounting. A complete snapshot is losslessly compressed using the platform Compression framework (ZLIB), then stored in a JSON envelope with version `zlib-json-v1`. Liveness, time, version/process/boot identity, headline response/termination faults, pending AUTH and write-budget counters remain directly inspectable. The complete original health dictionary, including every diagnostic history and null value, is restored for XPC consumers and the extension restart reader. Legacy plain JSON remains readable.

The codec bounds stored input to 64 KiB (the existing regular-file reader cap) and expansion to 128 KiB. Unknown, corrupt, oversized or inconsistent envelopes fail reading; XPC returns unavailable health rather than falsely healthy data. Small or non-beneficial records remain plain JSON when they fit the read bound. No arbitrary growth allocation or decompression on ES callbacks is introduced.

Raw-file diagnostic consumers must expand the new representation before inspecting full histories. Use `Scripts/diagnostics/read-extension-health.py`; it targets the fixed installed health path (optional CLI paths are restricted to canonical UUID-named disposable OS-temp fixtures), rejects symlinks, is read-only, supports both representations and enforces the same expansion bound. Existing scripts that parse only raw JSON need this adapter for future candidates. No installed 5122 behavior changes until a later candidate includes the commit.

## Xcode validation

- `Test-Nick-2026.12.01_15-37-23-+0300.xcresult`: six focused codec/write tests passed, zero failures/skips/runtime warnings. Round-trip fidelity, legacy records/unsigned counters, corrupt/unsupported/oversized and mismatched data, real serialized-size projection, four disposable atomic writes, and Python diagnostic-reader agreement covered.
- Synthetic shape: 21,362 raw bytes -> 10,152 stored bytes (about 52% less). At 30-second cadence, health-only projection is 29,237,760 bytes/day (~27.9 MiB), rather than ~58.7 MiB. Four disposable writes totaled 40,548 bytes versus 85,416 legacy-equivalent bytes. These use virtual 30-second ticks, not an installed 120-second workload or a 24-hour measurement.
- `Test-Nick-2026.12.01_15-38-42-+0300.xcresult`: all 12 existing diagnostic/ownership tests passed, zero failures/skips/runtime warnings.
- App compile passed. Full-suite/current-head CI and installed comparison remain independent gates.

The committed shape fixture replaces numeric observations and UUIDs deterministically; it is synthetic, not an uploaded raw health record. Evidence is local under ignored `build/IssueValidation/169-health-write-budget/`.

## Incident-store audit and remaining gate

Whole-store recurrence persistence remains batched separately; unchanged payloads retain their revision. This change does not shorten the batch interval, introduce per-event snapshots or acknowledge an uncommitted generation. A large snapshot/new-finding workload can still exceed the total 50 MiB/day target. The short 5121 observation included a snapshot incorporating accumulated events, so it is not a daily steady-state store rate.

Do not claim that reducing health alone proves the total target. Keep #169 open for one bounded installed before/after counter comparison in the eventual combined private candidate, checking decoded health, actual publication bytes/cadence, settings/restart identity and the separate store/journal counters. No soak, full scorecard, reporter request, merge or public release.


## Diagnostic reader input hardening

CI flagged the initial generic CLI file argument. The reader now opens only the fixed installed health filename or canonical UUID-named disposable fixtures in the OS temporary directory. It reconstructs fixture filenames from a parsed UUID, uses a trusted directory descriptor with `O_NOFOLLOW`/`O_NONBLOCK`, and requires bounded regular files plus same-user fixture ownership. Arbitrary paths, relative traversal and final-component symlinks are refused without stdout contents.

`Test-Nick-2026.12.01_15-51-52-+0300.xcresult` passed all six codec/reader tests after this hardening, zero failures/skips/runtime warnings, including successful fixture decoding and four refused path/symlink cases. Production Swift health/codec code is unchanged by this follow-up. The combined 1,162-test pass preceded this Python/test hardening; the focused rerun covers the final reader. The first private 5123 archive attempt was stopped before any installer/notarization; its logs are preserved, not treated as a deliverable.
