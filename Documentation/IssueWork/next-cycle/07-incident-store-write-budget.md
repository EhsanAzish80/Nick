# Reduce incident-store writes and enforce the daily budget

> Current status (13 December 2026): Deferred plan; no active implementation PR. Reopen only when code exists. The checklist below is the retained design/evidence record.

After compiler finalization in 06. [Engineering plan](../2026-12-10-efficiency-and-trust-plan.md)

## Goal

Reduce incident persistence writes while preserving durable evidence across upgrade, compaction, interruption and concurrent updates. Measure current save frequency, snapshot size and bytes written on the candidate baseline first.

## Implementation

1. Trace incident reads, revision-checked mutations, urgent acknowledgements and compaction. Attribute incident-store writes separately from health, endpoint events and other Nick writers.
2. Compare a delta-aware incident journal (using the endpoint journal as a reference) with normalized system SQLite against incident transaction and recovery requirements. The current incident store rewrites snapshots. Record the choice and rollback procedure before migrating a test copy.
3. Implement a versioned, restart-safe migration and replay path. Preserve ownership, permissions, revision semantics, incident IDs, timestamps, occurrence counts, suppressions, acknowledgements, verdicts and tombstones.

## Acceptance

- [ ] Migrate representative old stores on copies and compare visible and durable state. Interrupted migration or compaction, disk-full errors, retry and concurrent writers preserve acknowledged records. Verify the supported recovery procedure.
- [ ] `IncidentStorePersistenceTests`, `PrivilegedIncidentFileStoreTests`, `IOWriteAmplificationTests` and the full Xcode suite pass.
- [ ] Across a representative **24-hour** run, the specified Nick processes together write at most **50,000,000 bytes**. Use kernel counters, account for restarts and include compaction or database side files in attribution. Report the existing 50 MiB reference separately.

## Evidence and rollback

Attach the selected format and rationale, migration and crash-recovery results, plus measured bytes by writer and a private evidence reference. Demonstrate recovery on a migrated copy before accepting the change. Store contents stay local.

## Independent preparation

The [storage write audit](07-storage-write-audit.md) records process-owned stress
write attribution, the current full-snapshot path, a concrete accounting gap and
the copy-only format comparison/recovery sequence. This is not format migration,
installed write-budget acceptance or a clean performance reference.


## Synthetic reference-state checkpoint

`NickTests/Support/IncidentStoreReferenceFixture.swift` now supplies an isolated,
production-model reference snapshot. It populates every current snapshot section:
incidents/evidence, counted action history, notification context and timestamps,
dismissal tombstones, expected cooldowns, eviction counts, retained learning and
the network cursor. IDs and the injected clock are fixed. It contains no collected
history, credentials, real accounts or user filesystem paths.

Four native contract tests cover:

- Typed JSON round-trip and explicit coverage of the current snapshot keys.
- Migration into a disposable current-format store, app restore without a save,
  one notification-timestamp mutation, durable confirmation, fresh file-store
  reopen and a second app restore/save. All unrelated decoded fields must match.
- A rejected stale erasure returning the full authoritative snapshot and retaining
  it after reopen.
- An incompatible-schema restore leaving all original app state and its original
  persistence callback intact.

Use semantic snapshot equality when comparing future backends. Set iteration order
is not a canonical JSON encoding; exact byte equality is asserted only where the
current opaque store must preserve a supplied payload. This fixture does not model
settings/suppression-policy migration or certify the XPC authorization boundary.

The four new tests plus `PrivilegedIncidentFileStoreTests`,
`IncidentStorePersistenceTests` and `IOWriteAmplificationTests` passed in native
Xcode: **74 tests, zero failures or skips**. Result bundle, native summary and log
are retained locally under `Nick-PR07-Reference.d97o_qte` on LaCie. Repository
validation and whitespace checks passed. This checkpoint changes tests/docs only.

Format comparison, format choice, interrupted migration/compaction recovery and
the measured 24-hour write budget remain pending. No journal/SQLite backend or
migration is shipped by this fixture. No real store, settings, installed binary,
overnight kit, merge or release is changed.


The [disposable format comparison](07-storage-format-prototypes.md) now provides
synthetic snapshot, delta-journal and normalized SQLite experiments, with native
model interoperability and recovery tests. It is not a shipping backend, format
selection, migration implementation or measured production budget pass.
