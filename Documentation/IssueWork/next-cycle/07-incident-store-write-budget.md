# Reduce incident-store writes and enforce the daily budget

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
