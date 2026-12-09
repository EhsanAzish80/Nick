# Reduce incident-store writes and enforce the daily budget

Step 07 of the [engineering plan](../2026-12-10-efficiency-and-trust-plan.md). Proposed acceptance record for the integration candidate.

## Acceptance

- [ ] Migrate representative old stores on copies and compare visible and durable state. Interrupted migration or compaction, disk-full errors, retry and concurrent writers preserve acknowledged records. Verify the supported recovery procedure.
- [ ] `IncidentStorePersistenceTests`, `PrivilegedIncidentFileStoreTests`, `IOWriteAmplificationTests` and the full Xcode suite pass.
- [ ] Across a representative **24-hour** run, the specified Nick processes together write at most **50,000,000 bytes**. Use kernel counters, account for restarts and include compaction or database side files in attribution. Report the existing 50 MiB reference separately.

## Evidence and rollback

Attach the selected format and rationale, migration and crash-recovery results, plus measured bytes by writer and a private evidence reference. Demonstrate recovery on a migrated copy before accepting the change. Store contents stay local.
