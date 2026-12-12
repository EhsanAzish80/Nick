# Incident-store write audit before format migration

Preparation for #207. Current code baseline: `2054d1e`; installed measurement build: 5142 (public 5132 plus telemetry). The contaminated overnight campaign is diagnostic evidence, not an accepted idle/performance reference. No installed store is copied or migrated by this work.

## Measured attribution from the existing stress campaign

Across 15,094 seconds between the first and last recorded health publications:

| Writer | Reported data bytes | Reported write count |
| --- | ---: | ---: |
| Incident snapshots | 15,401,838,080 | 29,604 |
| Endpoint event journal | 130,248,375 | 200,200 |
| Endpoint event compaction | 31,645,303 | 124 |
| Extension health | 7,071,331 | 503 |

Passive kernel write-I/O counters for the same extension process increased by 18,644,463,616 bytes between the first and last resource samples. Writer callbacks count encoded data passed to successful file writes; they are not kernel/device-write measurements and exclude filesystem metadata and copy-on-write costs. The health and resource endpoints have slightly different publication times. Do not subtract these numbers to claim an exact filesystem overhead.

Each five-minute credential-open measurement alone recorded approximately 3.5–3.8 billion kernel write bytes. This workload intentionally offers 100 synthetic opens/s. These are not normal daily-use measurements; projecting them into a 24-hour background budget would be misleading. Concurrent Blossom/VM work prevents using this campaign as a clean performance reference, but these process-owned counters remain useful evidence of snapshot write amplification under stress.

Raw evidence stays in the original local reference campaign. No incident contents, device identifiers or private build download links are published here.

## Current path and correctness boundary

1. `IncidentStore.persist` encodes the entire sorted JSON snapshot, increments a queued generation only for changed payloads and submits it to the privileged transport. The snapshot includes incidents, dismissals, cooldowns, eviction count, learned review entries and network ingestion cursor.
2. `ExtensionXPCClient` keeps a newest pending snapshot and coalesces routine writes for fifteen minutes. New/urgent evidence and authorized changes can force immediate persistence. Waiters and notification acknowledgements resolve against durable generations, not merely the in-memory state. Concurrent arrivals can require another urgent write after the current one completes.
3. `ESXPCServer.replaceIncidentStore` retains authorization checks before storage mutation. The storage object serializes access, validates payload/identity constraints, requires the expected revision and treats identical payloads as a no-op.
4. `PrivilegedIncidentFileStore` reads and decodes the existing record, writes a complete JSON envelope atomically, then sets 0600 permissions. The payload is `Data`, so the record also has JSON/base64 envelope cost. Neither this file nor the incident transport is currently an append-only per-incident journal; the endpoint event journal is separate.
5. Directory checks, permissions, revision conflicts, authorization, state semantics and generation confirmations must remain independent of any optimization. A write callback is only byte attribution, not a durability acknowledgement.

## Concrete accounting gap and scoped change

Before this work, byte attribution ran after the final permission call. An atomic replacement could succeed and the permission call could fail: the store correctly returned failure, but attribution omitted bytes already written. Count the successful encoded data write before permission finalization, while retaining the permission check, thrown error and failed result. A failure before the atomic write must still report no new write. This is an accounting correction, not a claim that persistence or the daily budget is solved.

## Format comparison to implement on disposable copies

| Option | Benefit | Required proof / limitation |
| --- | --- | --- |
| Delta-aware append journal + bounded checkpoint | Small changed-incident/control records; reuse existing journal experience | Must introduce versioned deltas for incidents, tombstones, learning, cursors and removals; handle crash tails and checkpoint ordering; appending complete snapshots does not fix amplification |
| System SQLite with normalized changed records and transactional revision | Atomic multi-record updates and CAS revision; system dependency | Must account for WAL/checkpoint files, fsync policy, bounded growth, recovery and schema migration. Replacing one full snapshot BLOB each time is not the proposed optimization |
| Keep full snapshots, change urgency/batching | Small structural change | Risks deferring first evidence, authorization or notification acknowledgement; cannot be substituted for a format change without independent policy/equivalence review |

No format is selected by this audit. Compare the first two using identical synthetic histories and mutations, measure actual kernel writes and restore equivalence, then record a deliberate decision. Preserve the existing batching/urgency decisions during initial storage experiments. A format experiment must not silently weaken evidence durability to win a benchmark.

## Test and migration sequence

- Keep independent commits for byte-accounting correction, synthetic reference/restore fixtures, format decision, migration/recovery implementation and transport integration.
- Establish CAS behavior under concurrent proposals, fresh reopen after commit, failure before/after atomic replacement, no-op/stale proposals and exact write attribution on copies first.
- Populate representative state including acknowledgements, protected evidence, suppressions, verdict history, tombstones, learned entries and ingestion cursors. Compare all visible and durable fields, not only incident counts.
- Inject interruption before/after migration commit and compaction, disk-full errors, stale revisions, duplicate IDs, malformed records and retry. Retain the source store until the new format is verified and document rollback without discarding newer accepted evidence.
- Measure the installed candidate later, after the agreed 06 prerequisites. The release's 24-hour background soak must use kernel counters across restarts and include all specified Nick processes. The desired 50,000,000-byte budget and existing 50 MiB code reference remain separate; this audit changes neither.

## Local validation of the accounting correction

The injected post-write chmod failure reproduced on the prior implementation:
one test failed its two byte-attribution assertions, while confirming that the
new record was already on disk and the operation still reported failure.
After moving attribution immediately after the atomic data write, the focused
Xcode run passed **70 tests, zero failures** across
`PrivilegedIncidentFileStoreTests`, `IncidentStorePersistenceTests` and
`IOWriteAmplificationTests`. The added tests also verify no data-byte report for
a directory-preparation failure and exactly one durable winner from 32 proposals
sharing the same expected revision, including reopening the store afterward.

Both the failing reproduction and passing result bundles are retained locally
under `/Volumes/Lacie/AI-Scratch/codex/Nick-PR07-Store.eEma9i3w`. This validates
isolated test stores and accounting behavior; full exact-head CI, format
migration/recovery experiments and installed write-budget acceptance remain
separate pending checks. No migration is implemented by this commit.
