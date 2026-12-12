# Disposable incident-storage format comparison

This is diagnostic/test code for #207, not a shipping backend, migration or
performance gate. The installed app, protected stores and pinned overnight kit
are not inputs to this tool.

## Input and state contract

`IncidentStoragePrototypeTests` supplies production-encoded synthetic snapshots
from `IncidentStoreReferenceFixture`. The native test independently decodes each
backend's restored output into `IncidentStoreSnapshot` and checks equality after
updates, removals, clearing and restoration. Inputs and observations are retained
as xcresult attachments. No existing incident store is opened.

The prototypes share a normalized record map: incident, tombstone and learning
records; explicit collection order; individual cooldown keys; cursor metadata and
individual delivered-event IDs. Other top-level fields are retained. Empty,
absent and null cursor states stay distinct. JSON boolean, integer, float, null
and string changes cannot silently coalesce. Set membership is compared using
its schema semantics, not incidental array encoding order.

## Formats and acknowledgement boundary

- **Snapshot prototype:** atomic replacement of the complete normalized map,
  with file synchronization and a directory synchronization after replacement.
  This is not the current Swift/base64 incident-envelope implementation.
- **Delta journal prototype:** changed records/removals in checksum-framed
  transactions, synchronized before return, followed by a final full checkpoint.
  It repairs only incomplete final frames; a complete damaged frame fails rather
  than silently discarding acknowledged history. Checksums are integrity checks,
  not authentication. The writer is serialized; production multi-process locking
  is not implemented.
- **SQLite prototype:** normalized records and transactional revision updates,
  WAL mode, `synchronous=FULL`, disabled automatic checkpointing and a final
  truncating checkpoint. It uses the Python runtime's system SQLite and bound
  parameters, not an added shipping dependency or Swift integration.

Process-exit tests cover acknowledged commits/checkpoints before close for all
formats and uncommitted SQLite changes. Other tests cover stale revisions,
truncated tails, complete corruption and failed atomic/checkpoint replacement.
These do not establish hardware power-loss behavior or exhaust all filesystem
failure and concurrency schedules.

## Executed checks

- 17 Python tests passed, including CLI confinement and explicitly synthetic-input
  guards. They run in CI. Only disposable child processes exit abruptly.
- One native interoperability test passed for all three backends over five
  production-model states. The preceding 74 native storage contract tests remain
  a separate passing result, not a claimed single 75-test invocation.
- A bounded experiment used 100 synthetic incidents and 100 mutations: 101 commits
  per format, with recovery and the same final-state digest. Initialization,
  final checkpoint, close and fresh reopen are included.
- Input and prototype source hashes are recorded and verified. Native results,
  attachments, Python logs and `Comparison/report.json`/`REPORT.md` remain locally
  under the LaCie task `Nick-PR07-Reference.d97o_qte`.

The report distinguishes own-process kernel write counters, serialized payload
bytes and logical file sizes. SQLite side files/checkpointing are included in
process accounting. Elapsed time is uncalibrated and includes prototype state
validation. These are not Nick production-write measurements, a clean reference,
a candidate comparison or a 24-hour budget pass. No daily extrapolation or
backend selection is made.

## Bounds and reproduction

The CLI reads at most 1 MiB from stdin and requires an explicitly synthetic
wrapper. Round-trip mode uses a disposable managed temporary directory. Benchmark
mode requires a fresh canonical path under mounted LaCie scratch, checks the
50 GiB disk floor before commits, and bounds the workload to 100 incidents and
200 mutations. Snapshots stream rather than accumulating hundreds in memory.
Existing output directories are refused; there is no live-store path option,
installer, mount, protection-setting, upload or release action.

After verifying LaCie is mounted/writable, export the native test's synthetic
input attachment and use one command:

```sh
/usr/bin/python3 -IB Scripts/diagnostics/incident-storage-probe.py --benchmark \
  --output "$(mktemp -d /Volumes/Lacie/AI-Scratch/codex/NickStorage.XXXXXX)/comparison" \
  --entries 100 --operations 100 < storage-prototype-input.json
```

## Still required

Record a reviewed format decision and rollback plan before native migration work.
Root-store ownership/modes, authorization, legacy envelope/revision migration,
disk-full and permission failures, concurrent writers, interrupted migration and
compaction, full integrated tests and installed write accounting remain separate
acceptance checks. Do not integrate these prototypes as the production store.
