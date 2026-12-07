# Issue #51: Main-thread signature inspection

Related: #51. Source fix validated locally; installed warning validation remains pending. The historical issue stays open.

## Concrete blocking path found

MainActor ExtensionXPCClient.receiveThreat constructs ExtensionFinding synchronously. For exec-target or missing-kernel-team evidence, its initializer calls SignatureValidator.evaluate, which performs file identity work and Security-framework inspection on a cache miss. The ordinary receive(event:) path constructs the same finding synchronously. This is concrete main-thread disk/Security work. The historical warning alone does not prove this was the source of every five-minute warning or all reported UI stalls.

The current edit routes both production event paths through a dedicated serial signature-work queue; the existing MainActor finding handler and durability boundary still await the resolved finding. Signature requirements, result classification and endpoint enforcement are unchanged. The synchronous constructor remains available for controlled tests.

## Pending validation

- [x] Xcode UI: all 31 ExtensionXPCClientIncidentTests passed (2026-11-27 14:50 local), including off-main resolver, MainActor responsiveness under blocked work and equivalent evidence fields.
- [x] Existing ingest/persistence regressions in that class passed. A preceding full run passed 1,107 tests with one incomplete synthetic fixture failure; the corrected fixture passed in the class rerun. Final integrated full suite remains required.
- [x] Both production event constructors use the asynchronous path.
- [ ] Fresh CI passes on the tested commit.
- [ ] Combined private build: bounded Diagnostics refresh and normal ingestion, checking warning output.

Four tests in the focused run still emit the old warning while directly using the synchronous constructor. Do not claim those warnings or the historical root cause are resolved without evidence. No new soak, profiler attachment, settings change, main merge or public release.

Full result and hashes: ignored `build/IssueValidation/51/`. No protection or trust-policy changes.

## Installed 5127 recurrence and process-signal follow-up (2026-12-07)

The installed application's existing normal-use log contains 36 Security-framework
main-thread faults between 12:23 and 12:58 local time. The export also contains
one non-fault metadata line. The faults recur in groups of four at five-minute
intervals. Their captured system-only backtraces do not identify a Nick caller,
so the earlier background-decoder change does not establish closure of #51.

Code review identified another concrete path: MainActor `ProcessMonitor.start`
called `ProcessScanner.signals` synchronously after its background fast snapshot.
Signal derivation can validate pending terminal ancestry and actor signatures.
The follow-up moves the unchanged derivation and captured trust configuration to
a utility task, retaining UI publication on MainActor. A generation check rejects
work completed after stop/restart, including stale backfill callbacks.

Three focused regressions cover a held worker with responsive MainActor, unchanged
scanner evidence, and rejection of stopped work. Full Xcode validation and fresh
installed warning attribution remain separate gates. No trust decision, scanner
rule, notification threshold or incident history is changed by this fix.

## Final admission review

Before private packaging, review found the ordinary receive path could create a task for a non-finding. Restore its pre-task denial/threat guard and reject non-findings before entering the signature queue. Xcode UI: all 32 incident-ingestion tests passed on 2026-11-27 at 15:14 local, including a non-finding resolver-must-not-run regression; four direct-constructor runtime warnings remain. Evidence: `build/IssueValidation/51-final-admission/`. The initial unshipped archive attempt was stopped and is not the final candidate.

## Next-candidate validation cleanup, 2026-12-07

The retained integrated xcresult identifies all 11 responsiveness warnings in
fixture tests that directly invoke the synchronous constructor. Those 11 paths
now await the production `ExtensionFinding.resolve` entry point, including the
shared Simple Activity management helper. Runtime code, trust checks, evidence
assertions and Main Thread Checker settings are unchanged.

Xcode full suite on Mac Studio: **1,253 passed, zero failures or skips, zero
runtime warnings**, verified from the result bundle. Existing tests also hold
an injected resolver on its utility queue while MainActor remains responsive.
This is test-path correction and regression evidence for the previously shipped
scheduling fix, not a new attribution of the historical installed warning.

CI and a bounded installed Diagnostics/ingestion check on the combined candidate
remain separate gates. Keep #51 open until that installed gate is assessed.
No new soak, profiler attachment, protection change or public release.
