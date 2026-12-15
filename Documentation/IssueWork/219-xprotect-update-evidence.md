# XProtect update evidence — #219

## Confirmed cause

Build 5147 inferred outdated definitions from the legacy bundle Info.plist modification date and a 30-day threshold. The reported file date was November 14. Apple's installed-version command reports version 5377 installed November 21; the maintainer's root `xprotect check --json` returns offered version 5377. No newer version was established. Repeated audit runs accumulated 64 occurrences of that unsupported assessment.

## Correction

Use Apple's fixed `version --json` and `check --json` operations, not file age. The root operation uses the existing authenticated extension XPC service. Caller arguments cannot select a command, path or update operation. Existing bounded ScanCommand is shared with the extension: eight seconds and 8 KiB per command, single-flight actor, 30-minute successful snapshot cache and 60-second unavailable cache. No ES callback or main actor waits synchronously on the work. The app has a ten-second one-shot reply timeout and checks an advertised capability before sending the new selector to avoid disrupting older extension connections.

Only matching, valid and recent installed/offered versions pass. Newer offered versions warn with General → Software Update guidance. Missing, failed, malformed, stale, future or locally-ahead results remain unverified; no update is installed and no settings change. Typed UI fields show installed version, actual install date, offered version and check timestamp. No string-derived “last updated” or unsupported claim that a failure means missing Full Disk Access.

The exact old timestamp-only system-audit incident is retained with its original IDs, JSON, severity, count and action history. Its presentation explains the corrected assessment and shows it as observed, not an established misconfiguration. Strict source/title/severity/metadata/shape checks exclude mixed hardening, real version-comparison findings, malware and remediation evidence. Both Simple and Advanced views use corrected presentation. No baseline rebuild, blanket acknowledgement, history deletion or fixture cleanup.

## Validation and acceptance

- Full local native xcresult: 1,336 total, 1,333 passed, three skipped, zero failures and runtime warnings. XCTest subtotal is 1,334; native totals include Swift Testing. App and shipping extension compiled. The final Advanced Description routing change is checked in the focused follow-up.
- Eight focused XProtect regressions cover actual reported JSON, newer offered versions, malformed/missing/stale/future evidence, no old-format field requirement, coalescing/cache bounds, preserved 64-occurrence history and mixed/real-update negatives.
- Command time/output/cancellation controls are covered by ScanCommandTests; no live update command is run.
- Exact-head CI and focused follow-up remain pending until their receipts are recorded in the PR.
- One private installed candidate: verify both extensions and the real root-backed XProtect comparison, retained historical incident presentation in both modes, and unrelated review evidence. Inconclusive means defer, not automatically rebuild. No soak or broad fixture run.

No merge or public release until installed acceptance and a separate owner decision. Source, tests and symbols remain preserved. See the local acceptance plan for the private artifact's exact revision and receipts.
