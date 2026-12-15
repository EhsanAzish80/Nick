# File Integrity: dedicated review workspace

## Problem and behavior

System Audit mixed Mac settings with a long list of historical file changes. Grouped acknowledgments were sent through the original single-event API, which accepts a created/modified event only if its historical actual hash still matches the current file. A restored shell profile or a removed test plist therefore stayed pending, even after repeated review attempts.

File Integrity is now a separate sidebar destination in Advanced mode only. System Audit keeps settings, privacy and the aggregate security-score summary; integrity review, acknowledgment and baseline controls leave that page. The score continues to account for pending integrity findings; navigation does not hide their effect.

The new page explains what a recorded change means, how to investigate it, and what acknowledgment accepts. Users select exact groups or open one group for review. There is no default selection or global baseline reset. The review sheet shows the root-observed current state (present or confirmed absent), original event dates, and optional technical evidence including reference/detection/current hashes. Technical evidence is selectable and initially collapsed. Switching from File Integrity to Simple returns Home; Simple has no integrity destination. Equal-timestamp groups have a deterministic order.

## Privileged review contract

Preparing a preview is read-only. The monitor accepts at most 1,000 unique pending IDs, captures current file state on a utility worker and caches a root-generated preview ID for five minutes. Missing is distinguished from unavailable; directories, unreadable files and unsafe reads cannot become an absence acknowledgment. At most 16 unexpired previews are retained.

Confirmation uses the existing protection-modification authorization. The root service accepts only its own preview ID, checks expiry, exact original pending records and every current digest again, and consumes the preview once. The app cannot supply a replacement digest. Changed-again files require a new review. New and unselected records, including other records for the same path, remain pending.

Before retiring anything, the monitor durably saves the complete original selected violations and the displayed current states to `<pending-file>.review-history`. This separate evidence file is not rewritten by older baseline writers. It records authorized review attempts, not proof that a later baseline commit succeeded: a failed baseline commit can leave the captured attempt there while the original records stay pending. A malformed or unwritable history file refuses the operation rather than discarding history.

Only reviewed paths get a new reference. The reference and acknowledged IDs commit atomically through the existing baseline store, preventing stale pending-file contents from resurrecting accepted evidence after a crash. Pending-file cleanup follows. No original file is changed or removed, no allowlist is installed, and future changes remain detectable. The legacy single-event API and the whole-baseline refusal while records are pending remain strict for compatibility.

## Validation and boundaries

Isolated tests exercise restored/removed historical states, selected versus unselected records, new evidence after preview, future detection, single use, expiry, unknown/duplicate IDs, unavailable objects, failed history writes, failed baseline commits and interrupted pending cleanup/restart. Routing and stable-grouping tests cover both interface modes. The old source-text test requiring a rebuild button in System Audit is removed because that UI is deliberately removed; its safety expectations are covered behaviorally.

A standalone sample-data app renders the actual IntegrityView with an in-memory mock client. It has no production XPC connection and cannot modify Nick or real files. It is a design/interaction check, not installed XPC validation.

No live acknowledgment, baseline rebuild, installer, public merge or release is part of this task. The user's noop and Zoom entries remain untouched.

## Before any future private candidate

One installed round, only after a separate user decision. Pass requires the new destination in Advanced only, no integrity destination in Simple, no integrity-review controls in System Audit, accurate current-state preview, cancellation without changes, authorization before acknowledgment, selected-only retirement with original evidence retained, unselected findings remaining pending, changed-again refusal, and restart without resurrection. Failure blocks this change. Inconclusive means defer, not an automatic rebuild. No public merge or release is authorized.

## Code-side result

- Full native suite: **1,329 passed, three skipped, zero failures** (1,332 total). Result: `/Volumes/Lacie/AI-Scratch/codex/Nick-FIM-Review.fF5M6Lov/Full.xcresult`.
- Focused suite after the UI move: **32 passed, zero failures**; the complete run above also includes the subsequently added save-failure and interrupted-cleanup regressions.
- Raw bundled-rule product gate: **34 executables scanned, zero matches**, with no product or rule exemptions.
- The final sample preview was opened and inspected natively. Group ordering stayed stable, the review sheet displayed current state with collapsed technical evidence, and cancellation retained all six sample records. No live XPC or installed acknowledgment was exercised.

Advanced-only adjustment: removed the Simple destination and its routing. Switching to Simple from File Integrity goes Home. The historical-review safety contract is unchanged.

Advanced-only follow-up validation: five routing/grouping tests passed, zero failures. Result: `/Volumes/Lacie/AI-Scratch/codex/Nick-FIM-Review.fF5M6Lov/AdvancedOnly.xcresult`. The earlier full-suite result above precedes this navigation-only adjustment.
