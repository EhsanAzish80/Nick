# Next-release fix checklist

> Current execution status and branch dispositions are centralized in [the engineering work index](../IssueWork/next-cycle/README.md). The original release-group proposal below is historical; it does not require an active PR for every plan.

This branch starts at public main `b351f8d`. The next candidate must reconcile the private 5139 source inventory with this branch and rerun the checks on its own signed build. Build numbers below describe where evidence was obtained. A merge or a passing draft check does not close an issue.

[Next release milestone](https://github.com/EhsanAzish80/Nick/milestone/1) · [Implementation queue](../IssueWork/2026-12-10-efficiency-and-trust-plan.md)

## Private candidate closeout

The 5133–5139 cycle precedes the 5.2 implementation tracks. Tick each item on the [closeout checklist](../IssueWork/2026-12-10-efficiency-and-trust-plan.md#close-the-5133-private-cycle-first) against the exact candidate. Record the owner, source and evidence for any residual work before setting the cycle disposition.

## Existing fixes for integration

| Issue | Existing implementation | Evidence and remaining check |
|---|---|---|
| [#193](https://github.com/EhsanAzish80/Nick/issues/193) · CMake/clang dependency finalization | [#194](https://github.com/EhsanAzish80/Nick/pull/194), integrated at `8b7e527` | The matched CMake case produced a finding on 5135 and no new finding on 5136. Replay that workload and the protected rename case on the combined build. |
| [#197](https://github.com/EhsanAzish80/Nick/issues/197) · Claude preview cookies | [#198](https://github.com/EhsanAzish80/Nick/pull/198) | The preview was exercised on 5134. The reported concurrent Keychain observation had a separate actor and rule. Verify the own-store count and cross-owner protection on the integrated candidate. |
| [#51](https://github.com/EhsanAzish80/Nick/issues/51) and [#139](https://github.com/EhsanAzish80/Nick/issues/139) · main-thread scheduling and window opening | [#195](https://github.com/EhsanAzish80/Nick/pull/195) and [#199](https://github.com/EhsanAzish80/Nick/pull/199) | 5139 notification activation worked on the Studio. The M1 operator reported normal window behavior in a manual smoke check. Record timings per opening route during ingestion and Diagnostics refresh. |
| [#122](https://github.com/EhsanAzish80/Nick/issues/122) · external-volume memory and restarts | [#196](https://github.com/EhsanAzish80/Nick/pull/196), integrated at `b363f89` | [Matched scanner A/B and installed results](https://github.com/EhsanAzish80/Nick/issues/122#issuecomment-7566161236). Both compact SMB mounts on 5139 completed recovery with no extension restart. Time Machine was active at cutoff. The maintainers still need to verify a complete Backblaze file-list and transmit pass with repeated mounts on an enrolled test Mac. |

## Previously shipped changes with outstanding installed acceptance

- [#129](https://github.com/EhsanAzish80/Nick/issues/129), WhatsApp's own cookie store. Verify a fresh own-store open alongside a cross-owner control.
- [#130](https://github.com/EhsanAzish80/Nick/issues/130), WhatsApp/Sparkle staged update renames. Capture a representative update and verify protected renames still fire.
- [#137](https://github.com/EhsanAzish80/Nick/issues/137), SSH signing and agent authentication. Confirm an expected classified durable occurrence on a synthetic fixture. A quiet notification center alone is insufficient.

## Implemented in private builds, pending integration verification

| Area | Carry forward to the candidate | Verification |
|---|---|---|
| Scan coverage | Preserve partial and empty scan results. | Replay partial, empty and complete scans. |
| Quarantine | Preserve cross-volume failures, current guidance in Simple and Advanced views, punctuation and vault recovery records. | Replay the December 7 incident on a test copy and exercise missing, unavailable and matching vault evidence. |
| Interpreter alerts | Describe the evidence that was observed. | Check the alert wording against the event and retain the appropriate finding. |
| Build and update verification | Verify detection resources in both scanners, scannable build products and signed Sparkle payload bytes. | Run the built-product and package gates, including negative inputs, on the actual candidate. |
| Readiness scorecard | Bind results to the candidate, retain unmeasured outcomes and validate duplicate fields and elapsed time. | Re-run the good and malformed records against the integrated evaluator. |

Before cutting a candidate, map each private follow-up to its integration commit and compare the affected source and tests with the verified 5139 inventory. Leave unmatched work pending.

The archived 5139 Xcode run passed 1,292 tests with zero skips. Record a fresh exact-head CI run, signed-build verification, installer digest and installed smoke results before signing off this release. Keep packages, dSYMs and raw incident evidence in the private archive.
