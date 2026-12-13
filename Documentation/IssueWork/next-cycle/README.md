# Engineering work status — 13 December 2026

This is the single planning base for topic branches. Plans do not need active implementation PRs. Retained PRs are rebased onto this base and carry only their implementation, focused tests and specific evidence notes. Original branch tips and closed experimental work are preserved in the maintainer's verified local archive.

| Work | Current disposition |
|---|---|
| 01 / #201 | Merged into `release/next` with owner-reviewed observational bootstrap; protection/release acceptance is separate. |
| 02a / #202 | Merged into `release/next`; equivalent credential identity preparation early return. |
| 02b / #212 | Deferred; preserve [client separation plan](02b-es-client-separation.md), reopen when implementation exists. |
| 02c / #213 | Deferred; [coverage proof](02c-scoped-auth-open-delivery.md) must precede delivery narrowing. Broad delivery remains valid. |
| 02d / #214 | Deferred; [response-cache plan](02d-es-kernel-response-cache.md) remains optional and requires invalidation tests. |
| 03 / #203 | Identity-policy inventory and bounded attribution work in progress; trust-policy decisions remain explicit. |
| 04 / #204 | Credential owner boundaries plus the carried-forward Claude Helper implementation from #198; not yet accepted as a generic ownership refactor. |
| 05 / #205 | Parked updater reference tests, branch retained; reopen the PR when implementing the refactor. |
| 06 / #206 | Compiler identity/creation-pair boundary tests in progress. |
| 07 / #207 | Experimental storage probes and fixtures archived, not merged into the product; a production storage migration needs its own smaller PR. Preserve the separate completed-write accounting correction. |
| 08 / #208 | Deferred until client ownership is established; [mapping/contract](08-handler-extraction-contract.md) retained. |
| 09 / #209 | UI responsiveness and background health reads in progress. |
| 10 / #210 | Generated release evidence and packaging work in progress. |
| 11 / #211 | Local independent-review packet tooling in progress; no external review is claimed. |

Focus on **04 and 09** next. Keep the other branches parked rather than expanding every plan at once. No public release, appcast or main-branch integration is authorized by this housekeeping.

## Already integrated product fixes

The external-volume per-entry cleanup (#196) and complete clang finalization fix (#194) are already in `release/next`. The two finished #139 fixes (#195 and #199) are integrated separately after verifying their CI. Claude #198 is not considered superseded until its helper/containing-app and UID/home checks are preserved on #204. Issue #197 is not closed as shipped by moving code between branches.

## #201 integration scope

PR #201 and #202 merged before this consolidation. The former's actual merge delta includes passive extension event/timing telemetry (runtime metrics, client counters, health publication and tests), as well as tooling. The volume and clang fixes were already in its target branch; shared ancestry does not introduce them a second time. The telemetry is explicitly recorded as product instrumentation in the pending release inventory. Do not revert/reapply working code or rewrite merged history just to cosmetically split a closed PR. Future tooling PRs must keep extension changes in a separately reviewed dependency.

A green branch check proves that source revision's CI, not an installed release or complete end-to-end detector acceptance. Builds 5139/5142 are historical/private evidence identities; this document does not nominate either old installer for publication. Preserve evidence and dSYMs.
