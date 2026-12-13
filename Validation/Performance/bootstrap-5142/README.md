# Owner-approved observational bootstrap — 13 December 2026

Use this frozen bootstrap for engineering cost comparisons. It is an explicit closeout decision, not a clean-laboratory claim, detector-effectiveness claim or accepted release verdict. No further four-hour run is required to merge PR 201 or 02a.

## Selection and provenance

The selected whole campaign is `Nick-PR201-ReferenceRun.31d093ffda13`, diagnostic build **5142** (public 5132 source plus telemetry). It completed all 25 workload captures, with stable component start identities, settings and rules. It has two missed creation-rate minima, compared with three in `Nick-PR201-ReferenceRun.be0d9703b8c7`. The earlier `d7f7efb95eea` campaign is incomplete and excluded. All five selected repetitions of every workload are retained, including both slow bursts; no individual runs are cherry-picked.

`reference.json` records the comparison reference and explicit owner-reviewed acceptance scope. `calibration.json` preserves all 50 measured workload records from the two completed, identical-build/installer/settings/rules/Mac/macOS campaigns. The original evidence stays on LaCie. Raw measurement and receipt hashes are retained per row; `source-summary-hashes.json` pins all 150 original phase summaries. No stored report, rate, phase or incident was rewritten. The approval and detailed review are recorded in [PR 201](https://github.com/EhsanAzish80/Nick/pull/201).

## Frozen numeric policy

`performance-policy.json` freezes the numeric comparison settings before evaluating 02a. For each workload/metric, the noise allowance is the full observed maximum minus minimum over all ten compatible repetitions, rounded upward to the recorded reporting quantum, with a one-quantum minimum. These are conservative field allowances, not a confidence interval or proof that external activity is harmless. The quantums are explicit reporting tolerances, not claims about instrument precision. No candidate chooses its own margin.

Comparison remains selected-reference median plus this noise allowance. Independent ceilings remain in force: 5% quiet-idle CPU, less than 1 GiB extension footprint, 50 GiB disk floor, existing swap/time stops, and 50,000,000 bytes per 24 hours for the separate release background-soak budget. Other short-workload ceilings are the observed maximum plus the frozen margin; maximum AUTH latency instead has a documented 1-second-minimum safety allowance and is not a regression metric. Intended cost changes still require the reviewed budget-change process.

The bootstrap's 5% quiet-idle ceiling is an engineering policy choice. Its `idle_target_enforced` flag preserves that ceiling; it does not claim the historical schema-2 context established quiet conditions.

The numeric policy deliberately leaves the scorecard/replay inventories empty and labels them outstanding. The existing combined evaluator **rejects empty inventories**, missing protection evidence and missing release-soak evidence. This file cannot produce a combined or release pass by itself. Populate and review the per-candidate production inventory before using that gate; this adoption does not replace missing observations with expectations or reinterpret unit tests as kernel evidence. PR 201's infrastructure and numeric-bootstrap merge are no longer blocked on completing that later product acceptance.

## Known limits preserved

- The old schema-2 process sensor truncated long executable paths. Quiet context cannot be established retroactively. Both completed campaigns remain observational field data; schema-3 stays required for future captures.
- Creation repetitions 4 and 5 in the selected campaign achieved 92.797/s and 94.855/s against the unchanged 95/s minimum. Their actual rates remain in the reference. The latest single instrumented 300-second probe achieved 100/s; it is supporting diagnostic evidence, not a replacement repetition.
- Build 5142 predates the external-volume per-entry autorelease fix. Repeated-volume allocation drift and lifetime high-water marks are part of the bootstrap noise, not an optimization claim.
- A 1.8 MiB retained increase in the targeted 30,000-file probe is recorded as small observed variation, not classified as a leak or used to demand more testing.
- Stress-workload writes are not projected into normal daily usage. The trust storm, creation hotspot, watchdog and write-churn fixes retain their own implementation/test evidence.

## 02a merge bar

Review the narrow early-return change and its existing eager-versus-gated equivalence suite. Focused and full Xcode results plus green exact-head CI satisfy its merge acceptance. A matched installed before/after check is a sanity check, not a prerequisite to merge and not evidence of a CPU improvement until measured. No new signed installer or public release is part of this closeout.

Future accepted releases can replace this bootstrap through `Scripts/promote_candidate_reference.py`; its ordinary protection, repeated-candidate and release-soak checks remain unchanged. Retain this initial reference and its qualifications for audit.
