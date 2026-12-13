# Gate candidates on performance, protection and replay equivalence

After private-cycle closeout, establish the reference gate before changing extension behavior. [Engineering plan](../2026-12-10-efficiency-and-trust-plan.md)

## Goal

Make a regression in protection fail the same candidate check as a regression in resource use. The 5118 cloud-active measurement was 40.4% of one core and 21,027 callbacks/s. Establish the quiet-idle baseline separately.

## Implementation

1. Use one reference Mac Studio. Pin macOS, build, signed installer digest, both active extensions, rules, settings, fixture version, achieved rate, warm-up and measurement interval. Feed the expected build from the baseline/candidate manifest and independently verify installed identities.
2. Collect at least five matched reference repetitions per workload. Measure quiet idle, controlled background activity, credential opens/trust coalescing, creation bursts, and mounted-volume scans with recovery. Record every valid run, median, range/spread and the conditions invalidating a run. Predeclare numeric budgets, noise margins and a bounded rerun rule for borderline measurements before looking at candidates. Preserve the 1 GiB footprint, 50 GiB disk, swap and existing time safeguards.
3. Run the installed scorecard by mode and replay identical versioned event sequences against reference and candidate. Compare allow/deny, authorized flags, response ownership/count, durable findings, severity, delivery and benign silence. Use expected outcomes for each row, including protected controls. Bind all three results to the same candidate in one verdict.
4. Record per-component CPU (100% = one core), callbacks/s by family/client, callback-entry lag and AUTH reply latencies (p99/worst), event gaps/restarts, kernel lifetime peak with process identity, sampled/interval peak and late recovery, and measured daily writes. CI exercises the offline evaluator. The reference Studio supplies the physical measurements. M1 results are independent corroboration.

## Acceptance

- [ ] A performance pass with a lost required detection or different AUTH mask fails. A scorecard pass with an over-budget workload fails. A stale, skipped, incomplete or wrong-build required input prevents a pass.
- [ ] Publish the versioned budget manifest, per-workload reference measurements and their variation. Exercise valid, divergent, borderline and incomplete records. A candidate cannot recalibrate its own limits.
- [ ] Measure the under-5%-of-one-core target across matched quiet-idle windows. Assess loaded performance at matched achieved rates. Record actual writes for the 24-hour budget and label shorter projections.

## Evidence and rollback

Keep the previous manifest and evaluator for comparison. An accurately recorded baseline that exceeds a target supplies the starting point for the optimization. Preserve each required failure in the combined report.

## Closeout decision — 13 December 2026

The owner approved merging the gate infrastructure using the best complete saved campaign as a qualified observational bootstrap. See [frozen reference, calibration and numeric policy](../../../Validation/Performance/bootstrap-5142/README.md). Both complete, identity-matched campaigns supply noise ranges; every selected repetition and missed rate remains visible. No more four-hour calibration run is required for PR 201/02a merge acceptance.

The comparison bootstrap is not a product/release pass. Required production protection/replay inventory and release-soak evidence remain fail-closed in the evaluator. The 02a equivalence suite and green CI are its merge bar; a short installed comparison is optional supporting sanity evidence. No public release is authorized by this decision.
