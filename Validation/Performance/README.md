# Candidate performance and protection gate

Scripts/candidate_gate.py evaluates externally measured evidence. CI runs synthetic regression tests. The owner-approved observational bootstrap and numeric budgets are frozen in [bootstrap-5142](bootstrap-5142/README.md). Candidate protection and release acceptance remain separate. The synthetic checks establish evaluator behavior and supply no performance claim about Nick.

Run from the repository root with independently reviewed input files.

```sh
python3 -B Scripts/candidate_gate.py \
  --policy frozen-policy.json \
  --reference accepted-reference.json \
  --candidate candidate-evidence.json \
  --output candidate-verdict.json
```

The test fixture in Scripts/tests/test_candidate_gate.py demonstrates schema 2. Store the policy, reference, candidate inputs and verdict in the candidate archive. The gate binds build, commit, installer, both extensions, rules, settings, macOS and reference Mac. Duplicate JSON fields, missing required inputs and mismatched identities prevent a pass.

## Reference comparison and product ceilings

Every regression metric must satisfy both the previous accepted build’s median plus the predeclared noise margin and its absolute product ceiling. The report includes each reference median, minimum and maximum. At least five distinct complete repetitions are required for each workload. Every repetition must carry the accepted identity and matching conditions. The reference commit is pinned by the policy.

Maximum AUTH latency is recorded and checked against a generous safety ceiling. It does not use the median-plus-margin regression check. AUTH p99, callback-entry p99 lag and all other regression metrics use both checks. Set the safety ceiling before evaluating a candidate.

Quiet-idle CPU has a 5%-of-one-core target. Before an accepted reference meets that target, the gate permits incremental improvements above 5% subject to the reference comparison and declared safety ceiling. The verdict reports whether the target was met. When accepting a candidate that meets it, persist idle_target_enforced=true in its acceptance record. This flag stays true on subsequent accepted references, including OS re-baselines. Once latched, every candidate must meet 5%.

The old cloud-active 5118 measurement supplies historical context. Quiet idle and controlled background activity require separate new measurements.

## Workload schedule

Use the following initial schedule for reference calibration. Copy these values into the versioned policy schedule before collecting runs. Candidate conditions must match the frozen schedule. Workload fixtures, offered rates and noise margins must also be declared before observing the candidate.

| Workload | Warm-up | Measurement | Recovery |
|---|---:|---:|---:|
| Quiet idle | 60 s | 600 s | 60 s |
| Controlled background | 60 s | 600 s | 60 s |
| Credential opens and trust coalescing | 60 s | 300 s | 60 s |
| Creation burst | 60 s | 300 s | 60 s |
| Mounted-volume scan | 60 s | 300 s | 240 s |

Five repetitions total 2880 seconds of warm-up, measurement and recovery per round, or **4 hours** across five rounds, excluding preparation and protection replay. Run one workload at a time. A volume fixture must finish within its declared window and receive its full recovery. An interrupted or incomplete run supplies no pass. Reduce the fixture before calibration if it cannot finish within the safety limits, and record the revised fixture digest before starting the five repetitions.

An exceeded limit fails. Until the bounded borderline rerun rule is implemented, do not cherry-pick a replacement run.

## Writes and release soak

Short workloads record bytes actually written and measurement seconds. The gate checks writes_per_minute against bytes_written × 60 / measurement_seconds, then applies the reference comparison and ceiling. Short workloads have no daily-write requirement.

A PR candidate uses stage=pr. A release candidate uses stage=release and adds one complete background soak lasting at least 86400 seconds, on the same candidate identity. The soak must meet release_writes_maximum_bytes after normalizing measured bytes to 24 hours as bytes_written × 86400 / elapsed_seconds, with no restarts, event gaps or safety stop. A 30-hour observation therefore uses its daily rate. The report includes this normalized value. Projections cannot replace this measurement. A PR-stage pass supplies no release-soak acceptance.

The collector retains the existing 1 GiB footprint ceiling, 50 GiB disk floor, swap safeguards and runtime stops. The evaluator also checks the supplied safety evidence.

## Intentional detection changes

Keep the replay inventory in the versioned policy. Default comparison checks exact decisions, authorized flags, reply count, durable findings, severity, delivery and benign silence, with no extra or missing events.

A PR that deliberately changes an outcome adds a reviewed_replay_changes entry for each affected event. Include the exact previous expectation, complete replacement expectation, rationale, review URL and candidate commit. The previous expectation must match the inventory. The override applies only to that candidate commit. Review this diff alongside the detector change. Required event IDs remain present. Scorecard outcome changes require a reviewed change to the versioned scorecard inventory.

## Reviewed cost changes

A coverage change may deliberately increase a measured cost. Declare each such change in the versioned policy’s reviewed_budget_changes array. Include a unique id, workload, metric, exact before budget, after maximum, unchanged noise_margin, explicit regression_allowance, rationale, review_url and candidate_commit. The allowance is added to the reference median plus noise margin for this candidate. The after maximum remains an independent ceiling.

Review this entry with the code change. A mismatched before value, different candidate commit, changed noise margin, duplicate workload/metric or unknown metric fails. The report includes applied cost changes. Hard memory, disk, swap and already-enforced idle-target limits remain in force.

## Accepting a new reference

After acceptance, archive the passing release verdict and all input artifacts. Use the promotion script with the exact release record and a JSON array of five measured candidate records. Each record must include a distinct run_id and all workloads. It may use stage=pr. The accepted release itself requires the daily soak.

```sh
python3 -B Scripts/promote_candidate_reference.py \
  --policy frozen-policy.json \
  --reference accepted-reference.json \
  --release accepted-release.json \
  --repetitions accepted-build-repetitions.json \
  --review-url https://github.com/OWNER/REPO/pull/NUMBER \
  --output proposed-next-reference.json
```

The output contains the next reference, next policy and input digests. Exclusive output creation preserves existing records. The script reevaluates the release and each repetition, requires identical candidate identities, carries forward the idle-target latch, preserves noise margins and records the acceptance review. Reviewed cost ceilings and replay expectations become the accepted baseline. Temporary regression allowances and candidate-specific overrides are cleared. The generated reference is self-checked against all repetitions before writing. Review and commit this output, keeping the previous reference and policy available for audit.

Reference promotion is a separate, explicit acceptance command. A routine candidate evaluation cannot promote itself, change its margins or choose its own reference. The evaluator verifies the supplied acceptance record and policy binding. Independent artifact and reviewer verification belongs to the collector and acceptance process.

## macOS re-baseline

An OS mismatch fails the ordinary candidate check. On a point or major OS update, retain the previous reference and record the reason for a new calibration. Install the previously accepted Nick build on the new OS if supported, retain the same reference Mac, fixtures and conditions, and collect all five repetitions plus protection checks. Review new noise and timing measurements before accepting a replacement reference. Preserve the idle-target latch and product safety ceilings.

If the accepted binary cannot run on the new OS, record that limitation and explicitly approve a new initial baseline. Avoid presenting that calibration as a measured improvement over the old OS.

## Remaining acceptance

- Collect five reference measurements for each workload on the reference Mac.
- Freeze numeric ceilings and noise margins before evaluating optimization candidates.
- Add collector adapters that verify artifacts, timestamps, intervals, phase completeness and installed identities independently.
- Populate and review the full installed scorecard and production replay inventory.
- Implement the bounded borderline rerun rule.
- Run physical reference and candidate checks before marking PR 01 complete.

The current evaluator consumes supplied records. It cannot attest that a measurement or review occurred. PR 01 may merge as gate infrastructure with the reviewed observational bootstrap; those product-acceptance checks cannot be claimed complete by merging.

## First reference and passive collectors

The first physical calibration uses public build 5132 on the Mac Studio, with all five workloads and five repetitions at the declared schedule. The current private 5139 installation supplies no 5132 baseline. Verify both active extensions after installing the public package.

The existing collector in Scripts/diagnostics/backup-repro/repro.py uses proc_pid_rusage and includes footprint, lifetime and interval maxima, CPU counters, disk counters, health JSON and termination-report inventory. Reuse those mechanisms in the gate adapters. Preserve raw samples and process start identity so cumulative peaks and counters retain their meaning. Compute CPU and byte rates from counter differences and monotonic elapsed time, checking counter resets and sampling gaps.

Adapters must independently bind the installed app and both extensions, signed package, rules and settings. Include health freshness, callback counts, latency history, new .ips reports and process changes. Retain the established memory, disk, swap and time safeguards. These observations require protected-file access through the operator’s Terminal. Do not attach a task profiler to the extension.

Initial calibration is a distinct bootstrap operation. It supplies the five measured repetitions, protection inventory and independently accepted public-build identity for the initial reference. Do not fabricate a passing candidate-to-reference comparison before that reference exists. Budget freezing and the first evaluation require review of the raw baseline and spread. The owner-approved bootstrap closeout is recorded in [bootstrap-5142](bootstrap-5142/README.md); it accepts the measured limitations explicitly instead of requiring another ideal-idle campaign.
