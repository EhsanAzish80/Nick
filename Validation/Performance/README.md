# Candidate performance and protection gate

PR 01 supplies the offline evaluator in Scripts/candidate_gate.py. CI runs its synthetic regression tests. Installed reference measurements and production budgets are pending. The synthetic tests establish evaluator behavior and supply no performance claim about Nick.

The evaluator combines five required workloads, installed scorecard outcomes by mode and event replay into one exit status. A failure in any section fails the report. Its inputs bind the build, commit, installer, active extensions, rules, settings, macOS and reference Mac. JSON duplicate fields are rejected.

Run from the repository root with independently reviewed input files.

```sh
python3 -B Scripts/candidate_gate.py \
  --policy frozen-policy.json \
  --reference reference-measurements.json \
  --candidate candidate-evidence.json \
  --output candidate-verdict.json
```

The test fixture in Scripts/tests/test_candidate_gate.py demonstrates the current input contract. Production records require a frozen policy, a digest of that policy and the reference measurements, at least five distinct complete reference repetitions per workload, and all required protection outcomes. Record each original input and the report with the candidate archive.

Each workload includes CPU in percent of one core, callbacks per second, p99 callback lag, p99 and maximum AUTH latency, kernel lifetime footprint with process identity, excess footprint after recovery and measured 24-hour writes. The gate rejects shorter write projections as daily-budget evidence. Reference spread is published in the verdict. The quiet-idle CPU ceiling cannot exceed 5%. The fixture rate must be achieved, and workload conditions must match the reference. The 1 GiB footprint ceiling, 50 GiB disk floor and 1 GiB swap-growth ceiling apply.

The scorecard lists exact mode/technique IDs and expected results. Replay compares decisions, authorized masks, reply count, durable findings, severity, delivery and benign silence for every declared event. Neither section permits missing or extra rows.

## Remaining acceptance

- Collect and archive five reference measurements for each workload on one reference Mac, including quiet idle and controlled background activity as separate conditions.
- Freeze numeric budgets and noise margins before evaluating an optimization. Review the required scorecard and replay inventory independently of candidate output.
- Add collector adapters that verify source artifacts, timestamps, elapsed time, phase completeness and installed identities independently. The current evaluator consumes supplied evidence and cannot attest that a measurement occurred.
- Define and test the bounded borderline rerun rule. Until then, an exceeded maximum fails.
- Bind full installed scorecard and production replay output to the candidate. The current synthetic examples cover one protected event and row, and cannot stand in for full protection acceptance.
- Run the physical reference and candidate checks before marking PR 01 complete.

Until these items are finished, keep PR 01 in draft. No production budget or passing installed-candidate result has been published.
