#!/usr/bin/env python3
"""Evaluate externally measured candidate evidence. Never collect or infer a pass."""
import argparse
import copy
import hashlib
import json
import math
from pathlib import Path
import statistics
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent / "diagnostics/candidate-reference"))
from paths import json_input, permitted_path

WORKLOADS = ("quiet-idle", "background", "credential-opens", "creation-burst", "volume-scan")
METRICS = ("cpu_percent", "callbacks_per_second", "callback_lag_p99_ms",
           "auth_p99_ms", "auth_max_ms", "peak_footprint_bytes",
           "recovery_excess_bytes", "writes_per_minute", "network_cpu_percent",
           "network_peak_footprint_bytes", "network_writes_per_minute")
REGRESSION_METRICS = tuple(m for m in METRICS if m != "auth_max_ms")
DECISIONS = ("decision", "authorized_flags", "response_count", "durable_findings",
             "severity", "delivery", "benign_silent")
IDENTITY = ("build", "commit", "installer_sha256", "endpoint_build", "network_build",
            "rules_sha256", "settings_sha256", "macos", "reference_mac")
CONDITIONS = ("fixture_sha256", "warmup_seconds", "measurement_seconds", "target_rate")


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     allow_nan=False).encode()).hexdigest()


def number(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def unique(rows, field):
    result = {}
    for row in rows:
        key = row[field]
        if not isinstance(key, str) or not key or key in result:
            raise ValueError("Missing or duplicate " + field)
        result[key] = row
    return result


def evaluate(policy, reference, candidate):
    errors = []
    def require(condition, message):
        if not condition:
            errors.append(message)

    require(policy["schema"] == 2, "Unsupported policy")
    require(reference["acceptance"]["status"] == "accepted", "Reference build is not accepted")
    require(reference["identity"]["commit"] == policy["reference_commit"],
            "Reference is not the previous accepted build")
    require(policy["status"] == "frozen", "Reference budgets are not frozen")
    require(candidate["policy_sha256"] == digest(policy), "Wrong policy digest")
    require(candidate["reference_sha256"] == digest(reference), "Wrong reference digest")
    required_rows = policy["scorecard_rows"]
    required_events = policy["replay_events"]
    require(bool(required_rows) and bool(required_events), "Required protection cases are empty")
    require(reference["reference_mac"] == candidate["identity"]["reference_mac"],
            "Different reference Mac")
    identity = candidate["identity"]
    require(all(isinstance(identity.get(k), str) and identity[k] for k in IDENTITY),
            "Incomplete candidate identity")
    require(identity["build"] == identity["endpoint_build"] == identity["network_build"],
            "Active extension build mismatch")
    require(identity["macos"] == reference["macos"], "Different macOS baseline")

    require(reference["identity"]["reference_mac"] == reference["reference_mac"]
            and reference["identity"]["macos"] == reference["macos"],
            "Inconsistent reference identity")
    budget_changes = unique(policy["reviewed_budget_changes"], "id")
    effective_budgets = copy.deepcopy(policy["budgets"])
    regression_allowances = {}
    for key, change in budget_changes.items():
        name, metric = change["workload"], change["metric"]
        require(name in WORKLOADS and metric in METRICS, "Unknown reviewed cost metric: " + key)
        require(bool(change["rationale"]) and bool(change["review_url"])
                and change["candidate_commit"] == identity["commit"],
                "Cost change is not reviewed for this candidate: " + key)
        require(change["before"] == policy["budgets"][name][metric],
                "Cost change does not match frozen budget: " + key)
        require(set(change["after"]) == {"maximum", "noise_margin", "regression_allowance"},
                "Incomplete reviewed cost change: " + key)
        require(change["after"]["noise_margin"] == change["before"]["noise_margin"],
                "Reviewed cost changes must preserve measured noise: " + key)
        require(all(number(v) for v in change["after"].values()),
                "Invalid reviewed cost change: " + key)
        metric_key = (name, metric)
        require(metric_key not in regression_allowances, "Duplicate reviewed cost metric: " + key)
        regression_allowances[metric_key] = change["after"]["regression_allowance"]
        effective_budgets[name][metric] = change["after"]
    runs = unique(candidate["workloads"], "workload")
    baselines = unique(reference["workloads"], "workload")
    require(set(runs) == set(WORKLOADS) == set(baselines), "Incomplete workload matrix")
    for name in WORKLOADS:
        run, baseline = runs[name], baselines[name]
        require(run["identity"] == identity, name + ": different candidate")
        require(run["complete"] is True and run["settings_unchanged"] is True,
                name + ": incomplete or changed settings")
        require(run["stop_reason"] is None, name + ": safety stop")
        require(run["restarts"] == 0 and run["event_gaps"] == 0,
                name + ": lost continuity")
        require(run["conditions"] == baseline["conditions"], name + ": unmatched conditions")
        require(all(run["conditions"][k] == policy["schedule"][name][k]
                    for k in ("warmup_seconds", "measurement_seconds", "recovery_seconds")),
                name + ": conditions differ from declared schedule")
        require(all(number(run["conditions"][k]) for k in CONDITIONS[1:])
                and bool(run["conditions"]["fixture_sha256"]), name + ": invalid conditions")
        repetitions = baseline["runs"]
        require(len(repetitions) >= 5, name + ": fewer than five reference repetitions")
        require(len({r["run_id"] for r in repetitions}) == len(repetitions),
                name + ": duplicate reference repetitions")
        require(all(r["identity"] == reference["identity"] and
                    r["conditions"] == baseline["conditions"] for r in repetitions),
                name + ": reference repetitions have different identities or conditions")
        require(all(r["complete"] is True for r in repetitions),
                name + ": incomplete reference repetition")
        elapsed = run.get("measured_elapsed_seconds", run["conditions"]["measurement_seconds"])
        require(number(elapsed) and
                run["conditions"]["measurement_seconds"] <= elapsed <= run["conditions"]["measurement_seconds"] + 5,
                name + ": measurement duration outside declared window tolerance")
        require(number(elapsed) and elapsed > 0 and number(run["bytes_written"]),
                name + ": invalid measured writes")
        if number(elapsed) and elapsed > 0 and number(run["bytes_written"]):
            require(math.isclose(run["metrics"]["writes_per_minute"],
                                 run["bytes_written"] * 60 / elapsed, rel_tol=1e-9),
                    name + ": write rate does not match measured bytes and interval")
        require(number(run["achieved_rate"]) and
                run["achieved_rate"] >= run["conditions"]["target_rate"],
                name + ": target rate not achieved")
        require(bool(run["process_identity"]) and run["peak_source"] == "kernel-lifetime",
                name + ": missing kernel peak or process identity")
        for metric in METRICS:
            values = [r["metrics"][metric] for r in repetitions]
            measured = run["metrics"][metric]
            budget = effective_budgets[name][metric]
            require(all(number(v) for v in values) and number(measured),
                    name + ": invalid " + metric)
            require(number(budget["maximum"]) and number(budget["noise_margin"]),
                    name + ": invalid budget")
            if metric in REGRESSION_METRICS and all(number(v) for v in values) and number(budget["noise_margin"]):
                require(max(values) - min(values) <= budget["noise_margin"],
                        name + ": reference noise exceeds declared margin for " + metric)
                if number(measured):
                    require(measured <= statistics.median(values) + budget["noise_margin"]
                            + regression_allowances.get((name, metric), 0),
                            name + ": regression in " + metric)
            if number(measured) and number(budget["maximum"]):
                require(measured <= budget["maximum"], name + ": over budget " + metric)
        require(run["metrics"]["peak_footprint_bytes"] < 1073741824,
                name + ": footprint ceiling")
        require(run["metrics"]["network_peak_footprint_bytes"] < 1073741824,
                name + ": Network Filter footprint ceiling")
        require(run["minimum_disk_free_bytes"] >= 53687091200, name + ": disk floor")
        require(run["swap_growth_bytes"] <= 1073741824, name + ": swap ceiling")
    idle_values = [r["metrics"]["cpu_percent"] for r in baselines["quiet-idle"]["runs"]]
    idle_target_enforced = reference["acceptance"]["idle_target_enforced"]
    require(type(idle_target_enforced) is bool, "Invalid idle-target acceptance state")
    if statistics.median(idle_values) <= 5:
        require(idle_target_enforced is True, "Accepted reference must latch the idle target")
    idle_cpu = runs["quiet-idle"]["metrics"]["cpu_percent"]
    if idle_target_enforced:
        require(idle_cpu <= 5, "Quiet idle CPU exceeds the accepted 5% target")
    normalized_soak_writes = None
    soak = candidate.get("release_soak")
    if candidate["stage"] == "release":
        require(isinstance(soak, dict), "Missing release background soak")
        if isinstance(soak, dict):
            require(soak["identity"] == identity and soak["complete"] is True,
                    "Release soak incomplete or different candidate")
            require(number(soak["elapsed_seconds"]) and soak["elapsed_seconds"] >= 86400,
                    "Release soak is shorter than 24 hours")
            require(number(soak["bytes_written"]), "Invalid release soak write count")
            if number(soak["elapsed_seconds"]) and soak["elapsed_seconds"] > 0 and number(soak["bytes_written"]):
                normalized_soak_writes = soak["bytes_written"] * 86400 / soak["elapsed_seconds"]
                require(normalized_soak_writes <= policy["release_writes_maximum_bytes"],
                        "Release soak exceeds normalized daily write budget")
            require(soak["restarts"] == 0 and soak["event_gaps"] == 0
                    and soak["stop_reason"] is None, "Release soak lost continuity")
    else:
        require(candidate["stage"] == "pr", "Unknown gate stage")
    for section in ("scorecard", "replay"):
        evidence = candidate[section]
        require(evidence["identity"] == identity and evidence["complete"] is True,
                section + ": incomplete or different candidate")
    expected = unique(required_rows, "id")
    observed = unique(candidate["scorecard"]["rows"], "id")
    require(set(expected) == set(observed), "Missing or unexpected scorecard row")
    for key in expected.keys() & observed.keys():
        require(observed[key]["result"] == expected[key]["expected"]
                and observed[key]["evidence_sha256"],
                "Scorecard result or evidence mismatch: " + key)
    expected = unique(required_events, "id")
    overrides = unique(policy["reviewed_replay_changes"], "id")
    require(set(overrides) <= set(expected), "Replay change references an unknown event")
    for key, change in overrides.items():
        require(bool(change["rationale"]) and bool(change["review_url"])
                and change["candidate_commit"] == identity["commit"],
                "Replay change is not reviewed for this candidate: " + key)
        require(change["before"] == {k: expected[key][k] for k in DECISIONS},
                "Replay change does not match the reference expectation: " + key)
        expected[key] = dict(id=key, **change["after"])
    observed = unique(candidate["replay"]["events"], "id")
    require(set(expected) == set(observed), "Missing or unexpected replay event")
    for key in expected.keys() & observed.keys():
        require(all(expected[key][k] == observed[key][k] for k in DECISIONS),
                "Replay decision mismatch: " + key)
    return {"passed": not errors, "failures": errors,
            "stage": candidate["stage"],
            "idle_cpu_target": {"maximum": 5, "measured": idle_cpu,
                                "met": idle_cpu <= 5, "enforced": idle_target_enforced},
            "normalized_soak_writes_24h_bytes": normalized_soak_writes,
            "reviewed_cost_changes": list(budget_changes.values()),
            "release_soak_required": candidate["stage"] == "release",
            "idle_target_enforced_on_acceptance": idle_target_enforced or idle_cpu <= 5,
            "candidate_sha256": digest(candidate), "policy_sha256": digest(policy),
            "reference_sha256": digest(reference),
            "reference_spread": {w["workload"]: {
                m: {"median": statistics.median(r["metrics"][m] for r in w["runs"]),
                    "minimum": min(r["metrics"][m] for r in w["runs"]),
                    "maximum": max(r["metrics"][m] for r in w["runs"])}
                for m in METRICS} for w in reference["workloads"]}}


def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field: " + key)
        result[key] = value
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("policy", "reference", "candidate", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    try:
        inputs = [json.loads(json_input(p).read_text(), object_pairs_hook=no_duplicates)
                  for p in (args.policy, args.reference, args.candidate)]
        report = evaluate(*inputs)
    except (ValueError, KeyError, TypeError, IndexError, OSError) as error:
        report = {"passed": False, "failures": ["Invalid evidence: " + str(error)]}
    destination = permitted_path(args.output, must_exist=False)
    if destination.suffix != ".json":
        raise ValueError("Report output must be a JSON file")
    with destination.open("x") as stream:
        stream.write(json.dumps(report, indent=2, allow_nan=False) + "\n")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
