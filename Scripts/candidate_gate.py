#!/usr/bin/env python3
"""Evaluate externally measured candidate evidence. Never collect or infer a pass."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import statistics

WORKLOADS = ("quiet-idle", "background", "credential-opens", "creation-burst", "volume-scan")
METRICS = ("cpu_percent", "callbacks_per_second", "callback_lag_p99_ms",
           "auth_p99_ms", "auth_max_ms", "peak_footprint_bytes",
           "recovery_excess_bytes", "writes_24h_bytes")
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

    require(policy["schema"] == 1, "Unsupported policy")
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
        require(all(number(run["conditions"][k]) for k in CONDITIONS[1:])
                and bool(run["conditions"]["fixture_sha256"]), name + ": invalid conditions")
        repetitions = baseline["runs"]
        require(len(repetitions) >= 5, name + ": fewer than five reference repetitions")
        require(len({r["run_id"] for r in repetitions}) == len(repetitions),
                name + ": duplicate reference repetitions")
        require(all(r["complete"] is True for r in repetitions),
                name + ": incomplete reference repetition")
        require(run["writes_elapsed_seconds"] >= 86400,
                name + ": projected writes cannot pass the daily budget")
        require(number(run["achieved_rate"]) and
                run["achieved_rate"] >= run["conditions"]["target_rate"],
                name + ": target rate not achieved")
        require(bool(run["process_identity"]) and run["peak_source"] == "kernel-lifetime",
                name + ": missing kernel peak or process identity")
        for metric in METRICS:
            values = [r["metrics"][metric] for r in repetitions]
            measured = run["metrics"][metric]
            budget = policy["budgets"][name][metric]
            require(all(number(v) for v in values) and number(measured),
                    name + ": invalid " + metric)
            require(number(budget["maximum"]) and number(budget["noise_margin"]),
                    name + ": invalid budget")
            if all(number(v) for v in values) and number(budget["noise_margin"]):
                require(max(values) - min(values) <= budget["noise_margin"],
                        name + ": reference noise exceeds declared margin for " + metric)
            if number(measured) and number(budget["maximum"]):
                require(measured <= budget["maximum"], name + ": over budget " + metric)
        require(run["metrics"]["peak_footprint_bytes"] < 1073741824,
                name + ": footprint ceiling")
        require(run["minimum_disk_free_bytes"] >= 53687091200, name + ": disk floor")
        require(run["swap_growth_bytes"] <= 1073741824, name + ": swap ceiling")
    require(policy["budgets"]["quiet-idle"]["cpu_percent"]["maximum"] <= 5,
            "Quiet idle CPU budget exceeds target")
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
    observed = unique(candidate["replay"]["events"], "id")
    require(set(expected) == set(observed), "Missing or unexpected replay event")
    for key in expected.keys() & observed.keys():
        require(all(expected[key][k] == observed[key][k] for k in DECISIONS),
                "Replay decision mismatch: " + key)
    return {"passed": not errors, "failures": errors,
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
        inputs = [json.loads(p.read_text(), object_pairs_hook=no_duplicates)
                  for p in (args.policy, args.reference, args.candidate)]
        report = evaluate(*inputs)
    except (ValueError, KeyError, TypeError, IndexError, OSError) as error:
        report = {"passed": False, "failures": ["Invalid evidence: " + str(error)]}
    args.output.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
