#!/usr/bin/env python3
"""Create a new reference from an accepted release and five measured candidates."""
import argparse
import copy
import json
from pathlib import Path
from candidate_gate import WORKLOADS, digest, evaluate, no_duplicates
from paths import json_input, permitted_path


def promote(policy, reference, release, repetitions, review_url):
    verdict = evaluate(policy, reference, release)
    if release["stage"] != "release" or not verdict["passed"] or not review_url:
        raise ValueError("Promotion requires a passing release gate and acceptance review")
    if len(repetitions) < 5:
        raise ValueError("Promotion needs five measured repetitions")
    ids = [record["run_id"] for record in repetitions]
    if len(set(ids)) != len(ids) or not all(isinstance(i, str) and i for i in ids):
        raise ValueError("Reference run IDs must be nonempty and unique")
    for record in repetitions:
        if record["identity"] != release["identity"] or not evaluate(policy, reference, record)["passed"]:
            raise ValueError("Reference repetition failed or belongs to another candidate")
    promoted = {
        "identity": copy.deepcopy(release["identity"]),
        "reference_mac": release["identity"]["reference_mac"],
        "macos": release["identity"]["macos"],
        "acceptance": {
            "status": "accepted",
            "review_url": review_url,
            "release_candidate_sha256": digest(release),
            "release_verdict_sha256": digest(verdict),
            "previous_reference_sha256": digest(reference),
            "idle_target_enforced": verdict["idle_target_enforced_on_acceptance"],
        },
        "workloads": [],
    }
    for name in WORKLOADS:
        runs = []
        for record in repetitions:
            run = next(w for w in record["workloads"] if w["workload"] == name)
            runs.append(dict(copy.deepcopy(run), run_id=record["run_id"]))
        promoted["workloads"].append({
            "workload": name, "conditions": copy.deepcopy(runs[0]["conditions"]), "runs": runs})
    next_policy = copy.deepcopy(policy)
    next_policy["reference_commit"] = release["identity"]["commit"]
    for change in next_policy["reviewed_budget_changes"]:
        next_policy["budgets"][change["workload"]][change["metric"]] = {
            "maximum": change["after"]["maximum"],
            "noise_margin": change["after"]["noise_margin"]}
    events = {event["id"]: event for event in next_policy["replay_events"]}
    for change in next_policy["reviewed_replay_changes"]:
        events[change["id"]] = dict(id=change["id"], **change["after"])
    next_policy["replay_events"] = list(events.values())
    next_policy["reviewed_budget_changes"] = []
    next_policy["reviewed_replay_changes"] = []
    # Candidate changes become part of the accepted baseline. Noise stays frozen.
    for record in repetitions:
        check = copy.deepcopy(record)
        check["stage"] = "pr"
        check["policy_sha256"] = digest(next_policy)
        check["reference_sha256"] = digest(promoted)
        if not evaluate(next_policy, promoted, check)["passed"]:
            raise ValueError("Promoted reference failed self-check; inspect spread or target")
    return {"reference": promoted, "policy": next_policy,
            "provenance": {"accepted_release_sha256": digest(release),
                           "repetition_sha256": [digest(r) for r in repetitions]}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("policy", "reference", "release", "repetitions"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--review-url", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    def read(path):
        return json.loads(json_input(path).read_text(), object_pairs_hook=no_duplicates)
    result = promote(read(args.policy), read(args.reference), read(args.release),
                     read(args.repetitions), args.review_url)
    # Exclusive creation preserves existing accepted records.
    with permitted_path(args.output, must_exist=False).open("x") as output:
        json.dump(result, output, indent=2, allow_nan=False)
        output.write("\n")


if __name__ == "__main__":
    main()
