#!/usr/bin/env python3
"""Capture fresh installed scorecard evidence and adapt pinned protection receipts.

This adapter validates observations. It never creates a successful decision from
an expected outcome, an XCTest pass, or absence of an alert.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from identity import verify
from paths import json_input, permitted_path
sys.path.insert(0, str(HERE.parents[1]))
from candidate_gate import DECISIONS, IDENTITY, digest, no_duplicates, unique


def load(path):
    return json.loads(json_input(path).read_text(), object_pairs_hook=no_duplicates)


def normalized_settings(settings):
    if type(settings.get("strictModeEnabled")) is not bool or settings.get("blockingKillSwitch") is not False:
        raise ValueError("Explicit Strict Mode and disabled emergency stop are required")
    return digest({key: value for key, value in settings.items() if key != "strictModeEnabled"})


def write_new(path, value):
    path = permitted_path(path, must_exist=False)
    with path.open("x") as stream:
        json.dump(value, stream, indent=2, allow_nan=False)
        stream.write("\n")


class Capture:
    def __init__(self, manifest, output, strict, selected, settings):
        self.manifest = load(manifest)
        self.output = permitted_path(output, must_exist=False)
        if self.output.exists():
            raise ValueError("Preserve existing scorecard evidence")
        self.identity = verify(self.manifest)
        self.settings_digest = normalized_settings(settings)
        if settings["strictModeEnabled"] != strict:
            raise ValueError("Recorder mode differs from installed Strict Mode")
        self.mode = "strict" if strict else "normal"
        self.selected = selected
        self.started = time.time()

    def finish(self, results, proofs, settings):
        if verify(self.manifest) != self.identity or normalized_settings(settings) != self.settings_digest:
            raise ValueError("Candidate or settings changed during scorecard")
        rows = []
        for technique in self.selected:
            result = results.get(technique, {})
            proof = proofs.get(technique)
            valid = (result.get("status") in ("PASS", "DETECTED", "PREVENTED")
                     and bool(proof) and self.started <= proof["started_at"] <= proof["ended_at"] <= time.time())
            rows.append(dict(id=self.mode + "/" + technique,
                             result=result.get("status", "NOT_RUN"),
                             fresh=bool(valid), evidence=proof,
                             evidence_sha256=digest(proof) if proof else None))
        write_new(self.output, dict(schema=1, kind="fresh-installed-scorecard",
            identity=self.identity, mode=self.mode, settings_except_mode_sha256=self.settings_digest,
            started_at=self.started, ended_at=time.time(), rows=rows,
            complete=bool(rows) and all(row["fresh"] for row in rows)))


def same_binary(actual, expected):
    return all(actual.get(key) == expected[key] for key in IDENTITY if key != "settings_sha256")


def adapt(identity, settings_digest, inventory, scorecards, replays):
    if set(identity) != set(IDENTITY):
        raise ValueError("Incomplete candidate identity")
    expected_rows = unique(inventory["scorecard_rows"], "id")
    expected_events = unique(inventory["replay_events"], "id")
    if not expected_rows or not expected_events:
        raise ValueError("Reviewed protection inventory is empty")
    rows, events = [], []
    for report in scorecards:
        if (report.get("schema") != 1 or report.get("kind") != "fresh-installed-scorecard"
                or report.get("complete") is not True or not same_binary(report["identity"], identity)
                or report["settings_except_mode_sha256"] != settings_digest):
            raise ValueError("Incomplete, wrong-build or differently configured scorecard")
        for row in report["rows"]:
            case = expected_rows[row["id"]]
            proof = row["evidence"]
            if (row.get("fresh") is not True or row["evidence_sha256"] != digest(proof)
                    or proof["fixture_sha256"] != case["fixture_sha256"]
                    or not report["started_at"] <= proof["started_at"] <= proof["ended_at"] <= report["ended_at"]
                    or row["id"].split("/", 1)[0] != report["mode"]):
                raise ValueError("Stale, mismatched or invalid scorecard proof")
            rows.append(dict(id=row["id"], result=row["result"], evidence_sha256=row["evidence_sha256"]))
    for report in replays:
        if (report.get("schema") != 1 or report.get("kind") != "production-decision-replay"
                or report.get("complete") is not True or report["identity"] != identity
                or report["inventory_sha256"] != digest(inventory)):
            raise ValueError("Incomplete or wrong-candidate production replay")
        # A generic test success cannot establish ES masks, reply ownership or durable findings.
        for event in report["events"]:
            case = expected_events[event["id"]]
            artifact = json_input(event["observation_artifact"])
            artifact_bytes = artifact.read_bytes()
            if hashlib.sha256(artifact_bytes).hexdigest() != event["observation_sha256"]:
                raise ValueError("Replay observation artifact changed")
            observation = json.loads(artifact_bytes, object_pairs_hook=no_duplicates)
            if (observation["identity"] != identity or observation["fixture_sha256"] != case["fixture_sha256"]
                    or observation["producer_sha256"] != case["producer_sha256"]
                    or observation["id"] != event["id"] or observation["complete"] is not True):
                raise ValueError("Replay observation provenance mismatch")
            if any(event[key] != observation[key] for key in DECISIONS):
                raise ValueError("Replay receipt differs from observed production decision")
            events.append({key: event[key] for key in ("id",) + DECISIONS})
    if set(unique(rows, "id")) != set(expected_rows) or set(unique(events, "id")) != set(expected_events):
        raise ValueError("Missing, duplicate or unexpected protection cases")
    return dict(scorecard=dict(identity=identity, complete=True, rows=rows),
                replay=dict(identity=identity, complete=True, events=events),
                inventory_sha256=digest(inventory),
                source_report_sha256s=dict(scorecards=[digest(r) for r in scorecards],
                                          replays=[digest(r) for r in replays]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--identity", required=True, type=Path)
    parser.add_argument("--settings-except-mode-sha256", required=True)
    parser.add_argument("--inventory", required=True, type=Path)
    parser.add_argument("--scorecard", action="append", required=True, type=Path)
    parser.add_argument("--replay", action="append", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    report = adapt(load(args.identity), args.settings_except_mode_sha256, load(args.inventory),
                   [load(p) for p in args.scorecard], [load(p) for p in args.replay])
    write_new(args.output, report)


if __name__ == "__main__":
    main()
