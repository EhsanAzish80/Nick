#!/usr/bin/env python3
"""Assemble measured repetitions. Refuse to invent missing gate metrics."""
import argparse
import hashlib
import json
from pathlib import Path
import statistics
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
from candidate_gate import IDENTITY, WORKLOADS, no_duplicates
from paths import permitted_path, json_input
from health import expand_sample


def read(path):
    return json.loads(json_input(path).read_text(), object_pairs_hook=no_duplicates)


def rusage(path):
    with path.open() as stream:
        return [json.loads(line) for line in stream if '"kind": "rusage"' in line]


def health(path):
    with path.open() as stream:
        return [expand_sample(json.loads(line)) for line in stream if '"kind": "health"' in line]


def completed_scan(snapshots, receipt, expected_files):
    old_ids = {r["id"] for r in snapshots[0]["scanWorkDiagnostics"]["usbRuns"]}
    matching = [r for r in snapshots[-1]["scanWorkDiagnostics"]["usbRuns"]
                if r["id"] not in old_ids and r["startedAt"] >= receipt["mountStartedAt"]]
    if (len(matching) != 1 or not matching[0].get("endedAt")
            or matching[0]["scanned"] != expected_files):
        raise ValueError("Volume scan completion is not proven")
    return matching[0]


def assemble(root, identity):
    if any(not isinstance(identity.get(k), str) or not identity[k] for k in IDENTITY):
        raise ValueError("Incomplete verified installed identity")
    if identity["build"] != identity["endpoint_build"] or identity["build"] != identity["network_build"]:
        raise ValueError("Installed component builds differ")
    manifest = read(root / "manifest.json")
    if identity["build"] != manifest["expected_build"]:
        raise ValueError("Evidence identity is not the planned build")
    if hashlib.sha256(permitted_path(manifest["installer"]).read_bytes()).hexdigest() != identity["installer_sha256"]:
        raise ValueError("Installer does not match verified identity")
    if manifest["source_commit"] != identity["commit"]:
        raise ValueError("Source commit does not match planned diagnostic baseline")
    repetitions = []
    observed_processes = set()
    for repetition in range(1, 6):
        rows = []
        for workload in WORKLOADS:
            run = root / ("%02d-%s" % (repetition, workload))
            summaries = {phase: read(run / phase / "summary.json")
                         for phase in ("warmup", "measurement", "recovery")}
            for summary in summaries.values():
                if (not summary["complete"] or summary["stop_reason"] is not None
                        or summary["settings_sha256"] != identity["settings_sha256"]
                        or summary["reports_before"] != summary["reports_after"]):
                    raise ValueError("Incomplete, changed settings or termination report: " + str(run))
                observed_processes.add((summary["process_identity"]["pid"],
                    summary["process_identity"]["start"], summary["network_filter"]["process_identity"]["pid"],
                    summary["network_filter"]["process_identity"]["start"]))
            context = [json.loads(line) for line in
                       (run / "measurement/host-context.jsonl").read_text().splitlines()]
            if not context or any(not item["complete"] for item in context):
                raise ValueError("Ambient-load context unavailable")
            if workload == "quiet-idle" and any(item["backup_running"]
                    or item["build_cpu_percent"] > 1 or item["cloud_cpu_percent"] > 5
                    for item in context):
                raise ValueError("Quiet-idle window contained backup, build or cloud activity")
            measured = summaries["measurement"]
            if measured["unavailable_gate_metrics"]:
                raise ValueError("Required timing metrics unavailable: " + str(run))
            before = rusage(run / "warmup/samples.jsonl")
            recovery = rusage(run / "recovery/samples.jsonl")
            late = [s["phys_footprint"] for s in recovery
                    if s["monotonic"] >= recovery[-1]["monotonic"] - 120]
            initial = statistics.median(s["phys_footprint"] for s in before[-60:])
            excess = statistics.median(late) - initial
            metrics = {key: measured[key] for key in ("cpu_percent", "peak_footprint_bytes", "writes_per_minute")}
            network = measured["network_filter"]
            metrics.update(network_cpu_percent=network["cpu_percent"],
                           network_peak_footprint_bytes=network["peak_footprint_bytes"],
                           network_writes_per_minute=network["writes_per_minute"])
            timing = measured["timing_metrics"]
            metrics.update({key: timing[key] for key in
                            ("callback_lag_p99_ms", "auth_p99_ms", "callbacks_per_second")})
            snapshots = health(run / "measurement/samples.jsonl")
            maximum = snapshots[-1].get("authResponseMaximumMilliseconds")
            if maximum is None:
                raise ValueError("AUTH maximum unavailable")
            metrics.update(auth_max_ms=maximum, recovery_excess_bytes=max(0, excess))
            if workload == "quiet-idle":
                rate = 0
            else:
                receipt = read(run / "workload.json")
                if not receipt["complete"]:
                    raise ValueError("Workload incomplete")
                rate = receipt["achieved_rate"]
                minimum = manifest["minimum_achieved_rates"].get(workload, 0)
                if rate < minimum:
                    raise ValueError("Workload did not achieve declared minimum")
            if workload == "volume-scan":
                receipt = read(run / "workload.json")
                completed_scan(snapshots, receipt, manifest["expected_volume_file_count"])
            rows.append(dict(workload=workload, identity=identity, metrics=metrics,
                complete=True, stop_reason=None, settings_unchanged=True,
                restarts=0, event_gaps=0, process_identity=measured["process_identity"],
                peak_source="kernel-lifetime", bytes_written=measured["bytes_written"],
                measured_elapsed_seconds=measured["elapsed_seconds"],
                timing_interval_seconds=timing["timing_interval_seconds"],
                raw_recovery_excess_bytes=excess, achieved_rate=rate,
                minimum_disk_free_bytes=min(s["minimum_disk_free_bytes"] for s in summaries.values()),
                swap_growth_bytes=max(s["swap_growth_bytes"] for s in summaries.values()),
                conditions=dict(fixture_sha256=manifest["fixture_sha256"],
                    warmup_seconds=60, measurement_seconds=600 if workload in ("quiet-idle", "background") else 300,
                    recovery_seconds=240 if workload == "volume-scan" else 60,
                    target_rate=manifest["minimum_achieved_rates"].get(workload, 0)),
                minimum_achieved_rate=manifest["minimum_achieved_rates"].get(workload, 0),
                source_directory=str(run),
                evidence_sha256=hashlib.sha256((run/"measurement/samples.jsonl").read_bytes()).hexdigest()))
        repetitions.append(dict(run_id="%s-%02d" % (root.name, repetition),
                                identity=identity, workloads=rows))
    if len(observed_processes) != 1:
        raise ValueError("Extension processes changed across the campaign")
    return dict(repetitions=repetitions, gate_pass=False,
                status="measured data; requires frozen policy and installed protection evidence")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--campaign", type=Path, required=True)
    p.add_argument("--identity", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    result = assemble(permitted_path(args.campaign), read(args.identity))
    args.output = permitted_path(args.output, must_exist=False)
    with args.output.open("x") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    main()
