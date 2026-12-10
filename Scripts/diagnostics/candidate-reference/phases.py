"""Split a continuous capture into overlapping, fully bracketed phase observations."""
import json
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from collect import summarize
from distributions import health_interval
from health import expand_sample
from paths import permitted_path


def bracket(rows, start, end, clock, require_end=True):
    if not rows or not start < end:
        raise ValueError("Invalid phase window")
    before = [i for i, row in enumerate(rows) if clock(row) <= start]
    after = [i for i, row in enumerate(rows) if clock(row) >= end]
    if not before or (require_end and not after):
        raise ValueError("Capture does not bracket the complete phase")
    first = before[-1]
    last = after[0] if after else len(rows) - 1
    if last <= first:
        raise ValueError("Insufficient phase observations")
    return rows[first:last + 1]


def split(run, boundaries):
    capture = permitted_path(run / "capture")
    base = json.loads((capture / "summary.json").read_text())
    if not base["complete"] or base["stop_reason"] is not None:
        raise ValueError("Incomplete continuous capture")
    records = [json.loads(line) for line in (capture / "samples.jsonl").read_text().splitlines()]
    endpoint = [r for r in records if r["kind"] == "rusage"]
    network = [r for r in records if r["kind"] == "network-rusage"]
    health_rows = [r for r in records if r["kind"] == "health"]
    context = [json.loads(line) for line in (capture / "host-context.jsonl").read_text().splitlines()]
    group = int(os.environ["SUDO_GID"])
    # Kernel CPU ticks require the exact timebase used by the continuous sampler.
    factor = base["nanoseconds_per_cpu_tick"]
    for phase, (start, end) in boundaries.items():
        directory = permitted_path(run / phase, must_exist=False)
        directory.mkdir(mode=0o750)
        os.chown(directory, 0, group)
        directory.chmod(0o750)
        selected = bracket(endpoint, start, end, lambda row: row["monotonic"])
        selected_network = bracket(network, start, end, lambda row: row["monotonic"])
        selected_health = bracket(health_rows, start, end, lambda row: row["monotonic"],
                                  require_end=phase == "measurement")
        observations = [r for r in context if start <= r["monotonic"] <= end]
        if not observations:
            raise ValueError("Ambient-load observations missing")
        summary = dict(base)
        summary.update(summarize(selected, factor))
        summary["network_filter"] = summarize(selected_network, factor)
        expanded = [expand_sample(row) for row in selected_health]
        summary["timing_metrics"] = health_interval(expanded[0], expanded[-1])
        summary["unavailable_gate_metrics"] = []
        summary["phase_start_monotonic"] = start
        summary["phase_end_monotonic"] = end
        summary["observed_start_monotonic"] = selected[0]["monotonic"]
        summary["observed_end_monotonic"] = selected[-1]["monotonic"]
        with (directory / "samples.jsonl").open("x") as stream:
            for row in sorted(selected + selected_network + selected_health,
                              key=lambda row: row["monotonic"]):
                stream.write(json.dumps(row) + "\n")
        (directory / "host-context.jsonl").write_text(
            "".join(json.dumps(row) + "\n" for row in observations))
        path = directory / "summary.json"
        path.write_text(json.dumps(summary, indent=2) + "\n")
        os.chown(path, 0, group)
        path.chmod(0o640)
