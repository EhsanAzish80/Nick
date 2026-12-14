#!/usr/bin/env python3
"""Short creation-only attribution diagnostic; never substitutes reference evidence."""
import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

EXPECTED_BUILD = "5142"
PYTHON = "/usr/bin/python3"
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from paths import permitted_path
from shared_clock import monotonic
from context import require_quiet_context


class Stage:
    def __init__(self):
        self.count = 0
        self.total = 0.0
        self.maximum = 0.0
        self.over_10ms = 0
        self.over_100ms = 0

    def add(self, seconds):
        if seconds < 0:
            raise ValueError("Clock moved backwards")
        self.count += 1
        self.total += seconds
        self.maximum = max(self.maximum, seconds)
        self.over_10ms += seconds > .01
        self.over_100ms += seconds > .1

    def result(self):
        return dict(count=self.count, total_seconds=self.total,
                    maximum_seconds=self.maximum, over_10ms=self.over_10ms,
                    over_100ms=self.over_100ms)


def measure(mode, root, seconds=60, rate=100):
    if mode not in ("creation-burst", "timer-control") or not 1 <= seconds <= (300 if mode == "creation-burst" else 60) or rate != 100:
        raise ValueError("Invalid bounded diagnostic")
    root = permitted_path(root, must_exist=False)
    root.mkdir(mode=0o700)  # Always fresh; no overwrite or cleanup of existing evidence.
    stages = {name: Stage() for name in ("path", "create_open", "write_close", "pacing", "oversleep")}
    operations = 0
    requested_sleep = 0.0
    zero_sleeps = 0
    intervals = []
    began = monotonic()
    cpu = time.process_time()
    interval_start, interval_count = began, 0
    interval_stages = {key: 0.0 for key in stages}
    while monotonic() - began < seconds:
        stamp = monotonic()
        target = root / ("synthetic-%06d" % operations)
        stages["path"].add(monotonic() - stamp)
        if mode == "creation-burst":
            stamp = monotonic()
            stream = target.open("xb")
            stages["create_open"].add(monotonic() - stamp)
            stamp = monotonic()
            try:
                stream.write(b"Nick synthetic reference fixture\n")
            finally:
                stream.close()
            stages["write_close"].add(monotonic() - stamp)
        operations += 1
        requested = max(0, began + operations / rate - monotonic())
        requested_sleep += requested
        zero_sleeps += requested == 0
        stamp = monotonic()
        time.sleep(requested)  # Retain the original worker's sleep(0) behavior.
        actual = monotonic() - stamp
        stages["pacing"].add(actual)
        stages["oversleep"].add(max(0, actual - requested))
        now = monotonic()
        if now - interval_start >= 5:
            intervals.append(dict(elapsed_seconds=now-began, seconds=now-interval_start,
                                  operations=operations-interval_count,
                                  stage_seconds={key: stage.total-interval_stages[key]
                                                 for key, stage in stages.items()}))
            interval_stages = {key: stage.total for key, stage in stages.items()}
            interval_start, interval_count = now, operations
    elapsed = monotonic() - began
    if operations != interval_count:
        intervals.append(dict(elapsed_seconds=elapsed, seconds=began+elapsed-interval_start,
                              operations=operations-interval_count,
                              stage_seconds={key: stage.total-interval_stages[key]
                                             for key, stage in stages.items()}))
    return dict(diagnostic_only=True, mode=mode, complete=True, operations=operations,
                elapsed_seconds=elapsed, achieved_rate=operations/elapsed,
                worker_cpu_seconds=time.process_time()-cpu,
                requested_sleep_seconds=requested_sleep, zero_sleep_calls=zero_sleeps,
                stages={key: value.result() for key, value in stages.items()},
                intervals=intervals, reference_minimum_unchanged=95)


def write(path, value):
    next_path = path.with_suffix(path.suffix + ".next")
    next_path.write_text(json.dumps(value, indent=2) + "\n")
    os.replace(next_path, path)
    path.chmod(0o640)
    if os.geteuid() == 0 and "SUDO_GID" in os.environ:
        os.chown(path, 0, int(os.environ["SUDO_GID"]))


def coordinate(output, expected):
    if expected != EXPECTED_BUILD:
        raise ValueError("This reviewed diagnostic only supports baseline 5142")
    uid, gid = int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"])
    if os.geteuid() != 0 or uid == 0:
        raise RuntimeError("Launch from your normal user's sudo in Terminal")
    output = permitted_path(output)
    capture = output / "capture"
    fixtures = output / "workloads"
    fixtures.mkdir(mode=0o700)
    os.chown(fixtures, uid, gid)
    deadline = monotonic() + 540
    sampler = worker = caffeinate = None
    receipts, boundaries = [], {}
    error = None
    summary = None
    def interrupted(signum, frame):
        raise RuntimeError("Operator interrupted diagnostic")
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)

    def check():
        if monotonic() > deadline or (output / "STOP").exists():
            raise RuntimeError("Runtime ceiling or operator stop")
        if sampler.poll() is not None:
            raise RuntimeError("Safety collector stopped; inspect capture/summary.json")

    def wait(seconds):
        end = monotonic() + seconds
        while monotonic() < end:
            check()
            time.sleep(.2)

    def drop():
        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)

    try:
        caffeinate = subprocess.Popen(["/usr/bin/caffeinate", "-i", "-w", str(os.getpid())])
        with (output / "collector-console.txt").open("x") as console:
            sampler = subprocess.Popen([PYTHON, "-IB", str(HERE / "collect.py"),
                "--execute", "--expected-build", EXPECTED_BUILD, "--seconds", "450",
                "--minimum-seconds", "300", "--output", str(capture)],
                stdout=console, stderr=subprocess.STDOUT)
        ready_end = monotonic()+65
        while not (capture / "READY").exists():
            check()
            if monotonic() > ready_end:
                raise RuntimeError("Collector preflight timed out")
            time.sleep(.2)
        began = monotonic()
        write(output / "status.json", dict(state="running", stage="baseline"))
        wait(30)
        # Only the baseline must be quiet: the synthetic worker itself is Python.
        baseline_context = [json.loads(line) for line in
                            (capture / "host-context.jsonl").read_text().splitlines()
                            if line.strip()]
        baseline_context = [row for row in baseline_context if row.get("monotonic", -1) >= began]
        if len(baseline_context) < 2:
            raise RuntimeError("Short baseline ambient evidence missing")
        require_quiet_context(baseline_context)
        write(output / "baseline-context.json", baseline_context)
        for name, mode, seconds in [("timer-control", "timer-control", 30),
                                   ("creation-300s", "creation-burst", 300)]:
            write(output / "status.json", dict(state="running", stage=name))
            start = monotonic()
            with (output / (name+".json")).open("x") as receipt:
                worker = subprocess.Popen([PYTHON, "-IB", str(Path(__file__).resolve()),
                    "--worker", "--mode", mode, "--seconds", str(seconds),
                    "--root", str(fixtures / name)], stdout=receipt,
                    stderr=subprocess.STDOUT, preexec_fn=drop, start_new_session=True)
            worker_deadline = monotonic()+seconds+15
            while worker.poll() is None:
                check()
                if monotonic() > worker_deadline:
                    raise RuntimeError("Worker exceeded bounded runtime")
                time.sleep(.2)
            if worker.returncode:
                raise RuntimeError("Worker failed: " + name)
            boundaries[name] = [start, monotonic()]
            receipts.append(json.loads((output / (name+".json")).read_text()))
        write(output / "status.json", dict(state="running", stage="recovery"))
        wait(60)
        # Keep the capture open through the minimum observation time.
        while monotonic()-began < 305:
            wait(1)
        (capture / "FINISH").touch()
        sampler.wait(timeout=20)
        summary = json.loads((capture / "summary.json").read_text())
        if not summary["complete"] or summary["stop_reason"] is not None:
            raise RuntimeError("Incomplete passive capture")
    except (Exception, KeyboardInterrupt) as exc:
        error = str(exc) or "Interrupted"
    finally:
        if worker is not None and worker.poll() is None:
            worker.terminate()
            try:
                worker.wait(timeout=5)
            except subprocess.TimeoutExpired:
                worker.kill()
                worker.wait(timeout=5)
        if sampler is not None and sampler.poll() is None:
            if capture.exists():
                (capture / "STOP").touch()
            try:
                sampler.wait(timeout=15)
            except subprocess.TimeoutExpired:
                sampler.terminate()
                try:
                    sampler.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    sampler.kill()
                    sampler.wait(timeout=5)
        if caffeinate is not None:
            caffeinate.terminate()
            caffeinate.wait(timeout=5)
    write(output / "report.json", dict(diagnostic_only=True, complete=error is None,
        error=error, phases=boundaries, workers=receipts, gate_pass=False,
        reference_evidence_replaced=False, passive_summary=summary))
    lines = ["# Short creation diagnostic", "", "Complete: " + str(error is None),
             "Error: " + str(error), "Diagnostic only; not reference acceptance.", "",
             "| Worker | Rate/s | CPU seconds | Create/open seconds | Write/close seconds | Pacing seconds | Oversleep seconds |",
             "|---|---:|---:|---:|---:|---:|---:|"]
    if summary is not None:
        lines[6:6] = ["Passive peak footprint MiB: %.2f" % (summary.get("sampled_peak_bytes", 0)/2**20),
                      "Passive end footprint MiB: %.2f" % (summary.get("end_footprint_bytes", 0)/2**20),
                      "Passive stop reason: " + str(summary.get("stop_reason")), ""]
    for r in receipts:
        s = r["stages"]
        lines.append("| %s | %.2f | %.3f | %.3f | %.3f | %.3f | %.3f |" %
            (r["mode"], r["achieved_rate"], r["worker_cpu_seconds"],
             s["create_open"]["total_seconds"], s["write_close"]["total_seconds"],
             s["pacing"]["total_seconds"], s["oversleep"]["total_seconds"]))
    (output / "REPORT.md").write_text("\n".join(lines)+"\n")
    (output / "REPORT.md").chmod(0o640)
    os.chown(output / "REPORT.md", 0, gid)
    write(output / "status.json", dict(state="complete" if error is None else "stopped", error=error,
                                       report=str(output / "REPORT.md")))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--execute", action="store_true")
    p.add_argument("--coordinate", type=Path)
    p.add_argument("--expected-build", choices=(EXPECTED_BUILD,), default=EXPECTED_BUILD)
    p.add_argument("--worker", action="store_true")
    p.add_argument("--mode", choices=("creation-burst", "timer-control"))
    p.add_argument("--root", type=Path)
    p.add_argument("--seconds", type=int, default=60)
    a = p.parse_args()
    if not a.expected_build.isascii() or not a.expected_build.isdigit():
        p.error("Expected build must be numeric")
    if a.worker:
        print(json.dumps(measure(a.mode, a.root, a.seconds)))
    elif a.coordinate:
        coordinate(a.coordinate, a.expected_build)
    elif a.execute:
        if os.geteuid() != 0 or not os.environ.get("SUDO_UID"):
            raise RuntimeError("Requires sudo in your Terminal for passive health readings")
        if not Path("/Volumes/Lacie").is_mount():
            raise RuntimeError("LaCie unavailable")
        output = Path(tempfile.mkdtemp(prefix="Nick-PR201-CreationProbe-", dir="/Volumes/Lacie/AI-Scratch/codex"))
        os.chown(output, 0, int(os.environ["SUDO_GID"]))
        output.chmod(0o750)
        write(output / "status.json", dict(state="starting"))
        with (output / "console.txt").open("x") as console:
            child = subprocess.Popen([PYTHON, "-IB", str(Path(__file__).resolve()),
                "--coordinate", str(output), "--expected-build", EXPECTED_BUILD],
                stdout=console, stderr=subprocess.STDOUT, start_new_session=True, close_fds=True)
        print("Short creation diagnostic started. PID:", child.pid)
        print("Evidence:", output)
        print("Status:", output / "status.json")
        print("About eight minutes; Terminal may close. No settings changes or profiler.")
    else:
        print("Plan: 30s quiet baseline, 30s timer control, one 300s creation run, 60s recovery; 9-minute hard ceiling.")


if __name__ == "__main__":
    main()
