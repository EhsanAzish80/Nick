#!/usr/bin/env python3
"""One password, detached bounded reference campaign, automatic local final report."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from paths import permitted_path, json_input
from protection import load, write_new
from shared_clock import monotonic

TIMEOUT_SECONDS = 18000


def verify_kit(manifest):
    for item in manifest["code_artifacts"]:
        if hashlib.sha256(permitted_path(item["path"]).read_bytes()).hexdigest() != item["sha256"]:
            raise ValueError("Frozen overnight kit changed")
    root = permitted_path(manifest["output"], must_exist=False)
    if root.exists():
        raise ValueError("Preserve existing campaign; prepare a fresh manifest")
    return root


def supervise(command, console, stop_path, timeout):
    process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=console,
                               stderr=subprocess.STDOUT, start_new_session=True)
    try:
        return process.wait(timeout=timeout), None
    except subprocess.TimeoutExpired:
        if stop_path.parent.exists():
            stop_path.write_text("Overnight runtime ceiling\n")
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
        return process.returncode, "Overnight runtime ceiling"


def summarize(root, returncode, stop_reason, smoke, assembled):
    completion_path = root / "collection-complete.json"
    completion = load(completion_path) if completion_path.exists() else {}
    captures = []
    for path in sorted(root.glob("*/capture/summary.json")):
        value = load(path)
        captures.append(dict(run=path.parents[1].name, complete=value["complete"],
            stop_reason=value["stop_reason"], elapsed_seconds=value["elapsed_seconds"],
            cpu_percent=value["cpu_percent"], peak_footprint_bytes=value["peak_footprint_bytes"],
            sampled_peak_bytes=value["sampled_peak_bytes"], end_footprint_bytes=value["end_footprint_bytes"],
            swap_growth_bytes=value["swap_growth_bytes"], minimum_disk_free_bytes=value["minimum_disk_free_bytes"],
            new_termination_reports=value["reports_before"] != value["reports_after"],
            process_identity=value["process_identity"], network_filter=value["network_filter"]))
    complete = (returncode == 0 and stop_reason is None and completion.get("collected") is True
                and completion.get("smoke_only") is smoke
                and len(completion.get("runs", [])) == (1 if smoke else 25)
                and len(captures) == (1 if smoke else 25)
                and all(item["complete"] and item["stop_reason"] is None for item in captures))
    reasons = [item["stop_reason"] for item in captures if item["stop_reason"]]
    return dict(schema=1, collection_complete=complete, smoke_only=smoke,
        analysis_complete=bool(assembled) and complete and not smoke,
        gate_pass=False, campaign=str(root), returncode=returncode,
        stop_reason=stop_reason or (reasons[0] if reasons else None), runs=captures,
        pending=["Frozen budgets and reference acceptance", "Installed scorecard by mode",
                 "Production replay observations", "24-hour release soak",
                 "02a installed candidate comparison (current baseline does not include 02a)"])


def worker(manifest_path, report_root, smoke):
    manifest = load(manifest_path)
    root = verify_kit(manifest)
    started = time.time()
    write_new(report_root / "status.json", dict(state="running", campaign=str(root), started_at=started))
    command = [sys.executable, "-IB", str(HERE / "campaign.py"), "--manifest", str(manifest_path), "--execute"]
    if smoke:
        command.append("--smoke")
    with (report_root / "console.txt").open("a") as console:
        code, reason = supervise(command, console, root / "STOP", 600 if smoke else TIMEOUT_SECONDS)
        assembled = False
        analysis_reason = None
        if code == 0 and not smoke and reason is None:
            analysis = [sys.executable, "-IB", str(HERE / "assemble.py"), "--campaign", str(root),
                        "--identity", str(root / "identity.json"), "--output", str(report_root / "measurements.json")]
            analysis_code, analysis_error = supervise(analysis, console, root / "STOP", 120)
            assembled = analysis_code == 0 and analysis_error is None
            if not assembled:
                analysis_reason = analysis_error or "Collection completed; analysis rejected evidence (see console)"
    report = summarize(root, code, reason, smoke, assembled)
    report.update(analysis_error=analysis_reason, started_at=started, ended_at=time.time(), manifest_sha256=hashlib.sha256(manifest_path.read_bytes()).hexdigest())
    write_new(report_root / "report.json", report)
    lines = ["# Nick overnight reference report", "", "Collection complete: " + str(report["collection_complete"]),
             "Analysis complete: " + str(report["analysis_complete"]), "Gate pass: False (acceptance pending)",
             "Stop reason: " + str(report["stop_reason"]),
             "Analysis error: " + str(report["analysis_error"]), "", "Campaign: " + str(root), "",
             "## Captures", "", "| Run | CPU % of one core | Sampled peak MiB | End MiB | Complete |",
             "|---|---:|---:|---:|---|"]
    for row in report["runs"]:
        lines.append("| %s | %.2f | %.2f | %.2f | %s |" % (row["run"], row["cpu_percent"],
            row["sampled_peak_bytes"] / 1024**2, row["end_footprint_bytes"] / 1024**2, row["complete"]))
    lines += ["", "## Pending", ""] + ["- " + value for value in report["pending"]]
    (report_root / "REPORT.md").write_text("\n".join(lines) + "\n")
    inventory = [dict(path=str(p), sha256=hashlib.sha256(p.read_bytes()).hexdigest())
                 for p in sorted(report_root.iterdir()) if p.is_file() and p.name != "status.json"]
    write_new(report_root / "artifact-hashes.json", inventory)
    status = report_root / "status.json"
    status.write_text(json.dumps(dict(state="completed" if report["collection_complete"] and
        (smoke or assembled) else "stopped", report=str(report_root / "report.json")), indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--smoke", action="store_true")
    args = parser.parse_args()
    manifest_path = json_input(args.manifest)
    manifest = load(manifest_path)
    root = permitted_path(manifest["output"], must_exist=False)
    report_root = permitted_path(str(root) + "-overnight", must_exist=False)
    if not args.execute and not args.worker:
        print(json.dumps(dict(campaign=str(root), report=str(report_root / "REPORT.md"),
                              workloads=1 if args.smoke else 25, maximum_seconds=600 if args.smoke else TIMEOUT_SECONDS)))
        return
    if os.geteuid() != 0 or not os.environ.get("SUDO_UID"):
        parser.error("Run the single command with sudo in Terminal")
    if args.execute and args.worker:
        parser.error("Choose one launch mode")
    if args.worker:
        try:
            worker(manifest_path, report_root, args.smoke)
        except Exception as error:
            write_new(report_root / "failure.json", dict(complete=False, error=str(error), gate_pass=False))
            (report_root / "status.json").write_text(json.dumps(dict(state="stopped", error=str(error), gate_pass=False)) + "\n")
            raise
        return
    verify_kit(manifest)
    report_root.mkdir(mode=0o750)
    os.chown(report_root, 0, int(os.environ["SUDO_GID"]))
    report_root.chmod(0o750)
    command = ["/usr/bin/caffeinate", "-is", sys.executable, "-IB", str(HERE / "overnight.py"),
               "--manifest", str(manifest_path), "--worker"]
    if args.smoke:
        command.append("--smoke")
    with (report_root / "launcher.txt").open("x") as console:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=console,
                                   stderr=subprocess.STDOUT, start_new_session=True)
    print("Unattended Nick reference started. PID:", process.pid)
    print("Status:", report_root / "status.json")
    print("Final report:", report_root / "REPORT.md")
    print("Terminal may close. Keep Xcode/other work stopped; do not start a backup manually.")


if __name__ == "__main__":
    main()
