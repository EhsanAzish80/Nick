#!/usr/bin/env python3
"""Plan or run five matched reference repetitions with continuous passive captures."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from shared_clock import monotonic as shared_monotonic
from identity import verify
from paths import permitted_path, json_input
from phases import split

SCHEDULE = {
    "quiet-idle": (60, 600, 60),
    "background": (60, 600, 60),
    "credential-opens": (60, 300, 60),
    "creation-burst": (60, 300, 60),
    "volume-scan": (60, 300, 240),
}


def sha(path):
    return hashlib.sha256(permitted_path(path).read_bytes()).hexdigest()


def plan():
    return [dict(repetition=i, workload=name, warmup_seconds=warmup,
                 measurement_seconds=measure, recovery_seconds=recovery)
            for i in range(1, 6) for name, (warmup, measure, recovery) in SCHEDULE.items()]


def workload_command(name, work, kit, manifest, seconds):
    if name == "quiet-idle":
        return None
    if name in ("background", "creation-burst"):
        return ["/usr/bin/python3", "-IB", str(HERE / "workload.py"), "--mode", name,
                "--root", str(work), "--seconds", str(seconds),
                "--rate", "1" if name == "background" else "100"]
    command = ["/usr/bin/python3", "-IB", str(HERE / "adapter.py"), "--mode", name,
               "--root", str(work), "--seconds", str(seconds)]
    if name == "volume-scan":
        image = permitted_path(manifest["synthetic_image"])
        marker = json_input(manifest["synthetic_image_manifest"])
        marker_sha = manifest["image_manifest_sha256"]
        if not isinstance(marker_sha, str) or not re.fullmatch(r"[a-f0-9]{64}", marker_sha):
            raise RuntimeError("Invalid synthetic manifest digest")
        command += ["--image", str(image), "--image-manifest", str(marker),
                    "--manifest-sha256", marker_sha]
    elif name != "credential-opens":
        raise RuntimeError("Unknown workload")
    return command


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--smoke", action="store_true", help="Three-minute idle handshake check; never reference evidence")
    args = parser.parse_args()
    schedule = [dict(repetition=1, workload="quiet-idle", warmup_seconds=60,
                     measurement_seconds=60, recovery_seconds=60)] if args.smoke else plan()
    if not args.execute:
        print(json.dumps(dict(runs=schedule, total_seconds=180 if args.smoke else 14400,
                              status="requires pinned diagnostic build and reviewed manifest"), indent=2))
        return
    if os.geteuid() != 0 or not args.manifest:
        parser.error("Execution requires sudo in Terminal and a reviewed manifest")
    args.manifest = json_input(args.manifest)
    manifest_bytes = args.manifest.read_bytes()
    manifest = json.loads(manifest_bytes)
    expected = manifest["expected_build"]
    if not isinstance(expected, str) or not re.fullmatch(r"[1-9][0-9]{0,8}", expected):
        raise RuntimeError("Invalid expected build")
    if sha(Path(manifest["installer"])) != manifest["installer_sha256"]:
        raise RuntimeError("Pinned installer changed")
    for artifact in manifest["code_artifacts"]:
        if sha(Path(artifact["path"])) != artifact["sha256"]:
            raise RuntimeError("Campaign code changed since preparation")
    if subprocess.run(["/usr/bin/pgrep", "-x", "Xcode"], stdout=subprocess.DEVNULL).returncode == 0:
        raise RuntimeError("Close Xcode before reference measurement")
    output = permitted_path(manifest["output"], must_exist=False)
    if output.exists() or not output.is_relative_to(Path("/Volumes/Lacie/AI-Scratch/codex")):
        raise RuntimeError("Use a fresh campaign directory on LaCie")
    if set(manifest["workload_adapters"]) != set(SCHEDULE):
        raise RuntimeError("All five workload adapters are required")
    for adapter in manifest["workload_adapters"].values():
        for artifact in adapter["artifacts"]:
            if sha(Path(artifact["path"])) != artifact["sha256"]:
                raise RuntimeError("Workload artifact changed")
    installed_identity = verify(manifest)
    uid, gid = int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"])
    os.umask(0o077)
    output.mkdir(mode=0o750)
    os.chown(output, 0, gid)
    output.chmod(0o750)
    (output / "manifest.json").write_bytes(manifest_bytes)
    (output / "identity.json").write_text(json.dumps(installed_identity, indent=2))
    worker_root = output / "workloads"
    worker_root.mkdir(mode=0o700)
    os.chown(worker_root, uid, gid)
    receipts = []
    process_identity = None

    def drop_privileges():
        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)

    print("Reference campaign:", output, flush=True)
    for item in schedule:
        run = output / ("%02d-%s" % (item["repetition"], item["workload"]))
        run.mkdir(mode=0o750)
        os.chown(run, 0, gid)
        run.chmod(0o750)
        duration = sum(item[key] for key in ("warmup_seconds", "measurement_seconds", "recovery_seconds"))
        capture = run / "capture"
        sampler = None
        worker = None
        print("Starting", run.name, flush=True)
        with (run / "console.txt").open("x") as console, (run / "workload.json").open("x") as worker_log:
            try:
                capture_command = [sys.executable, "-IB", str(HERE / "collect.py"),
                    "--execute", "--expected-build", expected, "--seconds", str(duration + 60),
                    "--minimum-seconds", str(duration), "--output", str(capture)]
                if item["workload"] == "quiet-idle":
                    capture_command.append("--require-quiet-context")
                sampler = subprocess.Popen(capture_command, stdout=console, stderr=subprocess.STDOUT)
                def check():
                    if (output / "STOP").exists():
                        raise RuntimeError("Operator stop")
                    if sampler.poll() is not None:
                        raise RuntimeError("Passive sampler stopped before phase completion")

                ready_deadline = shared_monotonic() + 65
                while not (capture / "READY").exists():
                    check()
                    if shared_monotonic() >= ready_deadline:
                        raise RuntimeError("Sampler did not become ready")
                    time.sleep(.1)
                beginning = float((capture / "READY").read_text())

                def wait_until(deadline):
                    while shared_monotonic() < deadline:
                        check()
                        time.sleep(.1)

                wait_until(beginning + item["warmup_seconds"])
                measurement_start = shared_monotonic()
                command = workload_command(item["workload"], worker_root / run.name,
                                           args.manifest.parent, manifest, item["measurement_seconds"])
                if command:
                    worker = subprocess.Popen(command, stdout=worker_log, stderr=subprocess.STDOUT,
                                              preexec_fn=drop_privileges, start_new_session=True)
                    worker_deadline = measurement_start + item["measurement_seconds"] + 15
                    while worker.poll() is None:
                        check()
                        if shared_monotonic() >= worker_deadline:
                            raise RuntimeError("Workload exceeded its runtime")
                        time.sleep(.1)
                    if worker.returncode:
                        raise RuntimeError("Workload failed")
                else:
                    wait_until(measurement_start + item["measurement_seconds"])
                measurement_end = shared_monotonic()
                wait_until(measurement_end + item["recovery_seconds"])
                recovery_end = shared_monotonic()
                boundaries = dict(warmup=[beginning, measurement_start],
                                  measurement=[measurement_start, measurement_end],
                                  recovery=[measurement_end, recovery_end])
                (run / "phases.json").write_text(json.dumps(boundaries, indent=2))
                (capture / "FINISH").write_text("All planned phases completed\n")
                sampler.wait(timeout=15)
                if sampler.returncode:
                    raise RuntimeError("Continuous capture failed")
                summary = json.loads((capture / "summary.json").read_text())
                if not summary["complete"] or summary["settings_sha256"] != installed_identity["settings_sha256"]:
                    raise RuntimeError("Capture incomplete or protection settings changed")
                observed = [summary["process_identity"], summary["network_filter"]["process_identity"]]
                if process_identity is not None and observed != process_identity:
                    raise RuntimeError("Extension restarted between repetitions")
                process_identity = observed
                split(run, boundaries)
            finally:
                if worker and worker.poll() is None:
                    os.killpg(worker.pid, signal.SIGTERM)
                    try:
                        worker.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        os.killpg(worker.pid, signal.SIGKILL)
                        worker.wait()
                if sampler and sampler.poll() is None:
                    sampler.terminate()
                    sampler.wait(timeout=10)
        receipts.append(dict(item, complete=True, path=str(run)))
        progress = output / "progress.json"
        progress.write_text(json.dumps(receipts, indent=2))
        os.chown(progress, 0, gid)
        progress.chmod(0o640)
        print("Completed", run.name, flush=True)
    if verify(manifest) != installed_identity:
        raise RuntimeError("Installed identity changed")
    (output / "collection-complete.json").write_text(json.dumps(
        dict(collected=True, gate_pass=False, smoke_only=args.smoke, runs=receipts,
             note="Requires protection replay and frozen budget evaluation"), indent=2))


if __name__ == "__main__":
    main()
