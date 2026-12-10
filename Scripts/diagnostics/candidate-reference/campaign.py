#!/usr/bin/env python3
"""Plan or run five matched reference repetitions with bounded passive evidence."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import re
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from identity import verify
from paths import permitted_path, json_input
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()
    if not args.execute:
        print(json.dumps(dict(runs=plan(), total_seconds=14400,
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
        raise RuntimeError("Pinned signed installer changed")
    for artifact in manifest["code_artifacts"]:
        if sha(Path(artifact["path"])) != artifact["sha256"]:
            raise RuntimeError("Campaign code changed since preparation")
    if subprocess.run(["/usr/bin/pgrep", "-x", "Xcode"], stdout=subprocess.DEVNULL).returncode == 0:
        raise RuntimeError("Close Xcode before reference measurement")
    output = permitted_path(manifest["output"], must_exist=False)
    if output.exists() or not output.resolve().is_relative_to(Path("/Volumes/Lacie/AI-Scratch/codex")):
        raise RuntimeError("Use a fresh campaign directory on LaCie")
    # Workload commands must be frozen by digest before entering privileged collection.
    adapters = manifest["workload_adapters"]
    if set(adapters) != set(SCHEDULE):
        raise RuntimeError("All five workload adapters are required")
    for name, adapter in adapters.items():
        for artifact in adapter["artifacts"]:
            if sha(Path(artifact["path"])) != artifact["sha256"]:
                raise RuntimeError("Workload artifact changed: " + name)
    installed_identity = verify(manifest)
    os.umask(0o077)
    output.mkdir(mode=0o750)
    output.chmod(0o750)
    os.chown(output, 0, int(os.environ["SUDO_GID"]))
    (output / "manifest.json").write_bytes(manifest_bytes)
    (output / "identity.json").write_text(json.dumps(installed_identity, indent=2))
    receipts = []
    active_worker = None
    worker_root = output / "workloads"
    worker_root.mkdir(mode=0o700)
    uid = int(os.environ["SUDO_UID"])
    gid = int(os.environ["SUDO_GID"])
    os.chown(worker_root, uid, gid)
    def drop_privileges():
        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)
    process_identity = None
    def inspect_capture(path):
        nonlocal process_identity
        summary = json.loads((path / "summary.json").read_text())
        if not summary["complete"] or summary["settings_sha256"] != installed_identity["settings_sha256"]:
            raise RuntimeError("Capture incomplete or protection settings changed")
        observed = [summary["process_identity"], summary["network_filter"]["process_identity"]]
        if process_identity is not None and observed != process_identity:
            raise RuntimeError("Extension restarted between phases")
        process_identity = observed

    def capture(path, seconds):
        if (output / "STOP").exists():
            raise RuntimeError("Campaign operator stop")
        subprocess.run([sys.executable, "-IB", str(HERE / "collect.py"),
                        "--execute", "--expected-build", expected, "--seconds", str(seconds),
                        "--output", str(path)], check=True, timeout=seconds + 75)
        inspect_capture(path)
    try:
        for item in plan():
            name = item["workload"]
            run = output / ("%02d-%s" % (item["repetition"], name))
            run.mkdir(mode=0o750)
            os.chown(run, 0, gid)
            run.chmod(0o750)
            adapter = adapters[name]
            capture(run / "warmup", item["warmup_seconds"])
            # Workloads run with the invoking user's privileges.
            work = worker_root / run.name
            command = None
            if name in ("background", "creation-burst"):
                command = ["/usr/bin/python3", "-IB", str(HERE / "workload.py"), "--mode", name,
                           "--root", str(work), "--seconds", str(item["measurement_seconds"]),
                           "--rate", "1" if name == "background" else "100"]
            elif name == "credential-opens":
                command = ["/usr/bin/python3", "-IB", str(HERE / "adapter.py"), "--mode", name,
                           "--root", str(work), "--seconds", "300"]
            elif name == "volume-scan":
                image = permitted_path(manifest["synthetic_image"])
                marker = json_input(manifest["synthetic_image_manifest"])
                marker_sha = manifest["image_manifest_sha256"]
                if not isinstance(marker_sha, str) or not re.fullmatch(r"[a-f0-9]{64}", marker_sha):
                    raise RuntimeError("Invalid synthetic manifest digest")
                command = ["/usr/bin/python3", "-IB", str(HERE / "adapter.py"), "--mode", name,
                           "--root", str(work), "--seconds", "300", "--image", str(image),
                           "--image-manifest", str(marker), "--manifest-sha256", marker_sha]
            worker_log = (run / "workload.json").open("x")
            measurement_log = (run / "measurement-console.txt").open("x")
            sampler = subprocess.Popen([sys.executable, "-IB", str(HERE / "collect.py"),
                "--execute", "--expected-build", expected,
                "--seconds", str(item["measurement_seconds"]),
                "--output", str(run / "measurement")],
                stdout=measurement_log, stderr=subprocess.STDOUT)
            ready_deadline = time.monotonic() + 65
            try:
                while not (run / "measurement" / "READY").exists():
                    if sampler.poll() is not None or time.monotonic() >= ready_deadline:
                        raise RuntimeError("Measurement sampler did not become ready")
                    time.sleep(.1)
                if command:
                    active_worker = subprocess.Popen(command, stdout=worker_log,
                        stderr=subprocess.STDOUT, preexec_fn=drop_privileges,
                        start_new_session=True)
                measurement_deadline = time.monotonic() + item["measurement_seconds"] + 75
                while sampler.poll() is None:
                    if time.monotonic() >= measurement_deadline:
                        raise RuntimeError("Measurement runtime ceiling")
                    if (output / "STOP").exists():
                        (run / "measurement" / "STOP").touch()
                    if active_worker and active_worker.poll() not in (None, 0):
                        (run / "measurement" / "STOP").touch()
                    time.sleep(.25)
                if sampler.returncode:
                    raise RuntimeError("Measurement sampling failed")
                inspect_capture(run / "measurement")
                if active_worker:
                    active_worker.wait(timeout=15)
                    if active_worker.returncode:
                        raise RuntimeError("Workload failed")
                    active_worker = None
            finally:
                if sampler.poll() is None:
                    sampler.terminate()
                    sampler.wait(timeout=10)
                worker_log.close()
                measurement_log.close()
            capture(run / "recovery", item["recovery_seconds"])
            receipts.append(dict(item, complete=True, path=str(run)))
            progress = output / "progress.json"
            progress.write_text(json.dumps(receipts, indent=2))
            os.chown(progress, 0, gid)
            progress.chmod(0o640)
        if verify(manifest) != installed_identity:
            raise RuntimeError("Installed identity changed over the campaign")
        (output / "collection-complete.json").write_text(json.dumps(
            dict(collected=True, gate_pass=False, runs=receipts,
                 note="Raw collection requires fixture, timing, protection and budget validation"),
            indent=2))
    finally:
        if active_worker and active_worker.poll() is None:
            os.killpg(active_worker.pid, signal.SIGTERM)
            try:
                active_worker.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(active_worker.pid, signal.SIGKILL)
                active_worker.wait()


if __name__ == "__main__":
    main()
