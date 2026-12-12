#!/usr/bin/env python3
"""Bounded passive candidate sampling. Does not launch workloads or attach a profiler."""
import argparse
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import time
import threading

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from shared_clock import monotonic as shared_monotonic
from distributions import health_interval
from identity import runtime_rules_hash
from health import decode as decode_health
from context import observe, QuietContextGuard
REPRO = HERE.parent / "backup-repro"
sys.path.insert(0, str(REPRO))
spec = importlib.util.spec_from_file_location("backup_sensor", REPRO / "repro.py")
sensor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sensor)
HEALTH = sensor.HEALTH
SETTINGS = sensor.SETTINGS


def reports():
    result = {}
    for folder in (Path("/Library/Logs/DiagnosticReports"),
                   Path("/Library/Logs/DiagnosticReports/Retired")):
        for path in folder.glob("*NickExtension*.ips"):
            stat = path.stat()
            result[str(path)] = dict(size=stat.st_size, mtime_ns=stat.st_mtime_ns)
    return result


def counter_delta(before, after, key):
    if type(before[key]) is not int or type(after[key]) is not int or after[key] < before[key]:
        raise ValueError("Counter reset or invalid counter: " + key)
    return after[key] - before[key]


class ResourceAccumulator:
    """Retain scalar endpoints and peaks, independently of capture duration."""
    def __init__(self):
        self.first = None
        self.last = None
        self.count = 0
        self.sampled_peak = 0
        self.lifetime_peak = 0
        self.interval_peak = 0

    def add(self, row):
        if self.last is not None:
            if ((row["pid"], row["proc_start_abstime"]) !=
                    (self.first["pid"], self.first["proc_start_abstime"])):
                raise ValueError("Process changed")
            interval = row["monotonic"] - self.last["monotonic"]
            if not 0 < interval <= 5:
                raise ValueError("Invalid sample interval or gap")
            for key in ("user_time", "system_time", "diskio_byteswritten"):
                counter_delta(self.last, row, key)
        else:
            self.first = dict(row)
        self.last = dict(row)
        self.count += 1
        self.sampled_peak = max(self.sampled_peak, row["phys_footprint"])
        self.lifetime_peak = max(self.lifetime_peak, row["lifetime_max_phys_footprint"])
        self.interval_peak = max(self.interval_peak, row.get("interval_max_phys_footprint", 0))

    def summary(self, factor):
        if self.count < 2:
            raise ValueError("Need at least two samples")
        first, last = self.first, self.last
        elapsed = last["monotonic"] - first["monotonic"]
        cpu = counter_delta(first, last, "user_time") + counter_delta(first, last, "system_time")
        writes = counter_delta(first, last, "diskio_byteswritten")
        return dict(elapsed_seconds=elapsed, cpu_percent=100 * cpu * factor / 1e9 / elapsed,
                    bytes_written=writes, writes_per_minute=writes * 60 / elapsed,
                    peak_footprint_bytes=self.lifetime_peak,
                    initial_lifetime_peak_bytes=first["lifetime_max_phys_footprint"],
                    sampled_peak_bytes=self.sampled_peak, interval_peak_bytes=self.interval_peak,
                    end_footprint_bytes=last["phys_footprint"],
                    process_identity=dict(pid=first["pid"], start=first["proc_start_abstime"]),
                    unavailable_gate_metrics=["callback_lag_p99_ms"], gate_ready=False)


def summarize(samples, factor):
    accumulator = ResourceAccumulator()
    for row in samples:
        accumulator.add(row)
    return accumulator.summary(factor)


def require_ready_health(health):
    if not all(health.get(key) is True for key in
               ("active", "fullDiskAccessReady", "yaraRulesReady", "emailScannerReady")):
        raise RuntimeError("Protection readiness is incomplete")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expected-build", required=True)
    parser.add_argument("--seconds", required=True, type=int)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--require-quiet-context", action="store_true")
    parser.add_argument("--minimum-seconds", type=int)
    args = parser.parse_args()
    if not 2 <= args.seconds <= 86460:
        parser.error("Duration must be between 2 and 86460 seconds")
    if args.minimum_seconds is not None and not 2 <= args.minimum_seconds <= args.seconds:
        parser.error("Minimum duration must fit inside the hard runtime ceiling")
    if not args.execute:
        print(json.dumps(dict(action="plan", build=args.expected_build, seconds=args.seconds,
                              output=str(args.output), passive=True)))
        return
    if os.geteuid() != 0:
        raise RuntimeError("Protected health data requires sudo in Terminal")
    if not Path("/Volumes/Lacie").is_mount():
        raise RuntimeError("LaCie is not mounted")
    output = args.output.resolve()
    if not output.is_relative_to(Path("/Volumes/Lacie/AI-Scratch/codex")):
        raise RuntimeError("Output must be in LaCie scratch storage")
    if output.exists():
        raise RuntimeError("Output already exists")
    if min(shutil.disk_usage("/").free, shutil.disk_usage(output.parent).free) < 50 * sensor.GIB:
        raise RuntimeError("50 GiB disk floor")
    os.umask(0o077)
    output.mkdir()
    evidence_group = int(os.environ.get("SUDO_GID", str(os.getgid())))
    os.chown(output, 0, evidence_group)
    output.chmod(0o750)
    samples = ResourceAccumulator()
    health_samples = []
    network_samples = ResourceAccumulator()
    reason = None
    initial_reports = reports()
    settings = hashlib.sha256(SETTINGS.read_bytes()).hexdigest()
    health = decode_health(HEALTH.read_bytes())
    runtime_rules = runtime_rules_hash()
    provenance = {key: health.get(key) for key in ("threatBundleVersion", "threatBundleSource", "signatureCatalogDate")}
    error_counters = {key: health[key] for key in
                      ("authResponseErrorCount", "lateAuthResponseAttemptCount")}
    require_ready_health(health)
    pid = health["processID"]
    with Path("/Applications/Nick.app/Contents/Info.plist").open("rb") as stream:
        if str(plistlib.load(stream)["CFBundleVersion"]) != args.expected_build:
            raise RuntimeError("Installed app build mismatch")
    extensions = subprocess.check_output(["/usr/bin/systemextensionsctl", "list"], text=True, timeout=10)
    for identifier in ("NickExtension", "NickNetFilter"):
        lines = [line for line in extensions.splitlines()
                 if "com.ehsanazish.nick." + identifier + " " in line.replace("\t", " ")
                 and "[activated enabled]" in line]
        if len(lines) != 1 or "/" + args.expected_build + ")" not in lines[0]:
            raise RuntimeError("Active extension build mismatch: " + identifier)
    (output / "extensions.txt").write_text(extensions)
    process_rows = subprocess.check_output(
        ["/bin/ps", "-axo", "pid=,comm="], text=True, timeout=10).splitlines()
    network_matches = [line.strip().split(None, 1) for line in process_rows
                       if line.strip().endswith("/com.ehsanazish.nick.NickNetFilter")]
    if len(network_matches) != 1:
        raise RuntimeError("Cannot identify one Network Filter process")
    network_pid = int(network_matches[0][0])
    if not network_matches[0][1].startswith("/Library/SystemExtensions/"):
        raise RuntimeError("Network Filter has an unexpected installed path")
    lib = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
    lib.proc_pid_rusage.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
    timebase = sensor.Timebase()
    if ctypes.CDLL("/usr/lib/libSystem.B.dylib").mach_timebase_info(ctypes.byref(timebase)) or not timebase.denom:
        raise RuntimeError("Invalid kernel timebase")
    factor = timebase.numer / timebase.denom
    # Begin from a fresh publication so the cumulative timing interval starts
    # after preflight rather than including earlier unrelated activity.
    publication_before = health["updatedAt"]
    for _ in range(180):
        time.sleep(.25)
        health = decode_health(HEALTH.read_bytes())
        if health.get("processID") != pid or health.get("version") != args.expected_build:
            raise RuntimeError("Extension changed during publication alignment")
        if health["updatedAt"] > publication_before:
            break
    else:
        raise RuntimeError("No fresh health publication within 180 polling attempts")
    started = shared_monotonic()
    initial_swap = None
    minimum_free = min(shutil.disk_usage("/").free, shutil.disk_usage(output).free)
    peak_swap_growth = 0
    context_stop = threading.Event()
    quiet_guard = QuietContextGuard(started) if args.require_quiet_context else None
    context_thread = threading.Thread(target=observe,
        args=(context_stop, output / "host-context.jsonl", quiet_guard.observe if quiet_guard else None), daemon=True)
    context_thread.start()
    print("Passive evidence:", output, flush=True)
    try:
        with (output / "samples.jsonl").open("x") as raw:
            while True:
                tick = shared_monotonic()
                if quiet_guard is not None and samples.count >= 2:
                    quiet_guard.check(tick)
                usage = sensor.Usage()
                if lib.proc_pid_rusage(pid, 4, ctypes.byref(usage)):
                    raise RuntimeError("Process exited or passive rusage failed")
                network_usage = sensor.Usage()
                if lib.proc_pid_rusage(network_pid, 4, ctypes.byref(network_usage)):
                    raise RuntimeError("Network Filter exited or passive rusage failed")
                if network_samples.count and network_usage.proc_start_abstime != network_samples.first["proc_start_abstime"]:
                    raise RuntimeError("Network Filter process changed")
                if network_usage.phys_footprint >= sensor.GIB:
                    raise RuntimeError("Network Filter footprint ceiling")
                network_row = dict(time=time.time(), monotonic=tick, pid=network_pid,
                                   **{key: getattr(network_usage, key) for key in (
                                       "user_time", "system_time", "phys_footprint",
                                       "lifetime_max_phys_footprint", "interval_max_phys_footprint",
                                       "diskio_bytesread", "diskio_byteswritten", "proc_start_abstime",
                                       "resident_size", "pageins")})
                network_samples.add(network_row)
                raw.write(json.dumps(dict(kind="network-rusage", **network_row)) + "\n")
                health = decode_health(HEALTH.read_bytes())
                require_ready_health(health)
                health["kernelProcessStart"] = usage.proc_start_abstime
                if any(health.get(key) != value for key, value in error_counters.items()):
                    raise RuntimeError("AUTH response error or late-attempt counter changed")
                row = dict(time=time.time(), monotonic=tick, pid=pid,
                           **{key: getattr(usage, key) for key in (
                                       "user_time", "system_time", "phys_footprint",
                                       "lifetime_max_phys_footprint", "interval_max_phys_footprint",
                                       "diskio_bytesread", "diskio_byteswritten", "proc_start_abstime",
                                       "resident_size", "pageins")})
                problem = sensor.gate(dict(row, health=health), pid, args.expected_build,
                                      sensor.GIB, shutil.disk_usage(output).free, time.time())
                if problem or health.get("active") is not True:
                    raise RuntimeError(problem or "Extension inactive")
                if samples.count and usage.proc_start_abstime != samples.first["proc_start_abstime"]:
                    raise RuntimeError("Extension process changed")
                if samples.count and tick - samples.last["monotonic"] > 5:
                    raise RuntimeError("Sampling gap")
                if hashlib.sha256(SETTINGS.read_bytes()).hexdigest() != settings:
                    raise RuntimeError("Settings changed")
                if samples.count % 10 == 0:
                    if runtime_rules_hash() != runtime_rules:
                        raise RuntimeError("Runtime signature database changed")
                    if {key: health.get(key) for key in provenance} != provenance:
                        raise RuntimeError("Threat intelligence provenance changed")
                    swap = sensor.swap_used_bytes(subprocess.check_output(
                        ["/usr/sbin/sysctl", "-n", "vm.swapusage"], text=True, timeout=5))
                    if initial_swap is None:
                        initial_swap = swap
                    peak_swap_growth = max(peak_swap_growth, swap - initial_swap)
                    minimum_free = min(minimum_free, shutil.disk_usage("/").free, shutil.disk_usage(output).free)
                    if swap - initial_swap >= sensor.GIB:
                        raise RuntimeError("Swap grew by 1 GiB")
                    vm = subprocess.check_output(["/usr/bin/vm_stat"], text=True, timeout=5)
                    if sensor.available_bytes(vm) < 512 * 1024**2:
                        raise RuntimeError("Available memory below 512 MiB")
                    if shutil.disk_usage("/").free < 50 * sensor.GIB:
                        raise RuntimeError("Internal disk floor")
                    if reports() != initial_reports:
                        raise RuntimeError("New or changed termination report")
                    # Preserve full original health; bounded slow histories are not percentile samples.
                    if not health_samples or health["updatedAt"] != health_samples[-1]["updatedAt"]:
                        if len(health_samples) < 2:
                            health_samples.append(health)
                        else:
                            health_samples[-1] = health
                        raw.write(json.dumps(dict(kind="health", time=row["time"], monotonic=tick, health=health)) + "\n")
                raw.write(json.dumps(dict(kind="rusage", **row)) + "\n")
                raw.flush()
                samples.add(row)
                if samples.count == 1:
                    started = tick
                    ready = output / "READY.next"
                    ready.write_text(str(tick))
                    ready.replace(output / "READY")
                if raw.tell() > 512 * 1024**2:
                    raise RuntimeError("Evidence byte limit")
                if (output / "STOP").exists():
                    raise RuntimeError("Operator stop")
                if (output / "FINISH").exists():
                    if args.minimum_seconds is None or tick - started < args.minimum_seconds:
                        raise RuntimeError("Controller finished before the minimum observation window")
                    break
                if tick - started >= args.seconds:
                    if args.minimum_seconds is not None:
                        raise RuntimeError("Controller did not finish before the runtime ceiling")
                    break
                time.sleep(max(0, 1 - (shared_monotonic() - tick)))
    except (Exception, KeyboardInterrupt) as error:
        reason = str(error) or "Interrupted"
    context_stop.set()
    context_thread.join(timeout=5)
    summary = dict(nanoseconds_per_cpu_tick=factor, minimum_disk_free_bytes=minimum_free, swap_growth_bytes=peak_swap_growth, complete=reason is None, stop_reason=reason, expected_build=args.expected_build,
                   settings_sha256=settings, reports_before=initial_reports, reports_after=reports())
    if samples.count >= 2:
        try:
            summary.update(samples.summary(factor))
            summary["network_filter"] = network_samples.summary(factor)
            try:
                summary["timing_metrics"] = health_interval(health_samples[0], health_samples[-1])
                summary["unavailable_gate_metrics"] = []
            except (KeyError, IndexError, ValueError) as error:
                summary["timing_unavailable_reason"] = str(error)
        except ValueError as error:
            summary.update(complete=False, stop_reason=str(error))
    summary_path = output / "summary.json"
    summary_path.write_text(json.dumps(summary, indent=2) + "\n")
    os.chown(summary_path, 0, evidence_group)
    summary_path.chmod(0o640)
    print(json.dumps(summary, indent=2))
    return 0 if summary["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
