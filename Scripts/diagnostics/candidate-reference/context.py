"""Passive ambient-load evidence; process names only, never command arguments."""
import json
import math
import os
from pathlib import Path
import re
import subprocess
import threading
import time
from shared_clock import monotonic as shared_monotonic

SCHEMA = 3
CLOUD_NAMES = {"bird", "cloudd", "fileproviderd", "backupd", "bzfilelist", "bztransmit",
               "Google Drive", "GoogleDriveFS", "Dropbox", "photoanalysisd", "photolibraryd"}
BUILD_NAMES = {"xcodebuild", "clang", "swift-frontend", "swift-driver", "ninja", "cmake", "make", "gmake"}
DEVELOPMENT_NAMES = {"Python", "python", "python3", "node", "bun", "deno", "codex", "Codex",
                     "claude", "cargo", "rustc", "java", "javac", "gradle", "dotnet", "go",
                     "gcc", "cc1", "npm", "pnpm", "yarn"}
VM_NAMES = {"VirtualMachine", "com.apple.Virtualization.VirtualMachine", "vmware-vmx",
            "prl_vm_app", "VBoxHeadless", "VirtualBoxVM", "vfkit", "vftool",
            "container-runtime-linux"}
DEVELOPMENT_UI_NAMES = {"Xcode"}


def process_load(text, observer_pid=None):
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines or len(lines) > 10000:
        raise ValueError("Empty or oversized process inventory")
    processes = {}
    for line in lines:
        parts = line.split(None, 3)
        if len(parts) != 4:
            raise ValueError("Malformed process inventory")
        pid, parent = int(parts[0]), int(parts[1])
        cpu = float(parts[2])
        command = parts[3]
        if pid < 0 or parent < 0 or pid in processes or not math.isfinite(cpu) or not 0 <= cpu <= 100000:
            raise ValueError("Invalid process identity or CPU value")
        processes[pid] = (parent, Path(command.strip()).name, cpu)

    # Exclude this observer and its ancestors (collector/campaign/overnight),
    # never siblings, all Python processes, or the whole launchd subtree.
    excluded = set()
    if observer_pid is not None:
        if observer_pid not in processes:
            raise ValueError("Observer missing from process inventory")
        current = observer_pid
        while current > 1 and current in processes:
            if current in excluded:
                raise ValueError("Cyclic process ancestry")
            excluded.add(current)
            current = processes[current][0]

    result = dict(process_context_schema=SCHEMA, cloud_cpu_percent=0.0, build_cpu_percent=0.0,
                  development_cpu_percent=0.0, vm_cpu_percent=0.0, vm_process_count=0,
                  development_ui_process_count=0)
    vm_names, development_names = set(), set()
    for pid, (_, name, cpu) in processes.items():
        if pid in excluded:
            continue
        if name in CLOUD_NAMES:
            result["cloud_cpu_percent"] += cpu
        elif name in BUILD_NAMES:
            result["build_cpu_percent"] += cpu
        elif name in DEVELOPMENT_NAMES or name.startswith("codex-"):
            result["development_cpu_percent"] += cpu
            development_names.add(name if name in DEVELOPMENT_NAMES else "codex-*")
        if name in VM_NAMES or name.startswith("qemu-system-"):
            result["vm_cpu_percent"] += cpu
            result["vm_process_count"] += 1
            vm_names.add(name if name in VM_NAMES else "qemu-system-*")
        if name in DEVELOPMENT_UI_NAMES:
            result["development_ui_process_count"] += 1
    result.update(vm_process_names=sorted(vm_names), development_process_names=sorted(development_names))
    return result


def require_quiet_context(rows):
    if not rows:
        raise ValueError("Quiet-idle ambient observations missing")
    previous = None
    for row in rows:
        tick = row.get("monotonic")
        if type(tick) not in (int, float) or not math.isfinite(tick) or tick < 0:
            raise ValueError("Invalid ambient observation clock")
        if previous is not None and not 0 < tick - previous <= 25:
            raise ValueError("Quiet-idle ambient observation gap or clock reset")
        previous = tick
        if row.get("complete") is not True or type(row.get("process_context_schema")) is not int or row["process_context_schema"] != SCHEMA:
            raise ValueError("Quiet-idle ambient evidence missing VM/development coverage")
        for key in ("cloud_cpu_percent", "build_cpu_percent", "development_cpu_percent", "vm_cpu_percent"):
            value = row.get(key)
            if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= 1000000:
                raise ValueError("Invalid quiet-idle ambient metric: " + key)
        for key in ("vm_process_count", "development_ui_process_count"):
            if type(row.get(key)) is not int or row[key] < 0:
                raise ValueError("Invalid quiet-idle process count: " + key)
        if type(row.get("backup_running")) is not bool:
            raise ValueError("Unknown quiet-idle backup state")
        if row["vm_process_count"] or row["development_ui_process_count"]:
            raise ValueError("Quiet-idle contained a VM runtime or Xcode")
        if (row["backup_running"] or row["build_cpu_percent"] > 1
                or row["cloud_cpu_percent"] > 5 or row["development_cpu_percent"] > 1
                or row["vm_cpu_percent"] > 0):
            raise ValueError("Quiet-idle contained backup, build, cloud or development activity")


class QuietContextGuard:
    """Latch the first contaminated/unavailable sample; never quietly recover it."""
    def __init__(self, now):
        self._lock = threading.Lock()
        self._last = now
        self._seen = False
        self._error = None

    def observe(self, row):
        try:
            require_quiet_context([row])
            error = None
        except ValueError as exc:
            error = str(exc)
        with self._lock:
            tick = row.get("monotonic")
            if type(tick) in (int, float) and math.isfinite(tick):
                self._last = tick
            self._seen = True
            if self._error is None:
                self._error = error

    def check(self, now):
        with self._lock:
            if self._error:
                raise RuntimeError(self._error)
            if now - self._last > (25 if self._seen else 15):
                raise RuntimeError("Quiet-idle ambient observer stopped publishing")


def observe(stop, destination, on_row=None):
    with destination.open("x") as stream:
        while not stop.is_set():
            row = dict(time=time.time(), monotonic=shared_monotonic(), complete=False,
                       process_context_schema=SCHEMA)
            try:
                # macOS truncates comm to 16 columns when another field follows it,
                # even with -ww. Keep comm last; never request command arguments.
                output = subprocess.check_output(["/bin/ps", "-ww", "-axo", "pid=,ppid=,%cpu=,comm="],
                                                 text=True, timeout=2)
                row.update(process_load(output, observer_pid=os.getpid()))
                backup = subprocess.check_output(["/usr/bin/tmutil", "status"],
                                                 text=True, stderr=subprocess.PIPE, timeout=2)
                match = re.search(r"Running\s*=\s*([01])\s*;", backup)
                if not match:
                    raise ValueError("Unknown Time Machine state")
                row.update(backup_running=match[1] == "1", complete=True)
            except (subprocess.SubprocessError, OSError, ValueError) as error:
                row["unavailable"] = type(error).__name__
            stream.write(json.dumps(row) + "\n")
            stream.flush()
            if on_row is not None:
                on_row(row)
            stop.wait(10)
