"""Passive ambient-load evidence to distinguish idle windows from backup/build activity."""
import json
from pathlib import Path
import re
import subprocess
import time
from shared_clock import monotonic as shared_monotonic

CLOUD_NAMES = {"bird", "cloudd", "fileproviderd", "backupd", "bzfilelist", "bztransmit",
               "Google Drive", "GoogleDriveFS", "Dropbox", "photoanalysisd", "photolibraryd"}
BUILD_NAMES = {"xcodebuild", "clang", "swift-frontend", "swift-driver", "ninja", "cmake", "make", "gmake"}


def process_load(text):
    cloud = 0.0
    builds = 0.0
    for line in text.splitlines()[:10000]:
        parts = line.rsplit(None, 1)
        if len(parts) != 2:
            continue
        name = Path(parts[0].strip()).name
        if name not in CLOUD_NAMES and name not in BUILD_NAMES:
            continue
        cpu = float(parts[1])
        if not 0 <= cpu <= 100000:
            raise ValueError("Invalid passive process CPU value")
        if name in CLOUD_NAMES:
            cloud += cpu
        else:
            builds += cpu
    return dict(cloud_cpu_percent=cloud, build_cpu_percent=builds)


def observe(stop, destination):
    with destination.open("x") as stream:
        while not stop.is_set():
            row = dict(time=time.time(), monotonic=shared_monotonic(), complete=False)
            try:
                output = subprocess.check_output(["/bin/ps", "-axo", "comm=,%cpu="],
                                                 text=True, timeout=2)
                row.update(process_load(output))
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
            stop.wait(10)
