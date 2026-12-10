#!/usr/bin/env python3
"""Bounded synthetic creation/background workers. Only fresh private directories."""
import argparse
import json
import os
from pathlib import Path
import time
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from paths import permitted_path


def run(mode, root, seconds, rate):
    if root.exists() or not root.parent.is_dir() or not 1 <= seconds <= 600 or not 1 <= rate <= 100:
        raise ValueError("Invalid fresh workload directory, duration or rate")
    root = permitted_path(root, must_exist=False)
    root.mkdir(mode=0o700)
    started = time.monotonic()
    operations = 0
    chunk = bytes(65536)
    while time.monotonic() - started < seconds:
        target = root / ("synthetic-%06d" % operations)
        if mode == "creation-burst":
            with target.open("xb") as stream:
                stream.write(b"Nick synthetic reference fixture\n")
        else:
            target = root / "background-chunk"
            with target.open("wb") as stream:
                stream.write(chunk)
            with target.open("rb") as stream:
                if stream.read() != chunk:
                    raise RuntimeError("Background fixture verification failed")
        operations += 1
        time.sleep(max(0, started + operations / rate - time.monotonic()))
    elapsed = time.monotonic() - started
    return dict(complete=True, mode=mode, operations=operations,
                elapsed_seconds=elapsed, achieved_rate=operations / elapsed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("creation-burst", "background"), required=True)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--seconds", type=int, required=True)
    parser.add_argument("--rate", type=int, required=True)
    args = parser.parse_args()
    print(json.dumps(run(args.mode, args.root, args.seconds, args.rate)))


if __name__ == "__main__":
    main()
