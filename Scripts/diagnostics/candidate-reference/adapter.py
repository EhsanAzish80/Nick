#!/usr/bin/env python3
"""Synthetic credential-open or read-only volume adapter; retains its receipts."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import signal
import re
import subprocess
import time
import uuid
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from paths import permitted_path, json_input


def image_argument(value):
    image = permitted_path(value)
    argument = str(image)
    if (not image.is_dir() or image.suffix != ".sparsebundle"
            or re.fullmatch(r"/[A-Za-z0-9_./ -]+\.sparsebundle", argument) is None):
        raise ValueError("Expected a canonical synthetic sparsebundle path")
    return argument


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--mode", choices=("credential-opens", "volume-scan"), required=True)
    p.add_argument("--root", type=Path, required=True)
    p.add_argument("--seconds", type=int, required=True)
    p.add_argument("--image", type=Path)
    p.add_argument("--image-manifest", type=Path)
    p.add_argument("--manifest-sha256")
    a = p.parse_args()
    a.root = permitted_path(a.root, must_exist=False)
    if a.image:
        a.image = permitted_path(a.image)
        if a.image.suffix != ".sparsebundle" or not a.image.is_dir():
            raise RuntimeError("Expected a synthetic sparsebundle")
    if a.image_manifest:
        a.image_manifest = permitted_path(a.image_manifest)
    if not 1 <= a.seconds <= 300 or a.root.exists():
        raise RuntimeError("Invalid fresh fixture or duration")
    a.root.mkdir(mode=0o700)
    started = time.monotonic()
    if a.mode == "credential-opens":
        helper = Path(__file__).resolve().parent / "reference-credential-reader"
        verification = subprocess.run(["/usr/bin/codesign", "-d", "--verbose=4", str(helper)],
                                      check=True, capture_output=True, text=True)
        if ("Identifier=com.ehsanazish.nick.reference-credential-reader" not in verification.stderr
                or "TeamIdentifier=UXGW5V3BY6" not in verification.stderr):
            raise RuntimeError("Unexpected bundled diagnostic helper identity")
        subprocess.run(["/usr/bin/codesign", "--verify", "--strict", str(helper)], check=True)
        nonce = uuid.uuid4().hex
        (a.root / ".nick-credential-diagnostic").write_text(nonce)
        for folder in ("Library", "Library/Keychains", ".ssh"):
            (a.root / folder).mkdir(mode=0o700)
        for name in ("Cookies", "Library/Keychains/synthetic.keychain-db", ".ssh/id_synthetic"):
            (a.root / name).write_bytes(b"Nick synthetic fixture only\n")
        result = json.loads(subprocess.check_output(
            [str(Path(__file__).resolve().parent / "reference-credential-reader"), str(a.root), nonce, str(a.seconds), "4", "100"],
            text=True, timeout=a.seconds + 10))
        result["operations"] = result["opened"] + result["denied"]
        if result["otherErrors"]:
            raise RuntimeError("Credential worker failed")
    else:
        if not a.image or not a.image_manifest or not a.manifest_sha256:
            raise RuntimeError("Pinned synthetic image manifest required")
        if hashlib.sha256(json_input(a.image_manifest).read_bytes()).hexdigest() != a.manifest_sha256:
            raise RuntimeError("Synthetic manifest changed")
        marker = json.loads(json_input(a.image_manifest).read_text())
        if marker.get("prepared") is not True or a.image.name not in marker["images"]:
            raise RuntimeError("Unprepared image")
        if a.image.parent.resolve() != a.image_manifest.parent.resolve():
            raise RuntimeError("Image is outside the prepared synthetic fixture")
        mount = Path("/Volumes") / ("NickReference-" + uuid.uuid4().hex[:12])
        mounted = False
        def interrupted(signum, frame):
            raise KeyboardInterrupt()
        signal.signal(signal.SIGTERM, interrupted)
        mount_started = time.time()
        try:
            output = subprocess.check_output(["/usr/bin/hdiutil", "attach", image_argument(a.image),
                "-readonly", "-nobrowse", "-noautoopen", "-mountpoint", str(mount), "-plist"],
                timeout=90, stderr=subprocess.PIPE)
            mounted = True
            volumes = plistlib.loads(output)["system-entities"]
            if str(mount) not in [v.get("mount-point") for v in volumes]:
                raise RuntimeError("Unexpected fixture mount")
            (a.root / "mount.plist").write_bytes(output)
            while time.monotonic() - started < a.seconds:
                time.sleep(.5)
            result = dict(operations=1, mounted=str(mount), mountStartedAt=mount_started,
                          scan_completion="requires Nick health scan-run verification")
        finally:
            if mounted or mount.is_mount():
                subprocess.run(["/usr/bin/hdiutil", "detach", str(mount)], check=True, timeout=30,
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    elapsed = time.monotonic() - started
    result.update(elapsed_seconds=elapsed, achieved_rate=result["operations"] / elapsed,
                  complete=True, mode=a.mode)
    (a.root / "receipt.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result))


if __name__ == "__main__":
    main()
