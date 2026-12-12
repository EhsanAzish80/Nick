#!/usr/bin/env python3
"""Prepare a pinned local reference manifest. Does not run the campaign."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import uuid
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from identity import expected_code, resources_hash
from paths import permitted_path, json_input
SCRIPTS = HERE.parents[1]


def digest(path):
    return hashlib.sha256(permitted_path(path).read_bytes()).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--expected-build", required=True)
    p.add_argument("--exported-app", required=True, type=Path)
    p.add_argument("--installer", required=True, type=Path)
    p.add_argument("--fixture-manifest", required=True, type=Path)
    p.add_argument("--fixture-sha256", required=True)
    p.add_argument("--source-commit", required=True)
    p.add_argument("--scratch", type=Path, default=Path("/Volumes/Lacie/AI-Scratch/codex"))
    args = p.parse_args()
    args.fixture_manifest = json_input(args.fixture_manifest)
    args.installer = permitted_path(args.installer)
    args.exported_app = permitted_path(args.exported_app)
    args.scratch = permitted_path(args.scratch / "placeholder", must_exist=False).parent
    if not Path("/Volumes/Lacie").is_mount() or shutil.disk_usage(args.scratch).free < 50 * 1024**3:
        raise RuntimeError("Mounted LaCie with 50 GiB free is required")
    if digest(args.fixture_manifest) != args.fixture_sha256:
        raise RuntimeError("Fixture manifest changed")
    fixture = json.loads(args.fixture_manifest.read_text())
    if not fixture["prepared"] or len(fixture["images"]) != 1:
        raise RuntimeError("Prepared single-image fixture required")
    root = Path(tempfile.mkdtemp(prefix="Nick-PR201-ReferenceKit.", dir=args.scratch))
    kit_here = root / "Scripts/diagnostics/candidate-reference"
    kit_here.mkdir(parents=True)
    for source in HERE.glob("*.py"):
        shutil.copyfile(source, kit_here / source.name)
    support = root / "Scripts/diagnostics/backup-repro"
    support.mkdir()
    for name in ("repro.py", "private_paths.py"):
        shutil.copyfile(HERE.parent / "backup-repro" / name, support / name)
    shutil.copyfile(SCRIPTS / "candidate_gate.py", root / "Scripts/candidate_gate.py")
    helper = kit_here / "reference-credential-reader"
    subprocess.run(["/usr/bin/xcrun", "clang", "-O2", "-std=c11", "-pthread",
        str(SCRIPTS / "fixtures/helpers/diagnostic-credential-reader.c"), "-o", str(helper)], check=True)
    subprocess.run(["/usr/bin/codesign", "--force", "--options", "runtime", "--timestamp",
        "--identifier", "com.ehsanazish.nick.reference-credential-reader",
        "--sign", "Developer ID Application: ehsan azish (UXGW5V3BY6)", str(helper)], check=True)
    subprocess.run(["/usr/bin/codesign", "--verify", "--strict", str(helper)], check=True)
    artifacts = [dict(path=str(path), sha256=digest(path)) for path in
                 [kit_here / "workload.py", kit_here / "adapter.py", helper, args.fixture_manifest]]
    # Pin every sparsebundle data file, not only its descriptive marker.
    image = args.fixture_manifest.parent / fixture["images"][0]
    artifacts += [dict(path=str(path), sha256=digest(path))
                  for path in sorted(image.rglob("*")) if path.is_file()]
    python = "/usr/bin/python3"
    adapters = {
        "quiet-idle": dict(argv=[], artifacts=artifacts),
        "background": dict(argv=[python, "-IB", str(kit_here / "workload.py"), "--mode", "background",
            "--root", "{run_root}", "--seconds", "600", "--rate", "1"], artifacts=artifacts),
        "creation-burst": dict(argv=[python, "-IB", str(kit_here / "workload.py"), "--mode", "creation-burst",
            "--root", "{run_root}", "--seconds", "300", "--rate", "100"], artifacts=artifacts),
        "credential-opens": dict(argv=[python, "-IB", str(kit_here / "adapter.py"), "--mode", "credential-opens",
            "--root", "{run_root}", "--seconds", "300"], artifacts=artifacts),
        "volume-scan": dict(argv=[python, "-IB", str(kit_here / "adapter.py"), "--mode", "volume-scan",
            "--root", "{run_root}", "--seconds", "300", "--image", str(image),
            "--image-manifest", str(args.fixture_manifest), "--manifest-sha256", args.fixture_sha256],
            artifacts=artifacts),
    }
    manifest = dict(schema=1, expected_build=args.expected_build, source_commit=args.source_commit,
        component_cdhash=expected_code(args.exported_app),
        resources_sha256=resources_hash(args.exported_app),
        installer=str(args.installer), installer_sha256=digest(args.installer),
        output=str(args.scratch / ("Nick-PR201-ReferenceRun." + uuid.uuid4().hex[:12])),
        workload_adapters=adapters,
        fixture_sha256=hashlib.sha256(json.dumps(
            {"artifacts": artifacts, "adapters": adapters}, sort_keys=True).encode()).hexdigest(),
        image_manifest_sha256=args.fixture_sha256,
        synthetic_image=str(image), synthetic_image_manifest=str(args.fixture_manifest),
        expected_volume_file_count=fixture["expectedFilesPerImage"],
        offered_rates={"background": 1, "creation-burst": 100, "credential-opens": 100},
        minimum_achieved_rates={"background": .95, "creation-burst": 95, "credential-opens": 95},
        baseline_label="public-5132 plus reviewed measurement-only telemetry",
        code_artifacts=[dict(path=str(path), sha256=digest(path))
                        for path in sorted((root / "Scripts").rglob("*.py"))])
    (root / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(root / "manifest.json")


if __name__ == "__main__":
    main()
