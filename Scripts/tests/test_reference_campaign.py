import importlib.util
import json
import contextlib
import hashlib
import io
import plistlib
import subprocess
import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).parents[1] / "diagnostics/candidate-reference"


def module(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / (name + ".py"))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


campaign = module("campaign")
worker = module("workload")
assembly = module("assemble")
adapter = module("adapter")
context = module("context")


class CampaignTests(unittest.TestCase):
    def test_schedule_covers_every_workload_five_times_with_recovery(self):
        rows = campaign.plan()
        self.assertEqual(len(rows), 25)
        self.assertEqual(sum(r["warmup_seconds"] + r["measurement_seconds"] +
                             r["recovery_seconds"] for r in rows), 14400)
        self.assertEqual([r["repetition"] for r in rows if r["workload"] == "volume-scan"],
                         [1, 2, 3, 4, 5])
        self.assertTrue(all(r["recovery_seconds"] == 240 for r in rows
                            if r["workload"] == "volume-scan"))

    def test_scan_completion_requires_one_new_complete_matching_scan(self):
        before = dict(scanWorkDiagnostics=dict(usbRuns=[dict(id=1, startedAt=1, endedAt=2, scanned=69)]))
        after = dict(scanWorkDiagnostics=dict(usbRuns=[
            dict(id=1, startedAt=1, endedAt=2, scanned=69),
            dict(id=2, startedAt=11, endedAt=12, scanned=69)]))
        receipt = dict(mountStartedAt=10)
        self.assertEqual(assembly.completed_scan([before, after], receipt, 69)["id"], 2)
        for change in ("unfinished", "partial", "old", "overlap"):
            import copy
            bad = copy.deepcopy(after)
            if change == "unfinished":
                bad["scanWorkDiagnostics"]["usbRuns"][-1]["endedAt"] = 0
            elif change == "partial":
                bad["scanWorkDiagnostics"]["usbRuns"][-1]["scanned"] = 4
            elif change == "old":
                bad["scanWorkDiagnostics"]["usbRuns"][-1]["startedAt"] = 5
            else:
                bad["scanWorkDiagnostics"]["usbRuns"].append(
                    dict(id=3, startedAt=11, endedAt=12, scanned=69))
            with self.assertRaises(ValueError):
                assembly.completed_scan([before, bad], receipt, 69)

    def test_image_argument_is_one_canonical_sparsebundle_path(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[2]) as root:
            image = Path(root) / "synthetic image.sparsebundle"
            image.mkdir()
            self.assertEqual(adapter.image_argument(image), str(image.resolve()))
            bad = Path(root) / "synthetic;argument.sparsebundle"
            bad.mkdir()
            with self.assertRaises(ValueError):
                adapter.image_argument(bad)
            with self.assertRaises(ValueError):
                adapter.image_argument(Path("/etc"))

    def test_volume_cleanup_warning_does_not_corrupt_receipt_json(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[2]) as root:
            root = Path(root)
            image = root / "fixture.sparsebundle"
            image.mkdir()
            marker = root / "fixture.json"
            marker.write_text(json.dumps(dict(prepared=True, images=[image.name])))
            def attach(argv, **kwargs):
                mount = argv[argv.index("-mountpoint") + 1]
                return plistlib.dumps({"system-entities": [{"mount-point": mount}]})
            def detach(argv, **kwargs):
                if kwargs.get("stderr") is not subprocess.PIPE:
                    print("hdiutil: deprecated warning")
                return subprocess.CompletedProcess(argv, 0)
            output = io.StringIO()
            argv = ["adapter", "--mode", "volume-scan", "--root", str(root / "work"),
                    "--seconds", "300", "--image", str(image), "--image-manifest", str(marker),
                    "--manifest-sha256", hashlib.sha256(marker.read_bytes()).hexdigest()]
            with patch.object(sys, "argv", argv), patch.object(adapter.signal, "signal"),                     patch.object(adapter.time, "monotonic", side_effect=[0, 301, 301]),                     patch.object(adapter.subprocess, "check_output", side_effect=attach),                     patch.object(adapter.subprocess, "run", side_effect=detach),                     contextlib.redirect_stdout(output):
                adapter.main()
            self.assertTrue(json.loads(output.getvalue())["complete"])

    def test_ambient_load_separates_cloud_build_and_unrelated_apps(self):
        result = context.process_load("1 0 /System/Library/bird 4.0\n2 1 /usr/bin/clang 30.0\n3 1 /Applications/Safari 40.0\n")
        self.assertEqual(result["cloud_cpu_percent"], 4)
        self.assertEqual(result["build_cpu_percent"], 30)
        with self.assertRaises(ValueError):
            context.process_load("1 0 /System/Library/bird -1")

    def test_worker_rejects_existing_directory_and_invalid_rate(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[2]) as root:
            with self.assertRaises(ValueError):
                worker.run("creation-burst", Path(root), 1, 1)
            with self.assertRaises(ValueError):
                worker.run("background", Path(root) / "new", 1, 1000)

    def test_synthetic_creation_worker_records_achieved_rate(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[2]) as root:
            path = Path(root) / "new"
            with patch.object(worker.time, "monotonic", side_effect=[0, 0, 0, 1, 1]),                     patch.object(worker.time, "sleep"):
                result = worker.run("creation-burst", path, 1, 1)
            self.assertTrue(result["complete"])
            self.assertEqual(result["operations"], 1)
            self.assertEqual(len(list(path.iterdir())), 1)
            self.assertEqual(result["achieved_rate"], 1)
