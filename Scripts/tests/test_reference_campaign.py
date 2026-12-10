import importlib.util
import json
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
