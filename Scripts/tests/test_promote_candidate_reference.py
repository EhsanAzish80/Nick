import copy
from pathlib import Path
import sys
import unittest
from test_candidate_gate import fixture, gate

sys.path.insert(0, str(Path(__file__).parents[1]))
import promote_candidate_reference as promotion


class ReferencePromotionTests(unittest.TestCase):
    def records(self):
        policy, reference, release = fixture()
        release["stage"] = "release"
        release["release_soak"] = dict(identity=release["identity"], complete=True,
            elapsed_seconds=86400, bytes_written=1000, restarts=0,
            event_gaps=0, stop_reason=None)
        repetitions = [dict(copy.deepcopy(release), run_id=str(i)) for i in range(5)]
        return policy, reference, release, repetitions

    def test_promotion_preserves_margins_and_originals(self):
        p, r, c, runs = self.records()
        originals = copy.deepcopy((p, r, c, runs))
        result = promotion.promote(p, r, c, runs, "https://example.invalid/accepted")
        self.assertEqual(result["policy"]["budgets"], p["budgets"])
        self.assertEqual(result["reference"]["identity"], c["identity"])
        self.assertEqual(len(result["reference"]["workloads"][0]["runs"]), 5)
        self.assertEqual((p, r, c, runs), originals)
        self.assertTrue(result["reference"]["acceptance"]["idle_target_enforced"])

    def test_incomplete_duplicate_and_wrong_candidate_rejected(self):
        for field in ("missing", "duplicate", "wrong", "failed", "no-soak"):
            with self.subTest(field=field):
                p, r, c, runs = self.records()
                if field == "missing":
                    runs.pop()
                elif field == "duplicate":
                    runs[-1]["run_id"] = runs[0]["run_id"]
                elif field == "wrong":
                    runs[0]["identity"]["commit"] = "other"
                elif field == "failed":
                    runs[0]["workloads"][0]["restarts"] = 1
                else:
                    c["stage"] = "pr"
                with self.assertRaises(ValueError):
                    promotion.promote(p, r, c, runs, "review")
