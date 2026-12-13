import importlib.util
from pathlib import Path
import unittest

path = Path(__file__).parents[1] / "diagnostics/candidate-reference/phases.py"
spec = importlib.util.spec_from_file_location("reference_phases", path)
phases = importlib.util.module_from_spec(spec)
spec.loader.exec_module(phases)


class PhaseCoverageTests(unittest.TestCase):
    def test_full_phase_includes_both_boundary_brackets(self):
        rows = [dict(monotonic=i) for i in range(10)]
        selected = phases.bracket(rows, 2.2, 6.7, lambda r: r["monotonic"])
        self.assertEqual([r["monotonic"] for r in selected], [2, 3, 4, 5, 6, 7])

    def test_missing_start_or_end_cannot_supply_full_measurement(self):
        rows = [dict(monotonic=i) for i in range(10)]
        for start, end in ((-1, 5), (2, 11), (5, 2)):
            with self.assertRaises(ValueError):
                phases.bracket(rows, start, end, lambda r: r["monotonic"])

    def test_last_recovery_publication_is_recorded_with_actual_coverage(self):
        rows = [dict(monotonic=i) for i in (0, 30, 60)]
        selected = phases.bracket(rows, 30, 70, lambda r: r["monotonic"], require_end=False)
        self.assertEqual([r["monotonic"] for r in selected], [30, 60])
