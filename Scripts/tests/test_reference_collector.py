import importlib.util
from pathlib import Path
import unittest

path = Path(__file__).parents[1] / "diagnostics/candidate-reference/collect.py"
spec = importlib.util.spec_from_file_location("collector", path)
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)


def samples():
    return [dict(pid=1, proc_start_abstime=2, monotonic=t, user_time=t * 10000000,
                 system_time=0, diskio_byteswritten=t * 100,
                 lifetime_max_phys_footprint=1000, phys_footprint=500)
            for t in (0, 1, 2)]


class ReferenceCollectorTests(unittest.TestCase):
    def test_cpu_write_rates_and_missing_percentiles(self):
        result = collector.summarize(samples(), 1)
        self.assertEqual(result["cpu_percent"], 1)
        self.assertEqual(result["writes_per_minute"], 6000)
        self.assertEqual(result["bytes_written"], 200)
        self.assertFalse(result["gate_ready"])
        self.assertIn("callback_lag_p99_ms", result["unavailable_gate_metrics"])

    def test_disabled_or_missing_protection_cannot_supply_a_reference(self):
        fields = ("active", "fullDiskAccessReady", "yaraRulesReady", "emailScannerReady")
        ready = dict.fromkeys(fields, True)
        collector.require_ready_health(ready)
        for field in fields:
            for invalid in (False, None, 1):
                with self.subTest(field=field, invalid=invalid):
                    with self.assertRaises(RuntimeError):
                        collector.require_ready_health(dict(ready, **{field: invalid}))

    def test_streamed_summary_preserves_midwindow_peaks(self):
        rows = samples()
        rows[1]["phys_footprint"] = 900
        accumulator = collector.ResourceAccumulator()
        for row in rows:
            accumulator.add(row)
        result = accumulator.summary(1)
        self.assertEqual(result["sampled_peak_bytes"], 900)
        self.assertEqual(result["end_footprint_bytes"], 500)
        self.assertEqual(result["bytes_written"], 200)
        self.assertEqual(accumulator.count, 3)

    def test_restart_counter_reset_gap_and_missing_samples(self):
        for kind in ("restart", "reset", "gap", "empty"):
            with self.subTest(kind=kind):
                rows = samples()
                if kind == "restart":
                    rows[-1]["proc_start_abstime"] = 3
                elif kind == "reset":
                    rows[-1]["diskio_byteswritten"] = -1
                elif kind == "gap":
                    rows[-1]["monotonic"] = 20
                else:
                    rows = rows[:1]
                with self.assertRaises(ValueError):
                    collector.summarize(rows, 1)
