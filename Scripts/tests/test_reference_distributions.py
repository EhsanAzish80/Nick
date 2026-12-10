import importlib.util
from pathlib import Path
import unittest

path = Path(__file__).parents[1] / "diagnostics/candidate-reference/distributions.py"
spec = importlib.util.spec_from_file_location("distribution", path)
distribution = importlib.util.module_from_spec(spec)
spec.loader.exec_module(distribution)


def snapshot(counts):
    return dict(schemaVersion=1, upperBoundsMilliseconds=[1, 10], counts=counts,
                invalid=0, saturated=False, droppedEvents=0, sequenceResets=0, sequenceUnavailable=0)


class DistributionTests(unittest.TestCase):
    def test_differences_cover_fast_samples_and_prior_slow_samples_drop_out(self):
        delta = distribution.difference(snapshot([0, 100, 0]), snapshot([1000, 100, 0]))
        self.assertEqual(distribution.percentile(delta, .99), 1)

    def test_empty_overflow_reset_invalid_and_saturated_fail(self):
        for mode in ("empty", "overflow", "reset", "invalid", "saturated"):
            with self.subTest(mode=mode):
                before, after = snapshot([0, 0, 0]), snapshot([0, 0, 0])
                if mode == "overflow":
                    after["counts"][-1] = 1
                elif mode == "reset":
                    before["counts"][0] = 1
                elif mode == "invalid":
                    after["invalid"] = 1
                elif mode == "saturated":
                    after["saturated"] = True
                with self.assertRaises(ValueError):
                    distribution.percentile(distribution.difference(before, after), .99)

    def test_interval_combines_clients_and_rejects_restarts(self):
        def health(time, count):
            return dict(processID=7, version="baseline", kernelProcessStart=1, updatedAt=time, cumulativeEventCounts={"auth_open":count},
                        cumulativeLatencyDistributions=dict(authResponse=snapshot([count, 0, 0]),
                            callbackEntryLag=dict(primary=snapshot([count, 0, 0]),
                                                  secondary=snapshot([count, 0, 0]))))
        a, b = health(10, 100), health(20, 200)
        result = distribution.health_interval(a, b)
        self.assertEqual(result["callbacks_per_second"], 20)
        self.assertEqual(result["auth_p99_ms"], 1)
        b["kernelProcessStart"] = 2
        with self.assertRaises(ValueError):
            distribution.health_interval(a, b)
