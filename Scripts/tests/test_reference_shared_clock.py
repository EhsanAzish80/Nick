import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest

CLOCK = Path(__file__).parents[1] / "diagnostics/candidate-reference/shared_clock.py"
spec = importlib.util.spec_from_file_location("reference_shared_clock", CLOCK)
clock = importlib.util.module_from_spec(spec)
spec.loader.exec_module(clock)


class SharedClockTests(unittest.TestCase):
    def test_child_timestamp_is_bracketed_by_parent_timestamps(self):
        before = clock.monotonic()
        child = float(subprocess.check_output([
            sys.executable, "-IB", "-c",
            "import time; print(time.clock_gettime(time.CLOCK_MONOTONIC_RAW))"
        ], text=True))
        after = clock.monotonic()
        self.assertLessEqual(before, child)
        self.assertLessEqual(child, after)
