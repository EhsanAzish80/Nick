"""Cross-process monotonic timestamps, including Apple Python 3.9."""
import time


def monotonic():
    # Apple Python 3.9 time.monotonic() subtracts a process-local origin.
    # clock_gettime preserves the kernel epoch shared by all capture processes.
    return time.clock_gettime(time.CLOCK_MONOTONIC_RAW)
