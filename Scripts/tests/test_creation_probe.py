import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

path = Path(__file__).parents[1] / 'diagnostics/candidate-reference/creation_probe.py'
spec = importlib.util.spec_from_file_location('creation_probe', path)
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class Clock:
    def __init__(self):
        self.now = 0.0

    def read(self):
        return self.now

    def sleep(self, seconds):
        self.now += max(seconds, .001)


class CreationProbeTests(unittest.TestCase):
    def test_stage_counts_stalls_without_per_file_history(self):
        stage = probe.Stage()
        for seconds in [.001, .02, .2]:
            stage.add(seconds)
        result = stage.result()
        self.assertEqual(result['count'], 3)
        self.assertAlmostEqual(result['total_seconds'], .221)
        self.assertEqual(result['maximum_seconds'], .2)
        self.assertEqual(result['over_10ms'], 2)
        self.assertEqual(result['over_100ms'], 1)
        with self.assertRaises(ValueError):
            stage.add(-1)

    def run_fake(self, mode, stall):
        clock = Clock()
        class Stream:
            def write(self, value):
                clock.now += .002
            def close(self):
                clock.now += .001
        def opened(*args, **kwargs):
            clock.now += stall
            return Stream()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'fresh'
            with patch.object(probe, 'permitted_path', side_effect=lambda value, **kwargs: value), \
                 patch.object(probe, 'monotonic', clock.read), \
                 patch.object(probe.time, 'sleep', clock.sleep), \
                 patch.object(Path, 'open', side_effect=opened) as opener:
                result = probe.measure(mode, root, seconds=1)
                self.assertEqual(opener.call_count, result['operations'] if mode == 'creation-burst' else 0)
        return result

    def test_file_stalls_are_attributed_to_create_and_not_hidden_by_elapsed_rate(self):
        result = self.run_fake('creation-burst', .03)
        self.assertLess(result['achieved_rate'], 95)
        self.assertEqual(result['stages']['create_open']['over_10ms'], result['operations'])
        self.assertAlmostEqual(result['stages']['create_open']['total_seconds'], .03*result['operations'])
        self.assertAlmostEqual(result['stages']['write_close']['total_seconds'], .003*result['operations'])
        self.assertGreater(result['zero_sleep_calls'], 0)
        self.assertGreater(result['stages']['oversleep']['total_seconds'], 0)
        self.assertEqual(sum(row['operations'] for row in result['intervals']), result['operations'])
        self.assertTrue(result['diagnostic_only'])
        self.assertEqual(result['reference_minimum_unchanged'], 95)

    def test_timer_control_never_opens_a_file_and_is_separately_labelled(self):
        result = self.run_fake('timer-control', .03)
        self.assertEqual(result['mode'], 'timer-control')
        self.assertAlmostEqual(result['achieved_rate'], 100)
        self.assertEqual(result['stages']['create_open']['count'], 0)
        self.assertEqual(result['stages']['write_close']['count'], 0)

    def test_invalid_duration_rate_and_mode_cannot_start_a_workload(self):
        for mode, seconds, rate in [('other', 1, 100), ('creation-burst', 61, 100),
                                     ('creation-burst', 0, 100), ('creation-burst', 1, 101)]:
            with self.subTest(mode=mode, seconds=seconds, rate=rate):
                with self.assertRaises(ValueError):
                    probe.measure(mode, Path('/unused'), seconds, rate)

    def test_unreviewed_build_argument_is_rejected_before_any_process_or_file_action(self):
        for value in ['--help', '5142 --help', '9999', '-1', '']:
            with self.subTest(value=value), patch.object(probe.subprocess, 'Popen') as launch, \
                 patch.object(probe.os, 'geteuid') as identity:
                with self.assertRaises(ValueError):
                    probe.coordinate(Path('/unused'), value)
                launch.assert_not_called()
                identity.assert_not_called()

    def run_coordinator(self, fail_collector):
        clock = Clock()
        children = []
        class Child:
            def __init__(self, poll):
                self.poll_value = poll
                self.returncode = None
            def poll(self):
                result = self.poll_value() if callable(self.poll_value) else self.poll_value
                self.returncode = result
                return result
            def terminate(self):
                self.poll_value = 0
            def kill(self):
                self.poll_value = -9
            def wait(self, **kwargs):
                self.returncode = 0
                return 0
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            capture = root / 'capture'
            def spawn(command, **kwargs):
                if command[0] == '/usr/bin/caffeinate':
                    child = Child(None)
                elif command[2].endswith('collect.py'):
                    if fail_collector:
                        child = Child(1)
                    else:
                        capture.mkdir()
                        (capture / 'READY').write_text('0')
                        (capture / 'summary.json').write_text(json.dumps(dict(complete=True, stop_reason=None)))
                        child = Child(lambda: 0 if (capture / 'FINISH').exists() else None)
                else:
                    result = dict(mode=command[command.index('--mode')+1], achieved_rate=100,
                                  worker_cpu_seconds=.1, stages={k:dict(total_seconds=1) for k in
                                  ['create_open', 'write_close', 'pacing', 'oversleep']})
                    kwargs['stdout'].write(json.dumps(result))
                    kwargs['stdout'].flush()
                    child = Child(0)
                children.append((command, child))
                return child
            with patch.object(probe, 'permitted_path', side_effect=lambda value, **kwargs: value), \
                 patch.object(probe.os, 'geteuid', return_value=0), \
                 patch.object(probe.os, 'chown'), \
                 patch.dict(os.environ, dict(SUDO_UID='501', SUDO_GID='20')), \
                 patch.object(probe, 'monotonic', clock.read), \
                 patch.object(probe.time, 'sleep', clock.sleep), \
                 patch.object(probe.signal, 'signal'), \
                 patch.object(probe.subprocess, 'Popen', side_effect=spawn):
                probe.coordinate(root, '5142')
            return json.loads((root/'report.json').read_text()), children

    def test_safety_collector_failure_stops_before_any_worker_launch(self):
        result, children = self.run_coordinator(True)
        self.assertFalse(result['complete'])
        self.assertIn('Safety collector stopped', result['error'])
        self.assertEqual(result['workers'], [])
        self.assertEqual(len(children), 2)

    def test_coordinator_preserves_control_and_three_receipts_without_gate_acceptance(self):
        result, children = self.run_coordinator(False)
        self.assertTrue(result['complete'])
        self.assertFalse(result['gate_pass'])
        self.assertFalse(result['reference_evidence_replaced'])
        self.assertEqual([r['mode'] for r in result['workers']],
                         ['timer-control']+['creation-burst']*3)
        self.assertEqual(len(result['phases']), 4)


if __name__ == '__main__':
    unittest.main()
