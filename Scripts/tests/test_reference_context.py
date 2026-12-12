import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

path = Path(__file__).parents[1] / 'diagnostics/candidate-reference/context.py'
spec = importlib.util.spec_from_file_location('reference_context', path)
context = importlib.util.module_from_spec(spec)
spec.loader.exec_module(context)


def quiet(tick=1):
    return dict(context.process_load('1 0 /sbin/launchd 0.0'),
                monotonic=tick, complete=True, backup_running=False)


class ReferenceContextTests(unittest.TestCase):
    def test_vm_presence_rejects_even_when_guest_cpu_is_zero(self):
        for name in ['qemu-system-aarch64', 'qemu-system-x86_64', 'VirtualMachine',
                     'com.apple.Virtualization.VirtualMachine', 'vmware-vmx',
                     'prl_vm_app', 'VBoxHeadless', 'VirtualBoxVM', 'vfkit',
                     'vftool', 'container-runtime-linux']:
            with self.subTest(name=name):
                row = dict(context.process_load('10 1 /Applications/UTM.app/bin/'+name+' 0.0'),
                           monotonic=1, complete=True, backup_running=False)
                self.assertEqual(row['vm_process_count'], 1)
                with self.assertRaisesRegex(ValueError, 'VM runtime'):
                    context.require_quiet_context([row])

    def test_python_node_java_and_agent_work_are_measured(self):
        for name in ['Python', 'python3', 'node', 'java', 'cargo', 'codex', 'codex-aarch64-apple-darwin', 'claude']:
            with self.subTest(name=name):
                row = dict(context.process_load('20 1 /Applications/Some App/'+name+' 2.5'),
                           monotonic=1, complete=True, backup_running=False)
                self.assertEqual(row['development_cpu_percent'], 2.5)
                with self.assertRaisesRegex(ValueError, 'development activity'):
                    context.require_quiet_context([row])

    def test_only_observer_and_its_ancestors_are_excluded(self):
        text = ('1 0 /sbin/launchd 0\n'
                '100 1 /usr/bin/Python 15\n'
                '110 100 /usr/bin/Python 15\n'
                '120 110 /usr/bin/Python 15\n'
                '130 100 /other/Python 30\n'
                '140 120 /other/node 20\n'
                '150 1 /Applications/UTM.app/qemu-system-aarch64 0\n')
        row = context.process_load(text, observer_pid=120)
        self.assertEqual(row['development_cpu_percent'], 50)
        self.assertEqual(row['vm_process_count'], 1)
        # A path or command argument is not written into the evidence.
        self.assertNotIn('/other', json.dumps(row))
        self.assertNotIn('pid', json.dumps(row))

    def test_observer_alone_does_not_contaminate_quiet_window(self):
        row = dict(context.process_load('1 0 /sbin/launchd 0\n100 1 /usr/bin/Python 50\n',
                                       observer_pid=100), monotonic=1, complete=True, backup_running=False)
        context.require_quiet_context([row])

    def test_unknown_or_malformed_inventory_fails_closed(self):
        for text in ['', 'bad', '1 0 /bin/node NaN', '1 0 /bin/node inf',
                     '1 0 /bin/node -1', '1 0 /bin/node 0\n1 0 /bin/node 0',
                     '-1 0 /bin/node 0', '1 -1 /bin/node 0']:
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    context.process_load(text)
        with self.assertRaisesRegex(ValueError, 'Observer missing'):
            context.process_load('1 0 /sbin/launchd 0', observer_pid=123)
        with self.assertRaisesRegex(ValueError, 'Cyclic'):
            context.process_load('100 101 /bin/Python 0\n101 100 /bin/Python 0', observer_pid=100)

    def test_old_missing_invalid_or_unavailable_evidence_cannot_pass(self):
        for change in [dict(process_context_schema=1), dict(complete=False),
                       dict(vm_process_count=True), dict(vm_process_count=-1),
                       dict(development_cpu_percent=float('nan')), dict(backup_running=0),
                       dict(monotonic=float('inf'))]:
            with self.subTest(change=change):
                with self.assertRaises(ValueError):
                    context.require_quiet_context([dict(quiet(), **change)])
        for field in ['process_context_schema', 'development_cpu_percent', 'vm_process_count', 'monotonic']:
            row = quiet()
            del row[field]
            with self.assertRaises(ValueError):
                context.require_quiet_context([row])
        with self.assertRaises(ValueError):
            context.require_quiet_context([])

    def test_original_build_cloud_and_backup_limits_are_unchanged(self):
        context.require_quiet_context([dict(quiet(), build_cpu_percent=1, cloud_cpu_percent=5,
                                          development_cpu_percent=1)])
        for change in [dict(build_cpu_percent=1.01), dict(cloud_cpu_percent=5.01),
                       dict(backup_running=True), dict(development_cpu_percent=1.01),
                       dict(development_ui_process_count=1)]:
            with self.assertRaises(ValueError):
                context.require_quiet_context([dict(quiet(), **change)])

    def test_ambient_gap_or_reset_cannot_hide_activity(self):
        context.require_quiet_context([quiet(1), quiet(11), quiet(21)])
        for last in [1, 0, 27]:
            with self.assertRaises(ValueError):
                context.require_quiet_context([quiet(1), quiet(last)])

    def test_live_guard_latches_contamination_and_detects_dead_observer(self):
        guard = context.QuietContextGuard(0)
        guard.check(15)
        with self.assertRaisesRegex(RuntimeError, 'stopped publishing'):
            guard.check(16)
        guard.observe(quiet(20))
        guard.check(45)
        with self.assertRaisesRegex(RuntimeError, 'stopped publishing'):
            guard.check(46)
        guard.observe(dict(quiet(50), vm_process_count=1))
        guard.observe(quiet(60))
        with self.assertRaisesRegex(RuntimeError, 'VM runtime'):
            guard.check(60)

    def test_real_observer_command_keeps_full_executable_names_without_arguments(self):
        class Stop:
            done = False
            def is_set(self):
                return self.done
            def wait(self, seconds):
                self.done = True
        def output(command, **kwargs):
            if command[0] == '/bin/ps':
                self.assertIn('-ww', command)
                self.assertIn('pid=,ppid=,comm=,%cpu=', command)
                return '1 0 /sbin/launchd 0\n100 1 /usr/bin/Python 20\n200 1 /Applications/UTM.app/bin/qemu-system-aarch64 0\n'
            return 'BackupSession = { Running = 0; };'
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory)/'context.jsonl'
            with patch.object(context.os, 'getpid', return_value=100), \
                 patch.object(context.subprocess, 'check_output', side_effect=output):
                context.observe(Stop(), destination)
            row = json.loads(destination.read_text())
            self.assertTrue(row['complete'])
            self.assertEqual(row['vm_process_count'], 1)
            self.assertEqual(row['development_cpu_percent'], 0)
            self.assertNotIn('/Applications', json.dumps(row))

    def test_observer_publishes_failure_to_live_guard_without_claiming_quiet(self):
        class Stop:
            done = False
            def is_set(self):
                return self.done
            def wait(self, seconds):
                self.done = True
        guard = context.QuietContextGuard(0)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)/'context.jsonl'
            with patch.object(context.subprocess, 'check_output', side_effect=subprocess.TimeoutExpired('ps', 2)):
                context.observe(Stop(), output, guard.observe)
            row = json.loads(output.read_text())
            self.assertFalse(row['complete'])
            self.assertEqual(row['process_context_schema'], 2)
            with self.assertRaises(RuntimeError):
                guard.check(row['monotonic'])


if __name__ == '__main__':
    unittest.main()
