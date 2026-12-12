import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import subprocess
import sys
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('storage_probe', Path(__file__).resolve().parents[1] / 'diagnostics/incident-storage-probe.py')
m = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(m)


def fixture():
    return dict(schemaVersion=1, incidents=[dict(id='a', alert=dict(id='alert-a'), evidence=[])],
        dismissalTombstones=[dict(incidentKey='gone', alertDeduplicationKey='dedup', occurrenceCountAtDismissal=2)],
        expectedCooldowns={'rule': 50}, evictedIncidentCount=4,
        learnedReviewEntries=[dict(id='learned', confirmedIncidentIDs=['a'])],
        networkIngestCursor=dict(initializedAt=5, deliveredEventIDs=['event-z', 'event-a']))


class StoragePrototypeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='NickStorageProbeTests-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def directory(self, name):
        path = self.root / name
        path.mkdir()
        return path

    def test_normalization_preserves_all_sections_order_empty_and_unknown_fields(self):
        value = fixture()
        value['futureField'] = dict(retained=['yes'])
        value['incidents'].append(dict(id='b', alert=dict(id='alert-b'), evidence=[]))
        self.assertEqual(m.semantic(value), dict(value, networkIngestCursor=dict(initializedAt=5, deliveredEventIDs=['event-a', 'event-z'])))
        for cursor in ['absent', None, dict(initializedAt=5, deliveredEventIDs=[])]:
            empty = dict(schemaVersion=1, incidents=[], learnedReviewEntries=[], dismissalTombstones=[], expectedCooldowns={})
            if cursor != 'absent':
                empty['networkIngestCursor'] = cursor
            self.assertEqual(m.semantic(empty), empty)

    def test_duplicate_identities_and_boolean_schema_fail(self):
        for section in m.COLLECTIONS:
            value = fixture()
            value[section].append(copy.deepcopy(value[section][0]))
            with self.subTest(section=section), self.assertRaises(ValueError):
                m.records(value)
        value = fixture()
        value['schemaVersion'] = True
        with self.assertRaises(ValueError):
            m.records(value)
        value = fixture()
        value['networkIngestCursor']['deliveredEventIDs'].append('event-a')
        with self.assertRaises(ValueError):
            m.records(value)

    def test_unindexed_records_fail_instead_of_dropping_data(self):
        value = m.records(fixture())
        value[m.key('unexpected', 'entry')] = 'unconsumed'
        with self.assertRaises(ValueError):
            m.snapshot(value)

    def test_each_backend_recovers_updates_deletions_and_exact_revision_after_checkpoint(self):
        first = fixture()
        second = copy.deepcopy(first)
        second['incidents'][0]['lastNotifiedAt'] = 20
        second['expectedCooldowns'] = {}
        second['learnedReviewEntries'] = []
        second['dismissalTombstones'] = []
        second.pop('networkIngestCursor')
        for backend in m.BACKENDS:
            with self.subTest(backend=backend.name):
                result = m.run_backend(backend, self.root / backend.name, [first, second, first])
                self.assertEqual(result['states'], [m.semantic(v) for v in [first, second, first]])
                self.assertEqual(result['metrics']['commits'], 3)
                self.assertGreater(result['metrics']['encoded_payload_bytes'], 0)

    def test_json_boolean_integer_float_null_and_string_changes_are_not_coalesced(self):
        inputs = []
        for value in [True, 1, 1.0, None, "1"]:
            state = fixture()
            state['futureField'] = value
            inputs.append(state)
        for backend in m.BACKENDS:
            with self.subTest(backend=backend.name):
                result = m.run_backend(backend, self.root / backend.name, inputs)
                self.assertEqual([m.encode(v) for v in result['states']], [m.encode(m.semantic(v)) for v in inputs])

    def test_stale_revision_cannot_replace_acknowledged_state(self):
        values = m.records(fixture())
        for backend in m.BACKENDS:
            with self.subTest(backend=backend.name):
                store = backend(self.directory(backend.name))
                try:
                    self.assertEqual(store.commit(values, 0), 1)
                    with self.assertRaises(m.Conflict):
                        store.commit({}, 0)
                    self.assertEqual(store.read(), (1, values))
                finally:
                    store.close()

    def test_journal_recovers_only_incomplete_tail_before_next_acknowledged_append(self):
        directory = self.directory('tail')
        store = m.JournalPrototype(directory)
        values = m.records(fixture())
        store.commit(values, 0)
        with store.path.open('ab') as stream:
            stream.write(b'{"incomplete":')
        reopened = m.JournalPrototype(directory)
        self.assertEqual(reopened.read(), (1, values))
        changed = dict(values, extra='fixture')
        self.assertEqual(reopened.commit(changed, 1), 2)
        self.assertEqual(m.JournalPrototype(directory).read(), (2, changed))

    def test_journal_rejects_complete_corruption_without_truncating_acknowledged_data(self):
        directory = self.directory('corruption')
        store = m.JournalPrototype(directory)
        store.commit(m.records(fixture()), 0)
        with store.path.open('ab') as stream:
            stream.write(b'{"body":{},"sha256":"bad"}\n')
        before = store.path.read_bytes()
        with self.assertRaises(ValueError):
            m.JournalPrototype(directory)
        self.assertEqual(store.path.read_bytes(), before)

    def test_journal_rejects_revision_gaps_and_boolean_revisions(self):
        for name, expected, revision in [('gap', 1, 2), ('boolean', False, True)]:
            directory = self.directory(name)
            path = directory / 'journal.jsonl'
            path.write_bytes(m.frame(dict(kind='delta', expected=expected, revision=revision, set={}, remove=[])) + b'\n')
            with self.subTest(name=name), self.assertRaises(ValueError):
                m.JournalPrototype(directory)

    def test_failed_atomic_replacement_preserves_the_prior_acknowledged_snapshot(self):
        directory = self.directory('atomic')
        store = m.SnapshotPrototype(directory)
        values = m.records(fixture())
        store.commit(values, 0)
        with patch.object(m.os, 'replace', side_effect=OSError('injected replacement failure')):
            with self.assertRaises(OSError):
                store.commit({}, 1)
        self.assertEqual(m.SnapshotPrototype(directory).read(), (1, values))
        self.assertEqual([p.name for p in directory.iterdir()], ['snapshot.json'])

    def run_cli(self, arguments, request):
        return subprocess.run([sys.executable, '-IB', str(Path(m.__file__)), *arguments],
            input=m.encode(request), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)

    def test_benchmark_rejects_non_lacie_output_before_creating_anything(self):
        # TMPDIR may deliberately point to LaCie in the development environment.
        # This negative fixture must be outside it regardless of that setting.
        managed = '/private/tmp' if Path('/private/tmp').is_dir() else '/tmp'
        with tempfile.TemporaryDirectory(prefix='NickStorageOutside-', dir=managed) as directory:
            destination = Path(directory) / 'must-not-create'
            result = self.run_cli(['--benchmark', '--output', str(destination), '--entries', '1', '--operations', '1'],
                dict(schema=1, syntheticFixtureOnly=True, snapshots=[fixture()]))
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(destination.exists())

    def test_roundtrip_rejects_caller_output_and_nonsynthetic_input(self):
        destination = self.root / 'must-not-create'
        request = dict(schema=1, syntheticFixtureOnly=True, snapshots=[fixture()])
        result = self.run_cli(['--roundtrip', '--output', str(destination)], request)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(destination.exists())
        request['syntheticFixtureOnly'] = False
        result = self.run_cli(['--roundtrip'], request)
        self.assertNotEqual(result.returncode, 0)

    def test_acknowledged_state_survives_disposable_process_exit_before_close(self):
        child = """
import importlib.util, os, pathlib, sys
spec=importlib.util.spec_from_file_location('probe',sys.argv[1])
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
backend={b.name:b for b in m.BACKENDS}[sys.argv[2]]
store=backend(pathlib.Path(sys.argv[3]))
store.commit({'fixture':'acknowledged'},0)
if sys.argv[4]=='checkpoint':store.checkpoint()
os._exit(0)
"""
        for backend in m.BACKENDS:
            for phase in ['commit', 'checkpoint']:
                with self.subTest(backend=backend.name, phase=phase):
                    directory = self.directory(backend.name + '-' + phase)
                    result = subprocess.run([sys.executable, '-IB', '-c', child, str(Path(m.__file__)),
                        backend.name, str(directory), phase], capture_output=True, timeout=10)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    recovered = backend(directory)
                    try:
                        self.assertEqual(recovered.read(), (1, {'fixture':'acknowledged'}))
                    finally:
                        recovered.close()

    def test_sqlite_uncommitted_transaction_does_not_replace_acknowledged_state(self):
        child = """
import importlib.util, os, pathlib, sys
spec=importlib.util.spec_from_file_location('probe',sys.argv[1])
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
store=m.SQLitePrototype(pathlib.Path(sys.argv[2]))
store.commit({'fixture':'acknowledged'},0)
store.connection.execute('BEGIN IMMEDIATE')
store.connection.execute('DELETE FROM records')
store.connection.execute('UPDATE metadata SET revision=2 WHERE id=1')
os._exit(0)
"""
        directory = self.directory('uncommitted')
        result = subprocess.run([sys.executable, '-IB', '-c', child, str(Path(m.__file__)), str(directory)],
            capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        recovered = m.SQLitePrototype(directory)
        try:
            self.assertEqual(recovered.read(), (1, {'fixture':'acknowledged'}))
        finally:
            recovered.close()

    def test_failed_journal_checkpoint_preserves_the_acknowledged_prefix(self):
        directory = self.directory('checkpoint-failure')
        store = m.JournalPrototype(directory)
        values = m.records(fixture())
        store.commit(values, 0)
        before = store.path.read_bytes()
        with patch.object(m.os, 'replace', side_effect=OSError('injected checkpoint replacement failure')):
            with self.assertRaises(OSError):
                store.checkpoint()
        self.assertEqual(store.path.read_bytes(), before)
        self.assertEqual(m.JournalPrototype(directory).read(), (1, values))

    def test_duplicate_and_nonfinite_json_are_rejected(self):
        for data in [b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":Infinity}']:
            with self.subTest(data=data), self.assertRaises(ValueError):
                m.decode(data)

    def test_workload_streams_bounded_identifiable_synthetic_states(self):
        # A generator avoids retaining hundreds of full decoded snapshots.
        generated = m.workload(fixture(), 4, 5)
        self.assertIs(iter(generated), generated)
        snapshots = list(generated)
        self.assertEqual(len(snapshots), 6)
        self.assertEqual(len(snapshots[0]['incidents']), 4)
        self.assertEqual(len({r['id'] for r in snapshots[0]['incidents']}), 4)
        self.assertNotIn('lastNotifiedAt', snapshots[0]['incidents'][0])
        self.assertIn('lastNotifiedAt', snapshots[-1]['incidents'][0])


if __name__ == '__main__':
    unittest.main()
