import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('protection_adapter', ROOT / 'Scripts/diagnostics/candidate-reference/protection.py')
m = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(m)


class ProtectionAdapterTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.identity = {key: 'pinned-' + key for key in m.IDENTITY}
        self.proof = dict(record={'reasons': ['mass_file_rename']}, prevention={'kind': 'AUTH deny'},
                          fixture_sha256='fixture', started_at=12, ended_at=13)
        self.inventory = dict(scorecard_rows=[dict(id='strict/T1486', fixture_sha256='fixture')],
                              replay_events=[dict(id='protected', fixture_sha256='replay', producer_sha256='runner')])
        self.scorecard = dict(schema=1, kind='fresh-installed-scorecard', complete=True,
            identity=dict(self.identity, settings_sha256='strict-settings'), mode='strict',
            settings_except_mode_sha256='same-config', started_at=10, ended_at=15,
            rows=[dict(id='strict/T1486', result='PREVENTED', fresh=True,
                       evidence=self.proof, evidence_sha256=m.digest(self.proof))])
        decision = dict(id='protected', decision='deny', authorized_flags=0, response_count=1,
                        durable_findings=['credential-access'], severity='high', delivery='interrupt', benign_silent=False)
        artifact = self.root / 'observation.json'
        artifact.write_text(json.dumps(dict(decision, identity=self.identity, fixture_sha256='replay',
                                            producer_sha256='runner', complete=True)))
        self.replay = dict(schema=1, kind='production-decision-replay', complete=True,
            identity=self.identity, inventory_sha256=m.digest(self.inventory), events=[dict(decision,
                observation_artifact=str(artifact), observation_sha256=m.hashlib.sha256(artifact.read_bytes()).hexdigest())])

    def adapt(self):
        return m.adapt(self.identity, 'same-config', self.inventory, [self.scorecard], [self.replay])

    def test_full_bound_receipts_adapt_without_inventing_decisions(self):
        result = self.adapt()
        self.assertEqual(result['replay']['events'][0]['authorized_flags'], 0)
        self.assertEqual(result['scorecard']['rows'][0]['result'], 'PREVENTED')
        self.assertEqual(result['scorecard']['identity'], self.identity)

    def test_missing_duplicate_stale_and_modified_evidence_fail(self):
        changes = [lambda: self.scorecard.update(complete=False),
                   lambda: self.scorecard['identity'].update(build='old'),
                   lambda: self.scorecard.update(settings_except_mode_sha256='different'),
                   lambda: self.scorecard['rows'][0].update(fresh=False),
                   lambda: self.proof.update(started_at=1),
                   lambda: self.scorecard['rows'].append(copy.deepcopy(self.scorecard['rows'][0])),
                   lambda: self.replay['events'].clear(),
                   lambda: self.replay['events'][0].update(authorized_flags=1),
                   lambda: self.replay['events'][0].update(observation_sha256='changed'),
                   lambda: self.replay.update(kind='xctest-passed')]
        for change in changes:
            self.setUp()
            change()
            with self.subTest(change=change), self.assertRaises((ValueError, KeyError)):
                self.adapt()

    def test_only_strict_mode_can_differ_between_settings(self):
        base = dict(strictModeEnabled=False, blockingKillSwitch=False, threshold=30)
        self.assertEqual(m.normalized_settings(base), m.normalized_settings(dict(base, strictModeEnabled=True)))
        self.assertNotEqual(m.normalized_settings(base), m.normalized_settings(dict(base, threshold=31)))
        with self.assertRaises(ValueError):
            m.normalized_settings(dict(base, blockingKillSwitch=True))

    def test_capture_does_not_promote_old_success_without_fresh_proof(self):
        out = self.root / 'capture.json'
        settings = dict(strictModeEnabled=True, blockingKillSwitch=False)
        with patch.object(m, 'load', return_value={}), patch.object(m, 'verify', return_value=self.identity):
            capture = m.Capture(self.root/'manifest.json', out, True, ['T1486'], settings)
            capture.finish({'T1486': {'status': 'PREVENTED'}}, {}, settings)
        result = json.loads(out.read_text())
        self.assertFalse(result['complete'])
        self.assertFalse(result['rows'][0]['fresh'])

    def test_duplicate_json_and_existing_output_are_rejected(self):
        p = self.root / 'duplicate.json'
        p.write_text('{"build":1,"build":2}')
        with self.assertRaises(ValueError): m.load(p)
        with self.assertRaises(FileExistsError): m.write_new(p, {})
