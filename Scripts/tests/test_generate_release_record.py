import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[2]
SPEC=importlib.util.spec_from_file_location('release_record',ROOT/'Scripts/generate_release_record.py')
m=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(m)


class ReleaseRecordTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=ROOT);self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        package=self.root/'private.pkg';package.write_bytes(b'SYNTHETIC PACKAGE - NOT AN INSTALLER')
        self.identity=dict(build='9999',commit='a'*40,installer_sha256=m.sha(package))
        self.spec=dict(version='9.9.9',channel='private',identity=self.identity,package=str(package),required_ci=['build-and-test'],required_ci_apps={'build-and-test':'github-actions'},receipts={})
        uuid='00000000-0000-0000-0000-000000000001'
        payloads=dict(notarization=dict(status='Accepted',jobId=uuid,sha256=m.sha(package)),
            stapling=dict(exit_code=0,installer_sha256=m.sha(package)),gatekeeper=dict(exit_code=0,installer_sha256=m.sha(package)),
            ci=dict(runs=[dict(name='build-and-test',head_sha='a'*40,conclusion='success',status='completed',app_slug='github-actions')]),
            xcode=dict(total=10,passed=9,skipped=1,failed=0),
            symbols=dict(components={key:dict(binary_uuids={'arm64':uuid},dsym_uuids={'arm64':uuid}) for key in ('Nick','NickExtension','NickNetFilter')}))
        self.protection=self.write('adapted.json',dict(scorecard=dict(identity=self.identity,complete=True,rows=[{'id':'synthetic'}]),replay=dict(identity=self.identity,complete=True,events=[{'id':'synthetic'}])))
        self.candidate=self.write('candidate.json',dict(identity=self.identity,stage='release',**m.load(self.protection)))
        self.verdict=self.write('verdict.json',dict(stage='release',passed=True,candidate_sha256=m.canonical(m.load(self.candidate))))
        payloads['protection']=dict(adapted_evidence=str(self.protection))
        payloads['performance']=dict(candidate=str(self.candidate),verdict=str(self.verdict))
        for kind,data in payloads.items():self.receipt(kind,data)

    def write(self,name,value):
        p=self.root/name;p.write_text(json.dumps(value));return p

    def receipt(self,kind,data):
        primary=self.write(kind+'-producer.json',data)
        files=[primary]
        if kind=='protection':files+=[self.protection]
        if kind=='performance':files+=[self.candidate,self.verdict]
        p=self.write(kind+'.json',dict(kind=kind,complete=True,identity=self.identity,payload=data,
            sources=[dict(path=str(f),sha256=m.sha(f)) for f in files],
            machine_identifier='PRIVATE_MACHINE',private_url='https://private.invalid/SECRET',secret='DO_NOT_EXPORT'))
        self.spec['receipts'][kind]=dict(path=str(p),sha256=m.sha(p))

    def test_same_evidence_generates_identical_records(self):
        first=m.generate(self.spec);second=m.generate(self.spec)
        self.assertEqual(first,second);self.assertTrue(first[0]['complete'])
        self.assertFalse(first[0]['publication_authorized'])
        self.assertFalse(first[0]['signoff_ready'])
        self.assertTrue(first[0]['manual_verification_required'])
        self.assertTrue(first[0]['ready_for_maintainer_review'])
        self.assertEqual(m.markdown(first[1]),m.markdown(second[1]))

    def test_public_allowlist_omits_private_paths_identifiers_urls_and_secrets(self):
        private,public=m.generate(self.spec)
        rendered=json.dumps(public)+m.markdown(public)
        for forbidden in (str(self.root),'PRIVATE_MACHINE','private.invalid','SECRET','DO_NOT_EXPORT','private.pkg'):
            self.assertNotIn(forbidden,rendered)
        self.assertIn('DO_NOT_EXPORT',json.dumps(private))

    def test_each_missing_receipt_blocks_signoff(self):
        for kind in m.KINDS:
            bad=copy.deepcopy(self.spec);del bad['receipts'][kind]
            report,_=m.generate(bad)
            self.assertFalse(report['signoff_ready'],kind)
            self.assertTrue(any(error.startswith(kind+':') for error in report['failures']))

    def test_changed_receipt_source_or_package_blocks_signoff(self):
        for file in ('private.pkg','ci.json','xcode-producer.json'):
            self.setUp();(self.root/file).write_text('changed')
            self.assertFalse(m.generate(self.spec)[0]['complete'])

    def test_wrong_ci_head_failed_tests_and_symbol_mismatch_block(self):
        payload=m.load(self.root/'ci-producer.json');payload['runs'][0]['head_sha']='b'*40
        self.receipt('ci',payload)
        self.assertIn('exact source commit',' '.join(m.generate(self.spec)[0]['failures']))
        self.receipt('xcode',dict(total=10,passed=9,skipped=0,failed=1))
        self.assertIn('test failures',' '.join(m.generate(self.spec)[0]['failures']))
        payload=m.load(self.root/'symbols-producer.json');payload['components']['Nick']['dsym_uuids']={'arm64':'11111111-1111-1111-1111-111111111111'}
        self.receipt('symbols',payload)
        self.assertIn('UUIDs differ',' '.join(m.generate(self.spec)[0]['failures']))

    def test_pr_gate_cannot_replace_release_acceptance(self):
        data=m.load(self.verdict);data['stage']='pr';self.write(self.verdict.name,data)
        self.receipt('performance',dict(candidate=str(self.candidate),verdict=str(self.verdict)))
        self.assertIn('release-stage',' '.join(m.generate(self.spec)[0]['failures']))

    def test_notary_for_another_package_is_not_accepted(self):
        data=m.load(self.root/'notarization-producer.json');data['sha256']='b'*64
        self.receipt('notarization',data)
        self.assertIn('not accepted',' '.join(m.generate(self.spec)[0]['failures']))

    def test_same_build_protection_must_be_the_exact_gated_observation(self):
        observed=m.load(self.protection)
        observed['replay']['events']=[{'id':'different-observation'}]
        self.write(self.protection.name,observed)
        self.receipt('protection',dict(adapted_evidence=str(self.protection)))
        report,_=m.generate(self.spec)
        self.assertFalse(report['complete'])
        self.assertIn('used in the candidate gate',' '.join(report['failures']))

    def test_duplicate_fields_are_rejected(self):
        p=self.root/'duplicate.json';p.write_text('{"build":1,"build":2}')
        with self.assertRaises(ValueError):m.load(p)
