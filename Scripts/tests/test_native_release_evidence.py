import contextlib
import importlib.util
import io
import json
from pathlib import Path
import plistlib
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
SPEC=importlib.util.spec_from_file_location('native_release_evidence',ROOT/'Scripts/capture_release_evidence.py')
m=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(m)
UUID='00000000-0000-0000-0000-000000000001'
OTHER='11111111-1111-1111-1111-111111111111'


class NativeReleaseEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=ROOT);self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.calls=[];self.bad_notary=False;self.bad_symbols=False
        self.context=dict(project=str(ROOT),commit='a'*40,source_clean=True)
        self.package=self.root/'Nick.pkg';self.package.write_bytes(b'SYNTHETIC SUBMISSION')
        self.before=m.record.sha(self.package)
        self.app=self.root/'Payload/Applications/Nick.app';self.archive=self.root/'Nick.xcarchive'
        for name in ('Nick','NickExtension','NickNetFilter'):
            executable=name if name=='Nick' else 'com.ehsanazish.nick.'+name
            bundle=self.app if name=='Nick' else self.app/'Contents/Library/SystemExtensions'/(executable+'.systemextension')
            binary=bundle/'Contents/MacOS'/executable;binary.parent.mkdir(parents=True);binary.write_bytes(b'SYNTHETIC MACH-O')
            (bundle/'Contents/Info.plist').write_bytes(plistlib.dumps(dict(CFBundleVersion='9999',CFBundleShortVersionString='9.9.9',CFBundleExecutable=executable)))
            dsym=self.archive/'dSYMs'/(bundle.name+'.dSYM')/'Contents/Resources/DWARF'/executable
            dsym.parent.mkdir(parents=True);dsym.write_bytes(b'SYNTHETIC SYMBOLS')
        self.evidence=self.root/'evidence';self.evidence.mkdir()
        m.write(self.evidence/'source-context.json',self.context)
        self.args=SimpleNamespace(evidence=self.evidence,project=ROOT,package=self.package,app=self.app,
            archive=self.archive,build='9999',version='9.9.9',channel='private',notarize=True,notary_profile='TEST_PROFILE')

    def fake_run(self,argv,output,stem,timeout=120,read_output=True):
        m.validated_command(argv)
        self.calls.append(argv)
        if stem=='notary-submit':text=json.dumps(dict(status='Accepted',id=UUID))
        elif stem=='notary-log':text=json.dumps(dict(status='Accepted',jobId=UUID,sha256='b'*64 if self.bad_notary else self.before))
        elif stem=='stapler-staple':
            self.package.write_bytes(self.package.read_bytes()+b'SYNTHETIC STAPLE');text='stapled'
        elif stem=='package-signature':text='Status: signed by a developer certificate\nDeveloper ID Installer: ehsan azish (UXGW5V3BY6)'
        elif stem.endswith('-uuid'):
            uuid=OTHER if self.bad_symbols and stem=='NickNetFilter-dsym-uuid' else UUID
            text='UUID: '+uuid+' (arm64) /synthetic/binary\n'
        elif stem=='xcode-test':
            bundle=Path(argv[argv.index('-resultBundlePath')+1]);bundle.mkdir();(bundle/'data').write_bytes(b'SYNTHETIC XCRESULT')
            text='Test Suite passed'
        elif stem=='xcresult-summary':text=json.dumps(dict(result='Passed',totalTestCount=12,passedTests=10,skippedTests=2,failedTests=0,expectedFailures=0))
        else:text='accepted'
        stdout=output/(stem+'.stdout.txt');stdout.write_text(text)
        command=output/(stem+'.command.json');m.write(command,dict(argv=argv,exit_code=0))
        return text,[stdout,command]

    def capture(self):
        with patch.object(m,'source_context',return_value=self.context),patch.object(m,'run',side_effect=self.fake_run),contextlib.redirect_stdout(io.StringIO()):
            m.capture_package(self.args)
        return m.record.load(self.evidence/'packaging-manifest.json')

    def test_actual_submission_and_final_hashes_remain_linked_after_staple(self):
        spec=self.capture()
        self.assertNotEqual(self.before,spec['identity']['installer_sha256'])
        private,public=m.record.generate(spec)
        self.assertIn('notarization',private['receipts'])
        self.assertIn('symbols',private['receipts'])
        self.assertTrue(public['evidence_status']['notarization'])
        self.assertFalse(private['complete']) # candidate validation has not been supplied
        chain=m.record.load(self.evidence/'package-finalization.json')
        self.assertEqual(chain['submission_sha256'],self.before)
        self.assertEqual(m.record.sha(Path(chain['submitted_package'])),self.before)

    def test_symbols_use_xcode_product_bundle_names(self):
        self.capture()
        actual={Path(argv[-1]).relative_to(self.archive/"dSYMs").as_posix()
                for argv in self.calls if argv[:2]==["/usr/bin/dwarfdump","--uuid"]
                and Path(argv[-1]).is_relative_to(self.archive/"dSYMs")}
        self.assertEqual(actual, {
            "Nick.app.dSYM/Contents/Resources/DWARF/Nick",
            "com.ehsanazish.nick.NickExtension.systemextension.dSYM/Contents/Resources/DWARF/com.ehsanazish.nick.NickExtension",
            "com.ehsanazish.nick.NickNetFilter.systemextension.dSYM/Contents/Resources/DWARF/com.ehsanazish.nick.NickNetFilter"})

    def test_rejected_hash_never_reaches_stapler(self):
        self.bad_notary=True
        with self.assertRaisesRegex(ValueError,'submitted package'):
            self.capture()
        self.assertFalse(any('stapler' in argv for argv in self.calls))
        self.assertFalse((self.evidence/'packaging-manifest.json').exists())

    def test_skip_notarization_produces_no_accepted_notary_receipt(self):
        self.args.notarize=False
        spec=self.capture()
        self.assertNotIn('notarization',spec['receipts'])
        self.assertFalse(any('notarytool' in argv or 'stapler' in argv for argv in self.calls))
        self.assertFalse(m.record.generate(spec)[0]['complete'])

    def test_mismatched_symbols_stop_capture(self):
        self.bad_symbols=True
        with self.assertRaisesRegex(ValueError,'dSYM UUID mismatch'):
            self.capture()

    def test_changed_source_is_rejected_before_submission(self):
        with patch.object(m,'source_context',return_value=dict(self.context,commit='b'*40)),patch.object(m,'run') as run:
            with self.assertRaisesRegex(ValueError,'Source changed'):m.capture_package(self.args)
            run.assert_not_called()

    def test_native_ci_picks_latest_exact_head_attempt_not_an_old_success(self):
        checks=[dict(name='build-and-test',head_sha='a'*40,id=1,app={'slug':'github-actions'},status='completed',conclusion='success'),
                dict(name='build-and-test',head_sha='a'*40,id=2,app={'slug':'github-actions'},status='completed',conclusion='failure'),
                dict(name='build-and-test',head_sha='b'*40,id=3,app={'slug':'github-actions'},status='completed',conclusion='success')]
        payload=m.ci_payload([dict(check_runs=checks)],'a'*40,['build-and-test'])
        self.assertEqual(payload['runs'][0]['conclusion'],'failure')
        with self.assertRaises(ValueError):m.ci_payload(dict(check_runs=[]),'a'*40,['build-and-test'])

    def test_wrong_ci_producer_cannot_substitute_the_same_check_name(self):
        check=dict(name='build-and-test',head_sha='a'*40,id=1,status='completed',
                   conclusion='success',app={'slug':'unrelated-app'})
        with self.assertRaises(ValueError):m.ci_payload(dict(check_runs=[check]),'a'*40,['build-and-test'])

    def test_retry_preserves_the_original_submitted_package(self):
        self.capture()
        submitted=self.evidence/'submitted.pkg'
        before=m.record.sha(submitted)
        with self.assertRaises(FileExistsError):self.capture()
        self.assertEqual(m.record.sha(submitted),before)

    def test_native_xcresult_counts_include_skips_and_all_frameworks(self):
        self.assertEqual(m.xcode_payload(dict(result='Passed',totalTestCount=1278,passedTests=1275,skippedTests=3,failedTests=0)),
                         dict(total=1278,passed=1275,skipped=3,failed=0))
        with self.assertRaises(ValueError):m.xcode_payload(dict(result='Failed'))
        with self.assertRaises(ValueError):m.parse_uuids('UUID: '+UUID+' (arm64) a\nUUID: '+OTHER+' (arm64) b')

    def test_native_producers_join_into_record_and_xcresult_mutation_is_rejected(self):
        spec=self.capture();identity=spec['identity']
        test_output=self.root/'test-session'
        with patch.object(m,'source_context',return_value=self.context),patch.object(m,'run',side_effect=self.fake_run),contextlib.redirect_stdout(io.StringIO()):
            m.capture_tests(SimpleNamespace(project=ROOT,output=test_output,build='9999'))
        ci=self.root/'ci.json';m.write(ci,dict(check_runs=[dict(name=name,head_sha='a'*40,id=i,app={'slug':m.CI_PRODUCERS[name]},status='completed',conclusion='success')
            for i,name in enumerate(spec['required_ci'])]))
        protection=self.root/'protection.json';m.write(protection,dict(scorecard=dict(identity=identity,complete=True,rows=[{'id':'synthetic'}]),
                                                                    replay=dict(identity=identity,complete=True,events=[{'id':'synthetic'}])))
        candidate=self.root/'candidate.json';m.write(candidate,dict(identity=identity,stage='release',**m.record.load(protection)))
        verdict=self.root/'verdict.json';m.write(verdict,dict(stage='release',passed=True,candidate_sha256=m.record.canonical(m.record.load(candidate))))
        inputs=self.root/'validation.json';m.write(inputs,dict(source_commit='a'*40,ci_native=str(ci),
            xcode_session=str(test_output/'test-session.json'),protection=str(protection),candidate=str(candidate),verdict=str(verdict)))
        args=SimpleNamespace(packaging_manifest=self.evidence/'packaging-manifest.json',validation_inputs=inputs,output=self.root/'final')
        with contextlib.redirect_stdout(io.StringIO()):self.assertEqual(m.finalize(args),0)
        private=m.record.load(args.output/'record/private.json')
        self.assertTrue(private['complete']);self.assertFalse(private['publication_authorized'])
        (test_output/'Tests.xcresult/data').write_bytes(b'CHANGED')
        args.output=self.root/'changed'
        with self.assertRaisesRegex(ValueError,'xcresult content changed'):m.finalize(args)

    def test_unknown_commands_option_operands_and_noncanonical_paths_are_rejected(self):
        commands=[['/bin/sh','-c','echo unsafe'],
                  ['/usr/bin/xcrun','notarytool','submit',str(self.package),'--keychain-profile','--password','--wait','--output-format','json'],
                  ['/usr/bin/dwarfdump','--uuid','/etc/passwd'],
                  ['/usr/sbin/pkgutil','--check-signature','-untrusted'],
                  ['gh','api','--paginate','--slurp','repos/other/repo/commits/'+('a'*40)+'/check-runs']]
        for command in commands:
            with self.subTest(command=command), self.assertRaises(ValueError):m.validated_command(command)

    def test_external_path_is_rejected_before_resolving_or_stating(self):
        with patch.object(m.Path,'resolve',side_effect=AssertionError('outside filesystem was probed')):
            with self.assertRaises(ValueError):m.confined_path('/etc/private-token')
        # Internal symlinks may not escape the approved evidence roots.
        link=self.root/'escape';link.symlink_to('/etc',target_is_directory=True)
        with self.assertRaises(ValueError):m.directory(link)
        with self.assertRaises(ValueError):m.record.path('/etc/passwd')

    def test_source_capture_rejects_dirty_checkout(self):
        with patch.object(m.subprocess,'check_output',side_effect=['a'*40,' M Shared/policy.swift']):
            with self.assertRaisesRegex(ValueError,'committed and clean'):m.source_context(ROOT)
