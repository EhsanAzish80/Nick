import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('overnight_reference', ROOT/'Scripts/diagnostics/candidate-reference/overnight.py')
m = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(m)


class OvernightReferenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def make_run(self):
        capture = self.root/'01-quiet-idle/capture'
        capture.mkdir(parents=True)
        summary = dict(complete=True, stop_reason=None, elapsed_seconds=180,
            cpu_percent=1, peak_footprint_bytes=100, sampled_peak_bytes=90, end_footprint_bytes=80,
            swap_growth_bytes=0, minimum_disk_free_bytes=60*1024**3, reports_before={}, reports_after={},
            process_identity=dict(pid=1, start=2), network_filter=dict(cpu_percent=1))
        (capture/'summary.json').write_text(json.dumps(summary))
        (self.root/'collection-complete.json').write_text(json.dumps(dict(collected=True,smoke_only=True,runs=[{}])))
        return capture, summary

    def test_smoke_is_complete_but_never_a_reference_or_gate_pass(self):
        self.make_run()
        result = m.summarize(self.root, 0, None, True, False)
        self.assertTrue(result['collection_complete'])
        self.assertFalse(result['analysis_complete'])
        self.assertFalse(result['gate_pass'])

    def test_partial_or_failed_campaign_cannot_be_complete(self):
        self.make_run()
        for code, reason, smoke in ((1,None,True),(0,'runtime',True),(0,None,False)):
            self.assertFalse(m.summarize(self.root,code,reason,smoke,False)['collection_complete'])

    def test_collector_safety_reason_is_preserved(self):
        p, s = self.make_run()
        s.update(complete=False,stop_reason='Footprint ceiling')
        (p/'summary.json').write_text(json.dumps(s))
        result=m.summarize(self.root,1,None,True,False)
        self.assertFalse(result['collection_complete'])
        self.assertEqual(result['stop_reason'],'Footprint ceiling')

    def test_modified_kit_and_existing_campaign_rejected(self):
        code=self.root/'code.py';code.write_text('original')
        manifest=dict(code_artifacts=[dict(path=str(code),sha256=m.hashlib.sha256(code.read_bytes()).hexdigest())],output=str(self.root/'new'))
        self.assertEqual(m.verify_kit(manifest),self.root/'new')
        code.write_text('changed')
        with self.assertRaises(ValueError):m.verify_kit(manifest)
        manifest['code_artifacts']=[];(self.root/'new').mkdir()
        with self.assertRaises(ValueError):m.verify_kit(manifest)

    def test_bounded_child_finishes_and_timeout_requests_cleanup(self):
        with (self.root/'console.txt').open('w') as console:
            code,reason=m.supervise([sys.executable,'-IB','-c','print("done")'],console,self.root/'STOP',5)
            self.assertEqual(code,0);self.assertIsNone(reason)
            code,reason=m.supervise([sys.executable,'-IB','-c','import time; time.sleep(.2)'],console,self.root/'STOP',.01)
            self.assertEqual(reason,'Overnight runtime ceiling')
            self.assertTrue((self.root/'STOP').exists())
