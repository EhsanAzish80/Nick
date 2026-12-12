import base64
import importlib.util
import json
from pathlib import Path
import unittest
import zlib

path = Path(__file__).parents[1] / "diagnostics/candidate-reference/health.py"
spec = importlib.util.spec_from_file_location("reference_health", path)
health = importlib.util.module_from_spec(spec)
spec.loader.exec_module(health)


def envelope(record):
    raw = json.dumps(record).encode()
    encoder = zlib.compressobj(wbits=-15)
    encoded = encoder.compress(raw) + encoder.flush()
    return dict(_nickHealthFormat="zlib-json-v1", _nickHealthExpandedBytes=len(raw),
                _nickHealthPayload=base64.b64encode(encoded).decode(),
                version=record["version"])


class HealthDecoderTests(unittest.TestCase):
    def test_plain_and_lossless_compressed_health(self):
        record = dict(version="5142", cumulativeLatencyDistributions=dict(counts=[100, 2]))
        self.assertEqual(health.decode(json.dumps(record).encode()), record)
        self.assertEqual(health.decode(json.dumps(envelope(record)).encode()), record)

    def test_bad_sizes_truncation_trailing_data_and_mismatched_visible_fields(self):
        for mode in ("small", "large", "truncated", "trailing", "visible"):
            with self.subTest(mode=mode):
                record = envelope(dict(version="5142", counts=[100, 2]))
                if mode == "small":
                    record[health.SIZE] -= 1
                elif mode == "large":
                    record[health.SIZE] = 131073
                elif mode == "visible":
                    record["version"] = "other"
                else:
                    data = base64.b64decode(record[health.PAYLOAD])
                    data = data[:-1] if mode == "truncated" else data + b"extra"
                    record[health.PAYLOAD] = base64.b64encode(data).decode()
                with self.assertRaises(ValueError):
                    health.decode(json.dumps(record).encode())

    def test_duplicate_fields_and_unknown_envelopes_fail(self):
        with self.assertRaises(ValueError):
            health.decode(b'{"version":"a","version":"b"}')
        with self.assertRaises(ValueError):
            health.decode(b'{"_nickHealthFormat":"unknown"}')

    def test_expanded_observer_record_can_exceed_stored_envelope_limit(self):
        record = dict(version="5142", data="a" * 70000, kernelProcessStart=42)
        self.assertEqual(health.expand_sample(dict(health=record))["data"], "a" * 70000)
        with self.assertRaises(ValueError):
            health.decode(json.dumps(record).encode())

    def test_initial_preflight_observer_metadata_is_preserved(self):
        wrapped = envelope(dict(version="5142", counts=[1]))
        wrapped["kernelProcessStart"] = 42
        result = health.expand_sample(dict(health=wrapped))
        self.assertEqual(result["kernelProcessStart"], 42)
        self.assertEqual(result["counts"], [1])
