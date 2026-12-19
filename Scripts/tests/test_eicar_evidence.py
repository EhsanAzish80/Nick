import importlib.util
import pathlib
import unittest

path = pathlib.Path(__file__).parents[1] / "diagnostics/candidate-reference/eicar_evidence.py"
spec = importlib.util.spec_from_file_location("eicar_evidence", path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

class EICAREvidenceTests(unittest.TestCase):
    def test_updated_occurrence_requires_exact_fresh_evidence(self):
        row = dict(occurrences=2, paths=["/fixture"], hash="abc", signalUnix=11, lastUnix=11)
        def match(old, current=row):
            return module.matches_eicar(old, current, "/fixture", "abc", 10, 12)
        self.assertTrue(match(dict(occurrences=1)))
        self.assertTrue(match(None))
        self.assertFalse(match(dict(occurrences=2)))
        self.assertFalse(match(dict(occurrences=3)))
        for key, value in [("paths", ["/other"]), ("hash", "wrong"), ("signalUnix", 9), ("lastUnix", 13)]:
            with self.subTest(key=key):
                self.assertFalse(match(dict(occurrences=1), dict(row, **{key: value})))

if __name__ == "__main__":
    unittest.main()
