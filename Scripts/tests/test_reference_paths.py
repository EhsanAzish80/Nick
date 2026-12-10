import importlib.util
from pathlib import Path
import tempfile
import unittest

path = Path(__file__).parents[1] / "diagnostics/candidate-reference/paths.py"
spec = importlib.util.spec_from_file_location("reference_paths", path)
paths = importlib.util.module_from_spec(spec)
spec.loader.exec_module(paths)


class DiagnosticPathTests(unittest.TestCase):
    def test_outside_root_and_traversal_rejected(self):
        for path in ("/etc/passwd", "/private/tmp/../../etc/passwd", "/"):
            with self.subTest(path=path):
                with self.assertRaises(ValueError):
                    paths.permitted_path(path)

    def test_symlink_escape_rejected(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[2]) as folder:
            link = Path(folder) / "escape.json"
            link.symlink_to("/etc/passwd")
            with self.assertRaises(ValueError):
                paths.permitted_path(link)

    def test_json_files_in_approved_storage(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[2]) as folder:
            file = Path(folder) / "evidence.json"
            file.write_text("{}")
            self.assertEqual(paths.json_input(file), file.resolve())
            other = Path(folder) / "evidence.txt"
            other.write_text("{}")
            with self.assertRaises(ValueError):
                paths.json_input(other)
