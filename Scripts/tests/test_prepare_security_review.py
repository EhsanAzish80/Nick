"""Exact-commit source preview regressions; synthetic repositories only."""
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('review_packet', Path(__file__).resolve().parents[1] / 'prepare_security_review.py')
packet = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(packet)


class ReviewPacketTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / 'repo'
        self.repo.mkdir()
        self.git('init', '-q')
        (self.repo / 'source.swift').write_text('committed source\n')
        (self.repo / 'test.swift').write_text('synthetic test\n')
        scope = self.repo / packet.SCOPE
        scope.parent.mkdir(parents=True)
        scope.write_text(json.dumps(dict(schema=1, boundaries=[dict(id=name, question='Review this boundary?', source=['source.swift'], tests=['test.swift']) for name in sorted(packet.REQUIRED)])))
        self.commit = self.save()
        self.output = self.root / 'packet'

    def git(self, *args):
        return subprocess.check_output([packet.GIT, '-C', str(self.repo), '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null', *args], stderr=subprocess.DEVNULL).decode().strip()

    def save(self):
        self.git('add', '.')
        self.git('commit', '-qm', 'Synthetic fixture')
        return self.git('rev-parse', 'HEAD')

    def build(self):
        return packet.build_packet(self.repo, self.commit, self.output)

    def rewrite_manifest(self, change):
        path = self.output / 'MANIFEST.json'
        value = json.loads(path.read_text())
        change(value)
        path.write_text(json.dumps(value))

    def test_export_uses_commit_not_dirty_or_untracked_data(self):
        (self.repo / 'source.swift').write_text('dirty content')
        (self.repo / 'private.log').write_text('not exported')
        value = self.build()
        self.assertEqual((self.output / 'source/source.swift').read_text(), 'committed source\n')
        self.assertFalse((self.output / 'source/private.log').exists())
        self.assertFalse(value['ready_to_handoff'])
        self.assertFalse(value['independent_review_complete'])
        self.assertEqual((self.output / 'source/source.swift').stat().st_mode & 0o777, 0o600)
        packet.verify_packet(self.repo, self.commit, self.output)

    def test_local_replace_refs_cannot_change_pinned_commit(self):
        original = self.commit
        (self.repo / "source.swift").write_text("replacement source\n")
        replacement = self.save()
        self.git("replace", original, replacement)
        value = self.build()
        self.assertEqual(value["source_commit"], original)
        self.assertEqual((self.output / "source/source.swift").read_text(), "committed source\n")

    def test_replacement_added_after_export_cannot_change_verification(self):
        self.build()
        (self.repo / "source.swift").write_text("replacement source\n")
        replacement = self.save()
        self.git("replace", self.commit, replacement)
        packet.verify_packet(self.repo, self.commit, self.output)

    def test_tampered_source_and_manifest_cannot_override_git(self):
        self.build()
        (self.output / 'source/source.swift').write_text('changed')
        self.rewrite_manifest(lambda m: m['files'][0].update(sha256='0' * 64))
        with self.assertRaises(ValueError):
            packet.verify_packet(self.repo, self.commit, self.output)

    def test_readiness_missing_evidence_unknown_fields_rejected(self):
        self.build()
        original = (self.output / 'MANIFEST.json').read_text()
        for field, value in [('ready_to_handoff', True), ('missing', []), ('unexpected', 1), ('schema', True)]:
            with self.subTest(field=field):
                (self.output / 'MANIFEST.json').write_text(original)
                self.rewrite_manifest(lambda m: m.update({field: value}))
                with self.assertRaises(ValueError):
                    packet.verify_packet(self.repo, self.commit, self.output)

    def test_duplicate_json_fields_rejected(self):
        self.build()
        path = self.output / 'MANIFEST.json'
        path.write_text(path.read_text().replace('{', '{"schema":1,', 1))
        with self.assertRaises(ValueError):
            packet.verify_packet(self.repo, self.commit, self.output)

    def test_review_instructions_cannot_be_replaced_even_with_new_hash(self):
        self.build()
        (self.output / 'REVIEW.md').write_text('Approved')
        self.rewrite_manifest(lambda m: m.update(review_sha256=packet.hashlib.sha256(b'Approved').hexdigest()))
        with self.assertRaises(ValueError):
            packet.verify_packet(self.repo, self.commit, self.output)

    def test_extra_source_rejected(self):
        self.build()
        (self.output / 'source/extra').write_text('extra')
        with self.assertRaises(ValueError):
            packet.verify_packet(self.repo, self.commit, self.output)

    def test_symlink_escape_rejected(self):
        self.build()
        target = self.output / 'source/source.swift'
        target.unlink()
        target.symlink_to(self.repo / 'source.swift')
        with self.assertRaises(ValueError):
            packet.verify_packet(self.repo, self.commit, self.output)

    def test_linked_metadata_rejected(self):
        self.build()
        target = self.output / "REVIEW.md"
        external = self.root / "instructions.md"
        external.write_bytes(target.read_bytes())
        target.unlink()
        target.symlink_to(external)
        with self.assertRaises(ValueError):
            packet.verify_packet(self.repo, self.commit, self.output)

    def test_tracked_symlink_rejected_before_export(self):
        (self.repo / 'link').symlink_to('source.swift')
        self.commit = self.save()
        with self.assertRaises(ValueError):
            self.build()
        self.assertFalse(self.output.exists())

    def test_secret_filename_rejected_before_export(self):
        (self.repo / 'signing.p12').write_text('fake')
        self.commit = self.save()
        with self.assertRaises(ValueError):
            self.build()
        self.assertFalse(self.output.exists())

    def test_bounds_rejected_before_export(self):
        for name in ['MAX_FILE', 'MAX_TOTAL', 'MAX_FILES']:
            with self.subTest(name=name), patch.object(packet, name, 1):
                with self.assertRaises(ValueError):
                    self.build()
                self.assertFalse(self.output.exists())

    def test_ref_option_and_noncommit_rejected(self):
        for value in ['HEAD', '--help', 'abc', self.commit.upper()]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                packet.tree(self.repo, value)
        blob = self.git('rev-parse', self.commit + ':source.swift')
        with self.assertRaises(ValueError):
            packet.tree(self.repo, blob)

    def test_noncanonical_paths_rejected(self):
        for value in ['', '.', '..', '/root', 'a/../b', 'a//b', './a', 'a\\b', '.git/config', 'a\nb']:
            with self.subTest(value=value), self.assertRaises(ValueError):
                packet.relative(value)

    def test_existing_export_preserved(self):
        self.build()
        original = (self.output / 'MANIFEST.json').read_bytes()
        with self.assertRaises(ValueError):
            self.build()
        self.assertEqual((self.output / 'MANIFEST.json').read_bytes(), original)

    def test_boundary_inventory_must_cover_exact_boundaries_and_real_paths(self):
        path = self.repo / packet.SCOPE
        original = path.read_text()
        for case in ['missing', 'duplicate', 'dangling']:
            value = json.loads(original)
            if case == 'missing':
                value['boundaries'].pop()
            elif case == 'duplicate':
                value['boundaries'][0] = value['boundaries'][1]
            else:
                value['boundaries'][0]['tests'] = ['missing.swift']
            path.write_text(json.dumps(value))
            commit = self.save()
            with self.subTest(case=case), self.assertRaises(ValueError):
                packet.build_packet(self.repo, commit, self.root / case)


if __name__ == '__main__':
    unittest.main()
