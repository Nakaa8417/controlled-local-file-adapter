import json
import tempfile
import unittest
from pathlib import Path

from clfa.core import (
    ScopeError,
    build_manifest,
    compare_manifests,
    duplicate_groups,
    scan,
    validate_scope,
)


class CoreTests(unittest.TestCase):
    def test_unicode_inventory_and_duplicates(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "مصدر"
            source.mkdir()
            (source / "صورة.txt").write_text("same", encoding="utf-8")
            (source / "copy.txt").write_text("same", encoding="utf-8")
            records, warnings = scan(source, hash_files=True)
            self.assertFalse(warnings)
            self.assertEqual({r.relative_path for r in records}, {"صورة.txt", "copy.txt"})
            self.assertEqual(len(duplicate_groups(records)), 1)

    def test_symlink_is_not_followed(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "source"
            target = base / "target"
            source.mkdir()
            target.mkdir()
            (target / "secret.txt").write_text("outside", encoding="utf-8")
            try:
                (source / "external").symlink_to(target, target_is_directory=True)
            except OSError:
                self.skipTest("Symlinks unavailable")
            records, _ = scan(source, hash_files=True)
            self.assertEqual([(r.relative_path, r.kind) for r in records], [("external", "symlink")])

    def test_output_inside_source_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary)
            with self.assertRaises(ScopeError):
                validate_scope(source, source / "results")

    def test_comparison(self):
        before = {
            "schema_version": "1.0",
            "task_id": "A",
            "records": [
                {"relative_path": "same.txt", "kind": "file", "size_bytes": 1, "sha256": "a"},
                {"relative_path": "gone.txt", "kind": "file", "size_bytes": 2, "sha256": "b"},
            ],
        }
        after = {
            "schema_version": "1.0",
            "task_id": "B",
            "records": [
                {"relative_path": "same.txt", "kind": "file", "size_bytes": 1, "sha256": "a"},
                {"relative_path": "new.txt", "kind": "file", "size_bytes": 3, "sha256": "c"},
            ],
        }
        result = compare_manifests(before, after)
        self.assertEqual(result["only_in_before"], ["gone.txt"])
        self.assertEqual(result["only_in_after"], ["new.txt"])
        self.assertEqual(result["unchanged"], ["same.txt"])

    def test_comparison_uses_mtime_when_hashes_are_absent(self):
        before = {
            "schema_version": "1.0",
            "records": [{"relative_path": "x", "kind": "file", "size_bytes": 4,
                         "modified_utc": "2026-01-01T00:00:00Z", "sha256": None}],
        }
        after = {
            "schema_version": "1.0",
            "records": [{"relative_path": "x", "kind": "file", "size_bytes": 4,
                         "modified_utc": "2026-01-02T00:00:00Z", "sha256": None}],
        }
        self.assertEqual(compare_manifests(before, after)["summary"]["changed"], 1)

    def test_manifest_does_not_disclose_absolute_root(self):
        manifest = build_manifest("T", Path("/private/project"), [], [])
        payload = json.dumps(manifest)
        self.assertNotIn("/private/project", payload)
        self.assertEqual(manifest["source_root_label"], "project")


if __name__ == "__main__":
    unittest.main()

