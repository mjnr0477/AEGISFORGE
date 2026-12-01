import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aegisforge.editing import (
    EditPlanError,
    apply_text_edits,
    load_edit_plan,
    preview_text_edits,
)


def make_edit(path: str, original: str, find: str, replacement: str) -> dict[str, str]:
    return {
        "path": path,
        "expected_sha256": hashlib.sha256(original.encode("utf-8")).hexdigest(),
        "find": find,
        "replace": replacement,
    }


class ControlledEditingTests(unittest.TestCase):
    def test_preview_is_hash_checked_and_never_changes_source(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "app.py"
            original = "def answer():\n    return 41\n"
            source.write_text(original, encoding="utf-8")
            previews = preview_text_edits(
                root, [make_edit("app.py", original, "return 41", "return 42")]
            )
            self.assertEqual(len(previews), 1)
            self.assertIn("-    return 41", previews[0].diff)
            self.assertIn("+    return 42", previews[0].diff)
            self.assertEqual(source.read_text(encoding="utf-8"), original)
            self.assertEqual(previews[0].expected_sha256, hashlib.sha256(original.encode()).hexdigest())

    def test_apply_requires_explicit_approval(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "app.py"
            original = "value = 1\n"
            source.write_text(original, encoding="utf-8")
            edit = [make_edit("app.py", original, "value = 1", "value = 2")]
            with self.assertRaisesRegex(PermissionError, "explicit approval"):
                apply_text_edits(root, edit)
            self.assertEqual(source.read_text(encoding="utf-8"), original)

    def test_apply_creates_backup_and_verifies_exact_replacement(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "app.py"
            original = "def answer():\n    return 41\n"
            source.write_text(original, encoding="utf-8")
            backups = apply_text_edits(
                root,
                [make_edit("app.py", original, "return 41", "return 42")],
                approved=True,
            )
            self.assertEqual(source.read_text(encoding="utf-8"), "def answer():\n    return 42\n")
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_text(encoding="utf-8"), original)
            self.assertEqual(list((root / ".aegisforge" / "transactions").glob("*.json")), [])

    def test_stale_sha256_is_rejected_before_writing(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "app.py"
            source.write_text("value = 2\n", encoding="utf-8")
            edit = make_edit("app.py", "value = 1\n", "value = 1", "value = 3")
            with self.assertRaisesRegex(EditPlanError, "stale edit plan"):
                preview_text_edits(root, [edit])
            self.assertEqual(source.read_text(encoding="utf-8"), "value = 2\n")

    def test_requires_exactly_one_search_match(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "app.py"
            original = "value = 1\nvalue = 1\n"
            source.write_text(original, encoding="utf-8")
            with self.assertRaisesRegex(EditPlanError, "exactly one match"):
                preview_text_edits(root, [make_edit("app.py", original, "value = 1", "value = 2")])
            self.assertEqual(source.read_text(encoding="utf-8"), original)

    def test_rejects_overlapping_matches_as_ambiguous(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "app.py"
            original = 'value = "aaa"\\n'
            source.write_text(original, encoding="utf-8")
            with self.assertRaisesRegex(EditPlanError, "exactly one match"):
                preview_text_edits(
                    root,
                    [make_edit("app.py", original, "aa", "bb")],
                )
            self.assertEqual(source.read_text(encoding="utf-8"), original)

    def test_rejects_empty_match_and_noop_replacement(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "app.py"
            original = "value = 1\n"
            source.write_text(original, encoding="utf-8")
            with self.assertRaisesRegex(EditPlanError, "must not be empty"):
                preview_text_edits(root, [make_edit("app.py", original, "", "x")])
            with self.assertRaisesRegex(EditPlanError, "makes no change"):
                preview_text_edits(root, [make_edit("app.py", original, "value = 1", "value = 1")])

    def test_rejects_traversal_absolute_noncanonical_and_duplicate_paths(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "app.py"
            original = "value = 1\n"
            source.write_text(original, encoding="utf-8")
            for path in ("../outside.py", "/tmp/outside.py", "./app.py", "nested\\app.py", "C:app.py"):
                with self.subTest(path=path):
                    with self.assertRaises(EditPlanError):
                        preview_text_edits(root, [make_edit(path, original, "value = 1", "value = 2")])
            duplicate = make_edit("app.py", original, "value = 1", "value = 2")
            with self.assertRaisesRegex(EditPlanError, "duplicate edit target"):
                preview_text_edits(root, [duplicate, duplicate])

    def test_rejects_unsupported_binary_nul_and_invalid_utf8_files(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            unsupported = root / "image.bin"
            unsupported.write_bytes(b"plain text")
            with self.assertRaisesRegex(EditPlanError, "unsupported text-file type"):
                preview_text_edits(root, [make_edit("image.bin", "plain text", "plain", "safe")])
            binary = root / "bad.py"
            binary.write_bytes(b"print('x')\x00")
            with self.assertRaisesRegex(EditPlanError, "binary/NUL"):
                preview_text_edits(root, [{
                    "path": "bad.py",
                    "expected_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                    "find": "x",
                    "replace": "y",
                }])
            binary.write_bytes(b"\xff\xfe")
            with self.assertRaisesRegex(EditPlanError, "valid UTF-8"):
                preview_text_edits(root, [{
                    "path": "bad.py",
                    "expected_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                    "find": "x",
                    "replace": "y",
                }])

    def test_rejects_symlink_and_hard_link_targets(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            root = base / "project"
            outside = base / "outside"
            root.mkdir()
            outside.mkdir()
            outside_file = outside / "app.py"
            outside_file.write_text("value = 1\n", encoding="utf-8")
            symlink = root / "linked.py"
            try:
                symlink.symlink_to(outside_file)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks are unavailable")
            with self.assertRaises((OSError, RuntimeError, EditPlanError)):
                preview_text_edits(root, [make_edit("linked.py", "value = 1\n", "value = 1", "value = 2")])

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "app.py"
            alias = root / "alias.py"
            original = "value = 1\n"
            source.write_text(original, encoding="utf-8")
            try:
                os.link(source, alias)
            except (OSError, NotImplementedError):
                self.skipTest("hard links are unavailable")
            with self.assertRaisesRegex(EditPlanError, "hard-linked"):
                preview_text_edits(root, [make_edit("app.py", original, "value = 1", "value = 2")])

    def test_duplicate_json_keys_and_unknown_plan_fields_are_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            plan = Path(folder) / "plan.json"
            plan.write_text(
                '{"schema_version":1,"edits":[],"edits":[]}',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(EditPlanError, "duplicate JSON key"):
                load_edit_plan(plan)
            plan.write_text('{"schema_version":1,"edits":[],"commands":["python"]}', encoding="utf-8")
            with self.assertRaisesRegex(EditPlanError, "only schema_version and edits"):
                load_edit_plan(plan)

    def test_incomplete_post_write_scan_rolls_back_edit(self):
        from aegisforge.models import ScanResult

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "app.py"
            original = "value = 1\n"
            source.write_text(original, encoding="utf-8")
            incomplete = ScanResult(str(root), 1, 0, [], ["simulated scan failure"])
            with patch("aegisforge.repairs.scan_directory", return_value=incomplete):
                with self.assertRaisesRegex(RuntimeError, "verification scan was incomplete"):
                    apply_text_edits(
                        root,
                        [make_edit("app.py", original, "value = 1", "value = 2")],
                        approved=True,
                    )
            self.assertEqual(source.read_text(encoding="utf-8"), original)


if __name__ == "__main__":
    unittest.main()
