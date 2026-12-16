import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from aegisforge.cli import main


class ControlledEditCliTests(unittest.TestCase):
    def _project_and_plan(self, folder):
        root = Path(folder) / "project"
        root.mkdir()
        source = root / "app.py"
        original = "def answer():\n    return 41\n"
        source.write_text(original, encoding="utf-8")
        plan = Path(folder) / "edit-plan.json"
        plan.write_text(json.dumps({
            "schema_version": 1,
            "edits": [{
                "path": "app.py",
                "expected_sha256": hashlib.sha256(original.encode("utf-8")).hexdigest(),
                "find": "return 41",
                "replace": "return 42",
            }],
        }), encoding="utf-8")
        return root, source, plan, original

    def test_preview_and_unapproved_apply_do_not_write(self):
        with tempfile.TemporaryDirectory() as folder:
            root, source, plan, original = self._project_and_plan(folder)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                result = main(["edit", "preview", str(root), "--plan", str(plan)])
            self.assertEqual(result, 0)
            self.assertIn("+    return 42", output.getvalue())
            self.assertEqual(source.read_text(encoding="utf-8"), original)

            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                result = main(["edit", "apply", str(root), "--plan", str(plan)])
            self.assertEqual(result, 0)
            self.assertIn("Rerun with --approve", output.getvalue())
            self.assertEqual(source.read_text(encoding="utf-8"), original)

    def test_explicit_approval_applies_and_reports_backup(self):
        with tempfile.TemporaryDirectory() as folder:
            root, source, plan, original = self._project_and_plan(folder)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                result = main([
                    "edit", "apply", str(root),
                    "--plan", str(plan),
                    "--approve",
                ])
            self.assertEqual(result, 0)
            self.assertEqual(source.read_text(encoding="utf-8"), "def answer():\n    return 42\n")
            backups = list((root / ".aegisforge" / "backups").rglob("app.py"))
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_text(encoding="utf-8"), original)
            self.assertIn("Applied and verified 1 edit(s)", output.getvalue())

    def test_json_preview_is_one_machine_readable_document(self):
        with tempfile.TemporaryDirectory() as folder:
            root, source, plan, original = self._project_and_plan(folder)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                result = main([
                    "edit", "preview", str(root),
                    "--plan", str(plan),
                    "--format", "json",
                ])
            self.assertEqual(result, 0)
            payload = json.loads(output.getvalue())
            self.assertEqual(payload["status"], "preview_only")
            self.assertFalse(payload["source_project_modified"])
            self.assertEqual(len(payload["changes"]), 1)
            self.assertEqual(source.read_text(encoding="utf-8"), original)


if __name__ == "__main__":
    unittest.main()
