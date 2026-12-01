import hashlib
import tempfile
import unittest
from pathlib import Path

from aegisforge.editing import EditPlanError, preview_text_edits


class ControlledEditValidationTests(unittest.TestCase):
    def _edit(self, path, original, find, replacement):
        return {
            "path": path,
            "expected_sha256": hashlib.sha256(original.encode("utf-8")).hexdigest(),
            "find": find,
            "replace": replacement,
        }

    def test_rejects_repository_and_tool_metadata_paths(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            with self.assertRaisesRegex(EditPlanError, "metadata"):
                preview_text_edits(
                    root,
                    [self._edit(".git/config", "x=1", "x=1", "x=2")],
                )
            with self.assertRaisesRegex(EditPlanError, "metadata"):
                preview_text_edits(
                    root,
                    [self._edit(".aegisforge/transactions/a.json", "{}", "{}", "{} ")],
                )

    def test_rejects_invalid_python_and_json_candidates_without_writing(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            python_file = root / "app.py"
            original_python = "value = 1\n"
            python_file.write_text(original_python, encoding="utf-8")
            with self.assertRaisesRegex(EditPlanError, "Python source does not parse"):
                preview_text_edits(
                    root,
                    [self._edit("app.py", original_python, "value = 1", "def broken(:")],
                )
            self.assertEqual(python_file.read_text(encoding="utf-8"), original_python)

            json_file = root / "settings.json"
            original_json = '{"value": 1}\n'
            json_file.write_text(original_json, encoding="utf-8")
            with self.assertRaisesRegex(EditPlanError, "JSON file is invalid"):
                preview_text_edits(
                    root,
                    [self._edit("settings.json", original_json, '"value": 1', '"value": ')],
                )
            self.assertEqual(json_file.read_text(encoding="utf-8"), original_json)


if __name__ == "__main__":
    unittest.main()
