import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aegisforge.cli import main


class DependencyCLITests(unittest.TestCase):
    def test_default_command_is_offline_and_prints_inventory(self):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
            output = io.StringIO()
            with patch("aegisforge.dependencies.query_osv") as query:
                with contextlib.redirect_stdout(output):
                    status = main(["deps-audit", folder])
            query.assert_not_called()
            self.assertEqual(status, 0)
            self.assertIn("Resolved dependency versions: 1", output.getvalue())
            self.assertIn("disabled (offline inventory only)", output.getvalue())

    def test_json_report_is_machine_readable(self):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "requirements.txt").write_text("flask==3.0.0\n", encoding="utf-8")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                status = main(["deps-audit", folder, "--format", "json"])
            self.assertEqual(status, 0)
            report = json.loads(output.getvalue())
            self.assertEqual(report["dependency_count"], 1)
            self.assertEqual(report["dependencies"][0]["name"], "flask")
            self.assertFalse(report["online"])


if __name__ == "__main__":
    unittest.main()
