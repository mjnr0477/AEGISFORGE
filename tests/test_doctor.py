import contextlib
import io
import json
import unittest

from aegisforge.cli import main
from aegisforge.doctor import run_doctor


class DoctorTests(unittest.TestCase):
    def test_integrated_health_checks_pass(self):
        report = run_doctor()
        self.assertTrue(report.ok, report.to_dict())
        self.assertEqual(report.version, "0.5.0")
        self.assertEqual(
            {check.name for check in report.checks},
            {
                "python_runtime",
                "browser_assets",
                "local_tool_registry",
                "authority_default_deny",
                "project_pipeline",
            },
        )

    def test_cli_json_output_is_machine_readable(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = main(["doctor", "--format", "json"])
        self.assertEqual(result, 0)
        payload = json.loads(output.getvalue())
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["tool"], "AegisForge")

    def test_cli_text_output_reports_overall_health(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = main(["doctor"])
        self.assertEqual(result, 0)
        self.assertIn("Overall: HEALTHY", output.getvalue())


if __name__ == "__main__":
    unittest.main()
