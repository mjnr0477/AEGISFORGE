import contextlib
import io
import json
import unittest
from unittest.mock import patch

from aegisforge import __version__
from aegisforge.cli import main
from aegisforge.doctor import run_doctor


class DoctorTests(unittest.TestCase):
    def test_integrated_health_checks_pass(self):
        report = run_doctor()
        self.assertTrue(report.ok, report.to_dict())
        self.assertEqual(report.version, __version__)
        self.assertEqual(
            {check.name for check in report.checks},
            {
                "python_runtime",
                "safe_scan_file_open",
                "safe_mutation_primitives",
                "browser_assets",
                "local_tool_registry",
                "authority_default_deny",
                "project_pipeline",
            },
        )

    def test_optional_platform_capability_warning_does_not_hide_scan_health(self):
        with patch("aegisforge.doctor._supports_safe_dir_fd_open", return_value=False), patch(
            "aegisforge.doctor._supports_safe_repair_dir_fd", return_value=False
        ):
            report = run_doctor()
        self.assertTrue(report.ok, report.to_dict())
        optional = {
            check.name: check for check in report.checks if not check.required
        }
        self.assertFalse(optional["safe_scan_file_open"].ok)
        self.assertFalse(optional["safe_mutation_primitives"].ok)
        self.assertIn("remain disabled", optional["safe_mutation_primitives"].detail)

    def test_cli_reports_unavailable_optional_capabilities_as_warnings(self):
        output = io.StringIO()
        with patch("aegisforge.doctor._supports_safe_dir_fd_open", return_value=False), patch(
            "aegisforge.doctor._supports_safe_repair_dir_fd", return_value=False
        ), contextlib.redirect_stdout(output):
            result = main(["doctor"])
        self.assertEqual(result, 0)
        self.assertIn("[WARN] safe_mutation_primitives:", output.getvalue())
        self.assertIn("Overall: HEALTHY", output.getvalue())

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
