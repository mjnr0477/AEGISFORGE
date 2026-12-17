from __future__ import annotations

import unittest
from pathlib import Path

from aegisforge.analyzers import analyze_text
from aegisforge.scanner import SUPPORTED, should_scan


class RoboticsLanguageCoverageTests(unittest.TestCase):
    def test_native_and_robotics_extensions_are_scan_targets(self):
        for suffix in (".c", ".cpp", ".hpp", ".ino", ".rs", ".urdf", ".sdf", ".xacro"):
            with self.subTest(suffix=suffix):
                self.assertIn(suffix, SUPPORTED)
                self.assertTrue(should_scan(Path("firmware/controller" + suffix)))

    def test_cpp_unbounded_memory_apis_are_flagged_as_review_leads(self):
        findings = analyze_text(
            "char out[8];\nstrcpy(out, input);\nsprintf(out, \"%s\", input);\n",
            "firmware/controller.cpp",
        )
        rules = [item.rule_id for item in findings]
        self.assertIn("AF-C-001", rules)
        self.assertTrue(all(item.confidence == "low" for item in findings if item.rule_id == "AF-C-001"))

    def test_cpp_shell_invocation_is_flagged_as_review_lead(self):
        findings = analyze_text(
            "system(command.c_str());\n",
            "robot/launcher.cpp",
        )
        self.assertTrue(any(item.rule_id == "AF-C-002" for item in findings))

    def test_rust_unsafe_block_is_flagged_for_invariant_review(self):
        findings = analyze_text(
            "unsafe { ptr.read(); }\n",
            "robot/controller.rs",
        )
        self.assertTrue(any(item.rule_id == "AF-RS-001" for item in findings))

    def test_comment_only_examples_are_not_reported(self):
        findings = analyze_text(
            "// strcpy(buffer, user_input);\n"
            "/* system(command); */\n"
            "// unsafe { raw_pointer(); }\n",
            "robot/controller.cpp",
        )
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
