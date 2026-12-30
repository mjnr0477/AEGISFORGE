import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aegisforge.discovery import discover_project


class ProjectDiscoveryTests(unittest.TestCase):
    def test_discovers_multiple_ecosystems_and_project_conventions(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "package.json").write_text(json.dumps({
                "name": "sample",
                "scripts": {"test": "node test.js", "build": "node build.js"},
            }), encoding="utf-8")
            (root / "tsconfig.json").write_text("{}", encoding="utf-8")
            (root / "pyproject.toml").write_text("[project]\nname='sample'\n", encoding="utf-8")
            (root / "src").mkdir()
            (root / "src" / "main.ts").write_text("export {}\n", encoding="utf-8")
            (root / "tests").mkdir()
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "ci.yml").write_text("name: ci\n", encoding="utf-8")
            (root / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")

            result = discover_project(root)

            self.assertEqual(result.project_types, ["javascript", "python", "typescript"])
            self.assertIn("src/main.ts", result.entrypoints)
            self.assertIn("tests", result.test_directories)
            self.assertIn(".github/workflows/ci.yml", result.ci_files)
            self.assertIn("Dockerfile", result.container_files)
            self.assertEqual(result.package_scripts, ["build", "test"])
            self.assertEqual(result.files_seen, 6)

    def test_unknown_project_reports_warning(self):
        with tempfile.TemporaryDirectory() as temp:
            result = discover_project(temp)
        self.assertEqual(result.project_types, [])
        self.assertTrue(any("No supported ecosystem" in item for item in result.warnings))

    def test_package_scripts_are_listed_but_never_executed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            marker = root / "should-not-exist"
            script = "python -c \"from pathlib import Path; Path('should-not-exist').touch()\""
            (root / "package.json").write_text(
                json.dumps({"scripts": {"test": script}}), encoding="utf-8"
            )
            result = discover_project(root)
            self.assertEqual(result.package_scripts, ["test"])
            self.assertFalse(marker.exists())

    def test_symlinked_directory_is_not_followed(self):
        with tempfile.TemporaryDirectory() as temp, tempfile.TemporaryDirectory() as outside:
            root = Path(temp)
            external = Path(outside)
            (external / "package.json").write_text('{"scripts":{"test":"unsafe"}}', encoding="utf-8")
            try:
                (root / "linked").symlink_to(external, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("directory symlinks are unavailable")
            result = discover_project(root)
            self.assertNotIn("javascript", result.project_types)
            self.assertEqual(result.package_scripts, [])

    def test_symlinked_package_json_is_not_read(self):
        with tempfile.TemporaryDirectory() as temp, tempfile.TemporaryDirectory() as outside:
            root = Path(temp)
            external = Path(outside) / "package.json"
            external.write_text('{"scripts":{"test":"unsafe"}}', encoding="utf-8")
            try:
                (root / "package.json").symlink_to(external)
            except (OSError, NotImplementedError):
                self.skipTest("file symlinks are unavailable")
            result = discover_project(root)
            self.assertNotIn("javascript", result.project_types)
            self.assertEqual(result.package_scripts, [])

    def test_package_json_read_is_bounded(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "package.json").write_text('{"scripts":{"test":"a very long script"}}', encoding="utf-8")
            with patch("aegisforge.discovery.MAX_PACKAGE_JSON_BYTES", 12):
                result = discover_project(root)
            self.assertTrue(any("size limit" in item for item in result.warnings))
            self.assertEqual(result.package_scripts, [])

    def test_file_limit_is_reported(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "a.py").write_text("print(1)\n", encoding="utf-8")
            (root / "b.py").write_text("print(2)\n", encoding="utf-8")
            with patch("aegisforge.discovery.MAX_FILES", 1):
                result = discover_project(root)
            self.assertTrue(result.truncated)
            self.assertLessEqual(result.files_seen, 1)

    def test_depth_limit_is_reported(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            nested = root / "one" / "two"
            nested.mkdir(parents=True)
            (nested / "package.json").write_text("{}", encoding="utf-8")
            with patch("aegisforge.discovery.MAX_DEPTH", 0):
                result = discover_project(root)
            self.assertTrue(result.truncated)
            self.assertNotIn("javascript", result.project_types)

    def test_refuses_platform_without_safe_descriptor_traversal(self):
        with tempfile.TemporaryDirectory() as temp:
            with patch("aegisforge.discovery._descriptor_traversal_available", return_value=False):
                with self.assertRaisesRegex(RuntimeError, "safe descriptor-relative"):
                    discover_project(temp)


if __name__ == "__main__":
    unittest.main()
