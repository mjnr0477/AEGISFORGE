import json
import tempfile
import unittest
from pathlib import Path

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

    def test_unknown_project_returns_warning_instead_of_guessing(self):
        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / "notes.txt").write_text("hello", encoding="utf-8")
            result = discover_project(temp)
            self.assertEqual(result.project_types, [])
            self.assertTrue(any("unknown" in item for item in result.warnings))

    def test_rejects_non_directory_target(self):
        with tempfile.TemporaryDirectory() as temp:
            file_path = Path(temp) / "file.txt"
            file_path.write_text("x", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "not a directory"):
                discover_project(file_path)

    def test_ignores_dependency_and_build_directories(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "package.json").write_text('{"scripts":{"test":"secret command"}}', encoding="utf-8")
            (root / "node_modules").mkdir()
            (root / "node_modules" / "package.json").write_text("{}", encoding="utf-8")
            result = discover_project(root)
            self.assertEqual(result.files_seen, 1)
            self.assertEqual(result.package_scripts, ["test"])
            self.assertNotIn("node_modules/package.json", result.markers)


if __name__ == "__main__":
    unittest.main()
