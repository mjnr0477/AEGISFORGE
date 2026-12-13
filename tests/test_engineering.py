import contextlib
import io
import os
import tempfile
import time
import unittest
from pathlib import Path

from aegisforge.cli import main
from aegisforge.engineering import (
    MAX_TEST_OUTPUT_BYTES,
    build_engineering_plan,
    discover_project,
    run_python_tests,
)


class ProjectDiscoveryTests(unittest.TestCase):
    def test_discovers_manifests_languages_entrypoints_and_python_tests(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "pyproject.toml").write_text("[project]\nname='sample'\n", encoding="utf-8")
            (root / "package.json").write_text('{"name":"sample"}\n', encoding="utf-8")
            (root / "app.py").write_text("def main():\n    return 1\n", encoding="utf-8")
            tests = root / "tests"
            tests.mkdir()
            (tests / "test_app.py").write_text("import unittest\n", encoding="utf-8")

            profile = discover_project(root)

        self.assertIn("python", profile.detected_stacks)
        self.assertIn("javascript-typescript", profile.detected_stacks)
        self.assertIn("pyproject.toml", profile.manifest_paths)
        self.assertIn("package.json", profile.manifest_paths)
        self.assertEqual(profile.entrypoint_candidates, ["app.py"])
        self.assertEqual(profile.python_test_files, ["tests/test_app.py"])
        self.assertEqual(len(profile.test_commands), 1)
        self.assertEqual(profile.test_commands[0].test_root, "tests")
        self.assertEqual(profile.test_commands[0].command[-4:], ("discover", "-s", "tests", "-v"))

    def test_nested_python_test_file_uses_its_real_parent_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            package = root / "src" / "sample"
            package.mkdir(parents=True)
            (package / "test_app.py").write_text("import unittest\\n", encoding="utf-8")
            profile = discover_project(root)
        self.assertEqual(profile.test_commands[0].test_root, "src/sample")
        self.assertEqual(profile.test_commands[0].command[-4:], ("discover", "-s", "src/sample", "-v"))

    def test_nested_test_subdirectories_are_discovered_independently(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            nested = root / "tests" / "unit"
            nested.mkdir(parents=True)
            (nested / "test_app.py").write_text("import unittest\\n", encoding="utf-8")
            profile = discover_project(root)
        self.assertEqual(len(profile.test_commands), 1)
        self.assertEqual(profile.test_commands[0].test_root, "tests/unit")
        self.assertEqual(profile.test_commands[0].test_id, "python-unittest:tests/unit")

    def test_nested_package_tests_belong_to_one_parent_discovery_suite(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            tests = root / "tests"
            package = tests / "unit"
            loose = tests / "loose"
            package.mkdir(parents=True)
            loose.mkdir()
            (tests / "test_root.py").write_text(
                "import unittest\\n"
                "class RootTest(unittest.TestCase):\\n"
                "    def test_root(self): self.assertTrue(True)\\n",
                encoding="utf-8",
            )
            (package / "__init__.py").write_text("", encoding="utf-8")
            (package / "test_nested.py").write_text(
                "import unittest\\n"
                "class NestedTest(unittest.TestCase):\\n"
                "    def test_nested(self): self.assertTrue(True)\\n",
                encoding="utf-8",
            )
            # A non-package directory is not recursively discovered from tests.
            (loose / "test_loose.py").write_text(
                "import unittest\\n"
                "class LooseTest(unittest.TestCase):\\n"
                "    def test_loose(self): self.assertTrue(True)\\n",
                encoding="utf-8",
            )

            profile = discover_project(root)
            by_root = {item.test_root: item for item in profile.test_commands}

            self.assertEqual(set(by_root), {"tests", "tests/loose"})
            self.assertEqual(
                by_root["tests"].test_files,
                ("tests/test_root.py", "tests/unit/test_nested.py"),
            )
            self.assertEqual(
                by_root["tests/loose"].test_files,
                ("tests/loose/test_loose.py",),
            )

            parent_result = run_python_tests(
                root, approve_execution=True, test_id=by_root["tests"].test_id
            )
            loose_result = run_python_tests(
                root, approve_execution=True, test_id=by_root["tests/loose"].test_id
            )
            self.assertEqual(parent_result.status, "passed", parent_result.output)
            self.assertIn("Ran 2 tests", parent_result.output)
            self.assertEqual(loose_result.status, "passed", loose_result.output)
            self.assertIn("Ran 1 test", loose_result.output)

    def test_suite_ids_use_exact_paths_when_folder_slugs_would_collide(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for folder_name in ("unit.tests", "unit-tests"):
                folder = root / folder_name
                folder.mkdir()
                (folder / "test_case.py").write_text(
                    "import unittest\n"
                    "class SelectedSuite(unittest.TestCase):\n"
                    "    def test_selected_suite_runs(self):\n"
                    "        self.assertTrue(True)\n",
                    encoding="utf-8",
                )

            profile = discover_project(root)
            ids_by_root = {
                item.test_root: item.test_id for item in profile.test_commands
            }
            self.assertEqual(ids_by_root["unit.tests"], "python-unittest:unit.tests")
            self.assertEqual(ids_by_root["unit-tests"], "python-unittest:unit-tests")
            self.assertEqual(len(set(ids_by_root.values())), 2)

            for command in profile.test_commands:
                result = run_python_tests(
                    root, approve_execution=True, test_id=command.test_id
                )
                self.assertEqual(
                    result.status,
                    "passed",
                    f"selected {command.test_id!r}; command={result.command!r}; "
                    f"return_code={result.return_code}; output:\n{result.output}",
                )
                self.assertEqual(result.test_id, command.test_id)

    def test_discovery_does_not_execute_project_code(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            marker = root / "executed.txt"
            (root / "app.py").write_text(
                f"from pathlib import Path\nPath({str(marker)!r}).write_text('executed')\n",
                encoding="utf-8",
            )
            discover_project(root)
            self.assertFalse(marker.exists())

    def test_engineering_plan_marks_tests_as_approval_required(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "tests").mkdir()
            (root / "tests" / "test_app.py").write_text("import unittest\n", encoding="utf-8")
            plan = build_engineering_plan(root).to_dict()

        task = next(item for item in plan["tasks"] if item["task_id"] == "run_project_tests")
        self.assertEqual(plan["status"], "ready")
        self.assertEqual(task["status"], "approval_required")
        self.assertTrue(task["requires_approval"])
        self.assertEqual(task["capability"], "execute_project_code")

    def test_plan_skips_python_map_for_non_python_project(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "index.js").write_text("console.log('safe')\n", encoding="utf-8")
            plan = build_engineering_plan(root)
        task = next(item for item in plan.tasks if item.task_id == "map_python_project")
        self.assertEqual(task.status, "skipped")


class GuardedTestExecutionTests(unittest.TestCase):
    def _project_with_test(self, root: Path, test_source: str) -> None:
        tests = root / "tests"
        tests.mkdir()
        (tests / "test_project.py").write_text(test_source, encoding="utf-8")

    def test_execution_requires_explicit_approval(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            marker = root / "executed.txt"
            self._project_with_test(
                root,
                "import unittest\n"
                "from pathlib import Path\n"
                "class ProjectTest(unittest.TestCase):\n"
                "    def test_writes_marker(self):\n"
                f"        Path({str(marker)!r}).write_text('yes')\n",
            )
            with self.assertRaisesRegex(PermissionError, "explicit approval"):
                run_python_tests(root)
            self.assertFalse(marker.exists())

    def test_approved_test_run_executes_the_discovered_suite(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            marker = root / "executed.txt"
            self._project_with_test(
                root,
                "import unittest\n"
                "from pathlib import Path\n"
                "class ProjectTest(unittest.TestCase):\n"
                "    def test_writes_marker(self):\n"
                f"        Path({str(marker)!r}).write_text('yes')\n",
            )
            result = run_python_tests(root, approve_execution=True)
            self.assertEqual(result.status, "passed")
            self.assertEqual(result.return_code, 0)
            self.assertEqual(result.test_id, "python-unittest:tests")
            self.assertTrue(marker.exists())
            self.assertIn("Ran 1 test", result.output)

    def test_failed_suite_returns_nonzero_status(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self._project_with_test(
                root,
                "import unittest\n"
                "class ProjectTest(unittest.TestCase):\n"
                "    def test_fails(self):\n"
                "        self.fail('expected failure')\n",
            )
            result = run_python_tests(root, approve_execution=True)
        self.assertEqual(result.status, "failed")
        self.assertNotEqual(result.return_code, 0)
        self.assertIn("expected failure", result.output)

    def test_timeout_terminates_test_process(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self._project_with_test(
                root,
                "import time\n"
                "import unittest\n"
                "class ProjectTest(unittest.TestCase):\n"
                "    def test_waits(self):\n"
                "        time.sleep(3)\n",
            )
            result = run_python_tests(root, approve_execution=True, timeout_seconds=1)
        self.assertEqual(result.status, "timed_out")
        self.assertLess(result.duration_seconds, 3)

    def test_output_limit_terminates_noisy_test_process(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self._project_with_test(
                root,
                "import unittest\n"
                "class ProjectTest(unittest.TestCase):\n"
                "    def test_prints_too_much(self):\n"
                f"        print('x' * {MAX_TEST_OUTPUT_BYTES + 4096}, flush=True)\n",
            )
            result = run_python_tests(root, approve_execution=True)
        self.assertEqual(result.status, "output_limit")
        self.assertTrue(result.output_truncated)
        self.assertLessEqual(len(result.output.encode("utf-8")), MAX_TEST_OUTPUT_BYTES + 128)

    def test_incomplete_discovery_blocks_execution(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self._project_with_test(root, "import unittest\\n")
            (root / "large.py").write_bytes(b"x" * 1_000_001)
            with self.assertRaisesRegex(ValueError, "discovery was incomplete"):
                run_python_tests(root, approve_execution=True)

    def test_invalid_timeout_is_rejected_before_execution(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self._project_with_test(root, "import unittest\\n")
            with self.assertRaisesRegex(ValueError, "timeout_seconds"):
                run_python_tests(root, approve_execution=True, timeout_seconds=0)

    def test_empty_suite_is_not_reported_as_passed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self._project_with_test(root, "import unittest\n")
            result = run_python_tests(root, approve_execution=True)
        self.assertEqual(result.status, "no_tests", f"runner output: {result.output} (return code: {result.return_code})")
        self.assertIn("Ran 0 tests", result.output)

    @unittest.skipUnless(os.name == "posix", "process-group cleanup is POSIX-specific")
    def test_runner_terminates_children_after_test_parent_exits(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            marker = root / "orphaned.txt"
            child_code = (
                "import time; from pathlib import Path; "
                f"time.sleep(1.0); Path({str(marker)!r}).write_text('orphaned')"
            )
            self._project_with_test(
                root,
                "import subprocess\n"
                "import sys\n"
                "import unittest\n"
                "class ProjectTest(unittest.TestCase):\n"
                "    def test_leaves_child(self):\n"
                f"        subprocess.Popen([sys.executable, '-c', {child_code!r}])\n",
            )
            result = run_python_tests(root, approve_execution=True)
            time.sleep(1.2)
            self.assertEqual(result.status, "passed", f"runner output: {result.output} (return code: {result.return_code})")
            self.assertFalse(marker.exists())

    def test_multiple_suites_require_a_test_id(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for folder in ("tests", "test"):
                (root / folder).mkdir()
                (root / folder / f"test_{folder}.py").write_text("import unittest\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "multiple test suites"):
                run_python_tests(root, approve_execution=True)

    def test_cli_test_preview_does_not_execute_code(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            marker = root / "executed.txt"
            self._project_with_test(
                root,
                "import unittest\n"
                "from pathlib import Path\n"
                "class ProjectTest(unittest.TestCase):\n"
                "    def test_writes_marker(self):\n"
                f"        Path({str(marker)!r}).write_text('yes')\n",
            )
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                status = main(["test", str(root), "--format", "json"])
            self.assertEqual(status, 0)
            self.assertFalse(marker.exists())
            self.assertIn('"status": "preview_only"', output.getvalue())
            self.assertIn('"execution_approval_required": true', output.getvalue())

    def test_cli_plan_json_is_machine_readable(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "app.py").write_text("print('hello')\n", encoding="utf-8")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                status = main(["plan", str(root), "--format", "json"])
        self.assertEqual(status, 0)
        self.assertEqual(__import__("json").loads(output.getvalue())["operation"], "engineering_plan")


if __name__ == "__main__":
    unittest.main()
