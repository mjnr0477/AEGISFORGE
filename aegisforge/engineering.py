"""Local-first project discovery, deterministic engineering plans, and guarded test execution.

Discovery and planning never execute project files. The test runner supports only
Python's standard-library unittest discovery command and requires an explicit
approval flag because project tests are executable code, not inert data.
"""
from __future__ import annotations

import os
import signal
import stat
import subprocess
import sys
import threading
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .scanner import collect_files

DEFAULT_TEST_TIMEOUT_SECONDS = 120
MAX_TEST_TIMEOUT_SECONDS = 300
MAX_TEST_OUTPUT_BYTES = 64 * 1024

MANIFEST_NAMES = {
    "pyproject.toml", "setup.py", "setup.cfg", "requirements.txt", "Pipfile",
    "package.json", "Cargo.toml", "go.mod", "pom.xml", "build.gradle",
    "build.gradle.kts", "composer.json", "Gemfile", "Dockerfile",
    "Containerfile", "Makefile", "CMakeLists.txt",
}


@dataclass(frozen=True, slots=True)
class TestCommand:
    test_id: str
    runner: str
    test_root: str
    command: tuple[str, ...]
    test_files: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "test_id": self.test_id,
            "runner": self.runner,
            "test_root": self.test_root,
            "command": list(self.command),
            "test_files": list(self.test_files),
            "requires_execution_approval": True,
        }


@dataclass(slots=True)
class ProjectProfile:
    project: str
    detected_stacks: list[str]
    manifest_paths: list[str]
    source_file_count: int
    skipped_file_count: int
    extension_counts: dict[str, int]
    entrypoint_candidates: list[str]
    python_test_files: list[str]
    test_commands: list[TestCommand]
    warnings: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "AegisForge",
            "operation": "project_discovery",
            "project": self.project,
            "detected_stacks": list(self.detected_stacks),
            "manifest_paths": list(self.manifest_paths),
            "source_file_count": self.source_file_count,
            "skipped_file_count": self.skipped_file_count,
            "extension_counts": dict(self.extension_counts),
            "entrypoint_candidates": list(self.entrypoint_candidates),
            "python_test_files": list(self.python_test_files),
            "test_commands": [item.to_dict() for item in self.test_commands],
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True, slots=True)
class EngineeringTask:
    task_id: str
    title: str
    description: str
    depends_on: tuple[str, ...] = ()
    status: str = "ready"
    requires_approval: bool = False
    capability: str = "read_only"

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["depends_on"] = list(self.depends_on)
        return result


@dataclass(slots=True)
class EngineeringPlan:
    project: str
    status: str
    profile: ProjectProfile
    tasks: list[EngineeringTask]
    warnings: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "AegisForge",
            "operation": "engineering_plan",
            "project": self.project,
            "status": self.status,
            "profile": self.profile.to_dict(),
            "tasks": [item.to_dict() for item in self.tasks],
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True, slots=True)
class TestRunResult:
    test_id: str
    status: str
    command: tuple[str, ...]
    return_code: int | None
    duration_seconds: float
    started_at: str
    finished_at: str
    output: str
    output_truncated: bool
    timeout_seconds: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "test_id": self.test_id,
            "status": self.status,
            "command": list(self.command),
            "return_code": self.return_code,
            "duration_seconds": self.duration_seconds,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "output": self.output,
            "output_truncated": self.output_truncated,
            "timeout_seconds": self.timeout_seconds,
        }


def _is_python_test(path: Path) -> bool:
    name = path.name.lower()
    return path.suffix.lower() == ".py" and (
        name.startswith("test") or name.endswith("_test.py")
    )


def _manifest_is_regular(root: Path, name: str) -> bool:
    candidate = root / name
    try:
        info = candidate.lstat()
    except OSError:
        return False
    # lstat deliberately rejects symlinks rather than following them.
    import stat
    return stat.S_ISREG(info.st_mode)


def _test_root_for(relative: str) -> str:
    # Discover each containing directory independently. unittest only recurses
    # into importable packages; using the file's parent also supports nested
    # test folders that intentionally omit __init__.py.
    parent = Path(relative).parent.as_posix()
    return parent if parent != "." else "."


def _unittest_discovers_nested_package(
    root: Path,
    parent_root: str,
    child_root: str,
) -> bool:
    """Return whether unittest discovery from parent_root will recurse into child_root."""
    parent_parts = () if parent_root == "." else Path(parent_root).parts
    child_parts = Path(child_root).parts
    if len(child_parts) <= len(parent_parts) or child_parts[:len(parent_parts)] != parent_parts:
        return False

    current = root if parent_root == "." else root.joinpath(*parent_parts)
    for component in child_parts[len(parent_parts):]:
        current = current / component
        marker = current / "__init__.py"
        try:
            info = marker.lstat()
        except OSError:
            return False
        # unittest only descends into package directories. Do not follow a
        # symlinked __init__.py while deciding which suite owns a test file.
        if not stat.S_ISREG(info.st_mode):
            return False
    return True


def _build_test_commands(root: Path, test_files: list[str]) -> list[TestCommand]:
    grouped: dict[str, list[str]] = {}
    for path in test_files:
        grouped.setdefault(_test_root_for(path), []).append(path)

    # unittest recursively discovers tests in package subdirectories. Fold
    # those child paths into the first parent suite that will discover them,
    # otherwise one approval ID can execute files also listed under another
    # suite ID. Directories without __init__.py stay separate because unittest
    # will not descend into them from the parent.
    suites: dict[str, list[str]] = {}
    for test_root in sorted(grouped, key=lambda value: (len(Path(value).parts), value)):
        parent = next((
            suite_root
            for suite_root in suites
            if _unittest_discovers_nested_package(root, suite_root, test_root)
        ), None)
        if parent is None:
            suites[test_root] = list(grouped[test_root])
        else:
            suites[parent].extend(grouped[test_root])

    commands: list[TestCommand] = []
    for test_root, files in sorted(suites.items()):
        # Keep the discovered directory path in the ID. Lossy slugs can
        # collide (for example, "unit tests" and "unit-tests"), which would
        # make an approval identify more than one executable test suite.
        test_id = "python-unittest" if test_root == "." else f"python-unittest:{test_root}"
        commands.append(TestCommand(
            test_id=test_id,
            runner="python-unittest",
            test_root=test_root,
            command=(sys.executable, "-m", "unittest", "discover", "-s", test_root, "-v"),
            test_files=tuple(sorted(files)),
        ))
    return commands


def discover_project(target: str | Path) -> ProjectProfile:
    """Inventory a local project without importing, evaluating, or executing it."""
    root = Path(target).expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(f"target does not exist: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"target must be a directory: {root}")

    paths, skipped, errors = collect_files(root)
    relative_paths = [path.relative_to(root).as_posix() for path in paths]
    manifest_paths = sorted({
        name for name in MANIFEST_NAMES if _manifest_is_regular(root, name)
    } | {
        path for path in relative_paths if Path(path).name in MANIFEST_NAMES
    })
    extension_counts: dict[str, int] = {}
    for path in paths:
        extension = path.suffix.lower() or "(no extension)"
        extension_counts[extension] = extension_counts.get(extension, 0) + 1

    stack_flags: set[str] = set()
    if any(Path(path).suffix.lower() in {".py", ".pyw"} for path in relative_paths) or any(
        name in manifest_paths for name in ("pyproject.toml", "setup.py", "setup.cfg", "requirements.txt", "Pipfile")
    ):
        stack_flags.add("python")
    if any(Path(path).suffix.lower() in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"} for path in relative_paths) or "package.json" in manifest_paths:
        stack_flags.add("javascript-typescript")
    if "Cargo.toml" in manifest_paths or any(Path(path).suffix.lower() == ".rs" for path in relative_paths):
        stack_flags.add("rust")
    if "go.mod" in manifest_paths or any(Path(path).suffix.lower() == ".go" for path in relative_paths):
        stack_flags.add("go")
    if any(name in manifest_paths for name in ("pom.xml", "build.gradle", "build.gradle.kts")) or any(
        Path(path).suffix.lower() in {".java", ".kt", ".kts"} for path in relative_paths
    ):
        stack_flags.add("jvm")
    if "composer.json" in manifest_paths or any(Path(path).suffix.lower() == ".php" for path in relative_paths):
        stack_flags.add("php")
    if "Gemfile" in manifest_paths or any(Path(path).suffix.lower() == ".rb" for path in relative_paths):
        stack_flags.add("ruby")
    if "Dockerfile" in manifest_paths or "Containerfile" in manifest_paths:
        stack_flags.add("containers")

    entrypoint_names = {
        "__main__.py", "main.py", "app.py", "manage.py", "index.js",
        "index.ts", "server.js", "main.go", "main.rs", "Dockerfile",
        "Containerfile",
    }
    entrypoints = sorted(
        path for path in relative_paths if Path(path).name in entrypoint_names
    )
    python_tests = sorted(
        path for path in relative_paths if _is_python_test(Path(path))
    )
    test_commands = _build_test_commands(root, python_tests)

    return ProjectProfile(
        project=root.name,
        detected_stacks=sorted(stack_flags),
        manifest_paths=manifest_paths,
        source_file_count=len(paths),
        skipped_file_count=skipped,
        extension_counts=dict(sorted(extension_counts.items())),
        entrypoint_candidates=entrypoints,
        python_test_files=python_tests,
        test_commands=test_commands,
        warnings=errors,
    )


def build_engineering_plan(target: str | Path) -> EngineeringPlan:
    """Create a deterministic dependency-ordered plan; no project code is run."""
    profile = discover_project(target)
    tasks = [
        EngineeringTask(
            "discover_project", "Discover project structure",
            "Inventory supported files, manifests, likely entrypoints, language markers, and tests.",
        ),
        EngineeringTask(
            "map_python_project", "Map Python structure",
            "Index Python modules, imports, classes, functions, and syntactic call sites without importing source.",
            depends_on=("discover_project",),
            status="ready" if "python" in profile.detected_stacks else "skipped",
        ),
        EngineeringTask(
            "scan_project", "Run static security analysis",
            "Inspect supported source and configuration files; report evidence-backed candidate findings.",
            depends_on=("discover_project",),
        ),
        EngineeringTask(
            "preview_repairs", "Prepare safe repair previews",
            "Generate only built-in deterministic patches; leave all files unchanged until approval.",
            depends_on=("scan_project",),
        ),
    ]
    if profile.test_commands:
        descriptions = [
            f"{item.test_id}: {' '.join(item.command)}" for item in profile.test_commands
        ]
        tasks.append(EngineeringTask(
            "run_project_tests", "Run discovered Python tests",
            "Project tests are executable code. Select a discovered test ID and explicitly approve execution. "
            + "Candidates: " + "; ".join(descriptions),
            depends_on=("discover_project",),
            status="approval_required",
            requires_approval=True,
            capability="execute_project_code",
        ))
    else:
        tasks.append(EngineeringTask(
            "run_project_tests", "Run discovered Python tests",
            "No supported Python unittest files were found. Other test frameworks are currently reported as metadata only.",
            depends_on=("discover_project",),
            status="unavailable",
        ))

    return EngineeringPlan(
        project=profile.project,
        status="incomplete" if profile.warnings else "ready",
        profile=profile,
        tasks=tasks,
        warnings=list(profile.warnings),
    )


def _kill_process_tree(process: subprocess.Popen[bytes]) -> None:
    try:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGKILL)
        else:
            process.kill()
    except ProcessLookupError:
        pass
    except OSError:
        try:
            process.kill()
        except OSError:
            pass


def run_python_tests(
    target: str | Path,
    *,
    test_id: str | None = None,
    approve_execution: bool = False,
    timeout_seconds: int = DEFAULT_TEST_TIMEOUT_SECONDS,
) -> TestRunResult:
    """Run only a discovered stdlib unittest suite after explicit caller approval.

    This is not a sandbox: tests execute with the current user's filesystem and
    network permissions. The runner uses argv without a shell, a reduced
    environment, a timeout and process-group cleanup on POSIX, and a bounded captured output buffer.
    """
    if not approve_execution:
        raise PermissionError(
            "running project tests executes project code; explicit approval is required"
        )
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= MAX_TEST_TIMEOUT_SECONDS:
        raise ValueError(f"timeout_seconds must be an integer from 1 to {MAX_TEST_TIMEOUT_SECONDS}")

    root = Path(target).expanduser().resolve()
    profile = discover_project(root)
    if profile.warnings:
        raise ValueError("test discovery was incomplete; resolve project warnings before execution")
    if not profile.test_commands:
        raise ValueError("no supported Python unittest files were discovered")

    if test_id is None:
        if len(profile.test_commands) != 1:
            available = ", ".join(item.test_id for item in profile.test_commands)
            raise ValueError(f"multiple test suites were found; select one with test_id: {available}")
        selected = profile.test_commands[0]
    else:
        matches = [item for item in profile.test_commands if item.test_id == test_id]
        if not matches:
            available = ", ".join(item.test_id for item in profile.test_commands)
            raise ValueError(f"unknown test_id {test_id!r}; available: {available}")
        selected = matches[0]

    environment = {
        "PATH": os.environ.get("PATH", os.defpath),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        "PYTHONIOENCODING": "utf-8",
    }
    for name in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP"):
        if name in os.environ:
            environment[name] = os.environ[name]

    started = datetime.now(timezone.utc)
    monotonic_start = time.monotonic()
    output = bytearray()
    output_limit_reached = threading.Event()
    process = subprocess.Popen(
        list(selected.command),
        cwd=root,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        shell=False,
        close_fds=True,
        env=environment,
        start_new_session=(os.name == "posix"),
    )
    assert process.stdout is not None

    def collect_output() -> None:
        while True:
            chunk = process.stdout.read(4096)
            if not chunk:
                return
            remaining = MAX_TEST_OUTPUT_BYTES - len(output)
            if remaining > 0:
                output.extend(chunk[:remaining])
            if len(chunk) > remaining:
                output_limit_reached.set()
                return

    reader = threading.Thread(target=collect_output, name="aegisforge-test-output", daemon=True)
    reader.start()
    timed_out = False
    while process.poll() is None:
        elapsed = time.monotonic() - monotonic_start
        if output_limit_reached.is_set():
            _kill_process_tree(process)
            break
        if elapsed >= timeout_seconds:
            timed_out = True
            _kill_process_tree(process)
            break
        time.sleep(0.02)

    try:
        return_code = process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        _kill_process_tree(process)
        return_code = process.wait(timeout=5)
    # A test may return while leaving child processes behind. On POSIX all
    # descendants inherit this isolated process group, so clean it up even
    # after a successful parent exit.
    if os.name == "posix":
        _kill_process_tree(process)
    reader.join(timeout=2)
    try:
        process.stdout.close()
    except OSError:
        pass
    duration = max(0.0, time.monotonic() - monotonic_start)
    finished = datetime.now(timezone.utc)
    rendered_output = bytes(output).decode("utf-8", errors="replace")
    if timed_out:
        status = "timed_out"
    elif output_limit_reached.is_set():
        status = "output_limit"
    elif "Ran 0 tests" in rendered_output:
        status = "no_tests"
    elif return_code == 0:
        status = "passed"
    else:
        status = "failed"

    if output_limit_reached.is_set():
        rendered_output += "\n[output limit reached; process terminated]\n"
    elif timed_out:
        rendered_output += "\n[test timeout reached; process terminated]\n"

    return TestRunResult(
        test_id=selected.test_id,
        status=status,
        command=selected.command,
        return_code=return_code,
        duration_seconds=round(duration, 3),
        started_at=started.isoformat(),
        finished_at=finished.isoformat(),
        output=rendered_output,
        output_truncated=output_limit_reached.is_set(),
        timeout_seconds=timeout_seconds,
    )
