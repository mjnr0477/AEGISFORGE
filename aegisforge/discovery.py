"""Bounded, read-only project discovery across common software ecosystems.

Traversal is descriptor-relative and refuses symlinks, so a path swapped after
enumeration cannot redirect discovery outside the selected project.
"""
from __future__ import annotations

import json
import os
import stat
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

MAX_FILES = 10_000
MAX_DIRECTORIES = 10_000
MAX_DEPTH = 32
MAX_PACKAGE_JSON_BYTES = 256_000
SKIP_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "node_modules", "__pycache__",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", "dist", "build", "target",
    ".next", ".nuxt", ".dart_tool", "vendor", "coverage",
}
MARKERS = {
    "python": {"pyproject.toml", "setup.py", "setup.cfg", "requirements.txt", "Pipfile"},
    "javascript": {"package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"},
    "typescript": {"tsconfig.json"},
    "rust": {"Cargo.toml", "Cargo.lock"},
    "go": {"go.mod", "go.sum"},
    "java": {"pom.xml", "build.gradle", "build.gradle.kts"},
    "kotlin": {"settings.gradle.kts"},
    "dart_flutter": {"pubspec.yaml"},
    "php": {"composer.json"},
    "ruby": {"Gemfile"},
    "dotnet": {".sln", ".csproj", ".fsproj"},
}
ENTRYPOINTS = {
    "main.py", "app.py", "manage.py", "wsgi.py", "asgi.py", "main.js",
    "index.js", "server.js", "main.ts", "index.ts", "server.ts", "main.go",
    "main.rs", "src/main.rs", "lib.rs", "main.dart", "Program.cs",
}
TEST_DIRS = {"test", "tests", "__tests__", "spec"}
CI_MARKERS = {".gitlab-ci.yml", "Jenkinsfile", "azure-pipelines.yml"}
CONTAINER_MARKERS = {"Dockerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}
INFRA_MARKERS = {"terraform", "k8s", "kubernetes", "helm", "pulumi"}


@dataclass(slots=True)
class ProjectInventory:
    root: str
    project_types: list[str] = field(default_factory=list)
    markers: list[str] = field(default_factory=list)
    entrypoints: list[str] = field(default_factory=list)
    test_directories: list[str] = field(default_factory=list)
    ci_files: list[str] = field(default_factory=list)
    container_files: list[str] = field(default_factory=list)
    infrastructure_paths: list[str] = field(default_factory=list)
    package_scripts: list[str] = field(default_factory=list)
    files_seen: int = 0
    truncated: bool = False
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _descriptor_traversal_available() -> bool:
    """Fail closed when the platform cannot pin directories and reject symlinks."""
    return (
        hasattr(os, "O_NOFOLLOW")
        and hasattr(os, "O_DIRECTORY")
        and os.open in getattr(os, "supports_dir_fd", set())
        and os.scandir in getattr(os, "supports_fd", set())
    )


def _directory_flags() -> int:
    return (
        os.O_RDONLY
        | os.O_DIRECTORY
        | os.O_NOFOLLOW
        | getattr(os, "O_CLOEXEC", 0)
    )


def _open_child_directory(parent_fd: int, name: str) -> int:
    fd = os.open(name, _directory_flags(), dir_fd=parent_fd)
    try:
        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError("not a directory")
        return fd
    except Exception:
        os.close(fd)
        raise


def _open_regular_file(parent_fd: int, name: str) -> int:
    flags = (
        os.O_RDONLY
        | os.O_NOFOLLOW
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(name, flags, dir_fd=parent_fd)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file")
        return fd
    except Exception:
        os.close(fd)
        raise


def _package_scripts(fd: int) -> tuple[list[str] | None, str | None]:
    """Read only a bounded package.json from its already-open file descriptor."""
    try:
        info = os.fstat(fd)
        if info.st_size > MAX_PACKAGE_JSON_BYTES:
            return None, "package.json metadata skipped because it exceeds the size limit."
        os.lseek(fd, 0, os.SEEK_SET)
        content = bytearray()
        while len(content) <= MAX_PACKAGE_JSON_BYTES:
            chunk = os.read(fd, min(32_768, MAX_PACKAGE_JSON_BYTES + 1 - len(content)))
            if not chunk:
                break
            content.extend(chunk)
        if len(content) > MAX_PACKAGE_JSON_BYTES:
            return None, "package.json metadata skipped because it exceeds the size limit."
        data = json.loads(content.decode("utf-8"))
        scripts = data.get("scripts", {}) if isinstance(data, dict) else {}
        if not isinstance(scripts, dict):
            return [], None
        return sorted(
            key for key, value in scripts.items()
            if isinstance(key, str) and isinstance(value, str)
        ), None
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None, "package.json metadata could not be parsed; its contents were not executed."


def discover_project(target: str | Path) -> ProjectInventory:
    """Inventory a project without following symlinks or executing its contents.

    On platforms without descriptor-relative, no-follow filesystem operations,
    discovery refuses to run rather than silently using a race-prone traversal.
    """
    if not _descriptor_traversal_available():
        raise RuntimeError("safe descriptor-relative discovery is unavailable on this platform")

    root = Path(target).expanduser().resolve(strict=True)
    if not root.is_dir():
        raise ValueError(f"project target is not a directory: {target}")

    result = ProjectInventory(root=".")
    found_markers: set[str] = set()
    package_scripts: list[str] | None = None
    directories_seen = 1
    directory_fd = os.open(str(root), _directory_flags())
    stack: list[tuple[int, int, str]] = [(directory_fd, 0, ".")]

    stop_traversal = False
    try:
        while stack:
            current_fd, depth, relative_directory = stack.pop()
            try:
                try:
                    with os.scandir(current_fd) as iterator:
                        entries = sorted(iterator, key=lambda item: item.name.casefold())
                except OSError:
                    result.warnings.append(
                        f"Cannot read directory {relative_directory}; its contents were skipped."
                    )
                    continue

                for entry in entries:
                    name = entry.name
                    if not name or name in {".", ".."} or "/" in name or "\\" in name:
                        result.warnings.append("An invalid filesystem entry was skipped.")
                        continue
                    relative = name if relative_directory == "." else f"{relative_directory}/{name}"

                    try:
                        is_directory = entry.is_dir(follow_symlinks=False)
                    except OSError:
                        result.warnings.append(f"Cannot inspect filesystem entry {relative}.")
                        continue

                    if is_directory:
                        if name in SKIP_DIRS:
                            continue
                        if name.casefold() in TEST_DIRS:
                            result.test_directories.append(relative)
                        if name.casefold() in INFRA_MARKERS:
                            result.infrastructure_paths.append(relative)
                        if depth >= MAX_DEPTH or directories_seen >= MAX_DIRECTORIES:
                            result.truncated = True
                            continue
                        try:
                            child_fd = _open_child_directory(current_fd, name)
                        except OSError:
                            result.warnings.append(f"Directory changed or could not be opened safely: {relative}.")
                            continue
                        directories_seen += 1
                        stack.append((child_fd, depth + 1, relative))
                        continue

                    try:
                        file_fd = _open_regular_file(current_fd, name)
                    except OSError:
                        # Symlinks and special files are intentionally ignored.
                        continue

                    try:
                        if result.files_seen >= MAX_FILES:
                            result.truncated = True
                            stop_traversal = True
                            break
                        result.files_seen += 1

                        if name in ENTRYPOINTS or relative in ENTRYPOINTS or (
                            name.startswith("main.")
                            and Path(name).suffix in {".py", ".js", ".ts", ".go", ".rs"}
                        ):
                            result.entrypoints.append(relative)
                        if name in CONTAINER_MARKERS:
                            result.container_files.append(relative)
                        if (
                            name in CI_MARKERS
                            or relative in CI_MARKERS
                            or relative.startswith(".github/workflows/")
                        ):
                            result.ci_files.append(relative)
                        for ecosystem, names in MARKERS.items():
                            if name in names or (ecosystem == "dotnet" and Path(name).suffix in names):
                                found_markers.add(relative)

                        if name == "package.json" and package_scripts is None and depth <= 2:
                            scripts, warning = _package_scripts(file_fd)
                            if warning:
                                result.warnings.append(warning)
                            if scripts is not None:
                                package_scripts = scripts
                    finally:
                        os.close(file_fd)
            finally:
                os.close(current_fd)
            if stop_traversal:
                break
    finally:
        # If a safety limit or unexpected error stopped traversal, close queued FDs.
        for queued_fd, _queued_depth, _queued_path in stack:
            try:
                os.close(queued_fd)
            except OSError:
                pass

    for ecosystem, names in MARKERS.items():
        if any(
            Path(marker).name in names
            or (ecosystem == "dotnet" and Path(marker).suffix in names)
            for marker in found_markers
        ):
            result.project_types.append(ecosystem)
    result.project_types = sorted(result.project_types)
    result.markers = sorted(found_markers)
    result.entrypoints = sorted(set(result.entrypoints))
    result.test_directories = sorted(set(result.test_directories))
    result.ci_files = sorted(set(result.ci_files))
    result.container_files = sorted(set(result.container_files))
    result.infrastructure_paths = sorted(set(result.infrastructure_paths))
    result.package_scripts = package_scripts or []

    if result.truncated:
        result.warnings.append(
            f"Discovery stopped at a safety limit ({MAX_FILES} files, "
            f"{MAX_DIRECTORIES} directories, or {MAX_DEPTH} directory levels)."
        )
    if not result.project_types:
        result.warnings.append("No supported ecosystem manifest was found; project type is unknown.")
    return result
