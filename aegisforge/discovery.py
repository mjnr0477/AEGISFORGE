"""Bounded, read-only project discovery across common software ecosystems.

This module inventories filenames and selected package metadata. It never imports,
executes, installs, or evaluates project code or build scripts.
"""
from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

MAX_FILES = 10_000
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
CI_MARKERS = {".github/workflows", ".gitlab-ci.yml", "Jenkinsfile", "azure-pipelines.yml", ".circleci/config.yml"}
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


def discover_project(target: str | Path) -> ProjectInventory:
    """Inventory a project without following symlinks or executing its contents."""
    root = Path(target).expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"project target is not a directory: {target}")
    result = ProjectInventory(root=".")
    found_markers: set[str] = set()
    package_json: Path | None = None
    stack: list[tuple[Path, int]] = [(root, 0)]

    while stack:
        directory, depth = stack.pop()
        try:
            entries = sorted(os.scandir(directory), key=lambda item: item.name.casefold(), reverse=True)
        except OSError as exc:
            result.warnings.append(f"Cannot read directory {directory.relative_to(root).as_posix() or '.'}: {exc}")
            continue
        for entry in entries:
            if entry.is_symlink():
                continue
            path = Path(entry.path)
            relative = path.relative_to(root).as_posix()
            if entry.is_dir(follow_symlinks=False):
                if entry.name in SKIP_DIRS:
                    continue
                if entry.name.casefold() in TEST_DIRS:
                    result.test_directories.append(relative)
                if entry.name.casefold() in INFRA_MARKERS:
                    result.infrastructure_paths.append(relative)
                if depth < MAX_DEPTH:
                    stack.append((path, depth + 1))
                else:
                    result.truncated = True
                continue
            if not entry.is_file(follow_symlinks=False):
                continue
            result.files_seen += 1
            if result.files_seen > MAX_FILES:
                result.files_seen = MAX_FILES
                result.truncated = True
                stack.clear()
                break

            name = entry.name
            if name in ENTRYPOINTS or (name.startswith("main.") and path.suffix in {".py", ".js", ".ts", ".go", ".rs"}):
                result.entrypoints.append(relative)
            if name in CONTAINER_MARKERS:
                result.container_files.append(relative)
            if name in CI_MARKERS or relative in CI_MARKERS or relative.startswith(".github/workflows/"):
                result.ci_files.append(relative)
            for ecosystem, names in MARKERS.items():
                if name in names or (ecosystem == "dotnet" and path.suffix in names):
                    found_markers.add(relative)
            if name == "package.json" and package_json is None and depth <= 2:
                package_json = path

    for ecosystem, names in MARKERS.items():
        if any(Path(marker).name in names or (ecosystem == "dotnet" and Path(marker).suffix in names) for marker in found_markers):
            result.project_types.append(ecosystem)
    result.project_types = sorted(result.project_types)
    result.markers = sorted(found_markers)
    result.entrypoints = sorted(set(result.entrypoints))
    result.test_directories = sorted(set(result.test_directories))
    result.ci_files = sorted(set(result.ci_files))
    result.container_files = sorted(set(result.container_files))
    result.infrastructure_paths = sorted(set(result.infrastructure_paths))

    if package_json is not None:
        try:
            if package_json.stat().st_size <= MAX_PACKAGE_JSON_BYTES:
                data = json.loads(package_json.read_text(encoding="utf-8"))
                scripts = data.get("scripts", {}) if isinstance(data, dict) else {}
                if isinstance(scripts, dict):
                    result.package_scripts = sorted(
                        key for key, value in scripts.items()
                        if isinstance(key, str) and isinstance(value, str)
                    )
            else:
                result.warnings.append("package.json metadata skipped because it exceeds the size limit.")
        except (OSError, UnicodeError, json.JSONDecodeError):
            result.warnings.append("package.json metadata could not be parsed; its contents were not executed.")
    if result.truncated:
        result.warnings.append(f"Discovery stopped at the safety limit ({MAX_FILES} files or {MAX_DEPTH} directory levels).")
    if not result.project_types:
        result.warnings.append("No supported ecosystem manifest was found; project type is unknown.")
    return result
