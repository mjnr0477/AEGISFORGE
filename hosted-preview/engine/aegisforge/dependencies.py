"""Dependency inventory and optional OSV.dev vulnerability lookup.

Lockfiles are parsed locally. Network access is opt-in and sends only package
coordinates (ecosystem, name, resolved version), never source files or secrets.
"""
from __future__ import annotations

import json
import os
import re
import stat
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"
MAX_LOCKFILES = 100
MAX_LOCKFILE_BYTES = 5 * 1024 * 1024
MAX_TOTAL_LOCKFILE_BYTES = 50 * 1024 * 1024
MAX_WALK_ENTRIES = 100_000
MAX_WALK_DIRECTORIES = 25_000
MAX_DEPENDENCIES = 5000
BATCH_SIZE = 1000
MAX_ADVISORY_DETAILS = 150
MAX_QUERY_PAGES = 10
MAX_VULNERABILITY_FINDINGS = 20_000
EXCLUDED_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "env", "node_modules",
    "__pycache__", "dist", "build", ".next", ".aegisforge",
}
LOCKFILE_NAMES = {
    "poetry.lock", "pipfile.lock", "package-lock.json",
    "npm-shrinkwrap.json", "cargo.lock", "go.sum", "composer.lock",
    "gemfile.lock", "gradle.lockfile",
}


def is_supported_lockfile(path: Path) -> bool:
    name = path.name.lower()
    return name in LOCKFILE_NAMES or (name.startswith("requirements") and name.endswith(".txt"))


def _safe_text(path: Path) -> str:
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise ValueError("refusing non-regular or symbolic-link lockfile")
    if before.st_size > MAX_LOCKFILE_BYTES:
        raise ValueError(f"lockfile exceeds {MAX_LOCKFILE_BYTES} bytes")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino):
            raise ValueError("refusing a changed lockfile")
        if opened.st_size > MAX_LOCKFILE_BYTES:
            raise ValueError(f"lockfile exceeds {MAX_LOCKFILE_BYTES} bytes")
        chunks, remaining = [], MAX_LOCKFILE_BYTES + 1
        while remaining:
            block = os.read(fd, min(65536, remaining))
            if not block:
                break
            chunks.append(block)
            remaining -= len(block)
        raw = b"".join(chunks)
        if len(raw) > MAX_LOCKFILE_BYTES:
            raise ValueError(f"lockfile exceeds {MAX_LOCKFILE_BYTES} bytes")
        return raw.decode("utf-8", errors="replace")
    finally:
        os.close(fd)


def _dependency(ecosystem: str, name: str, version: str, source: str) -> dict[str, Any] | None:
    name, version = str(name).strip(), str(version).strip()
    if not name or not version or version in {"*", "latest"}:
        return None
    if len(name) > 300 or len(version) > 200:
        return None
    if any(ch in name + version for ch in "\r\n\x00"):
        return None
    return {"ecosystem": ecosystem, "name": name, "version": version, "source": source}


def _parse_requirements(text: str, source: str) -> list[dict[str, Any]]:
    found = []
    pattern = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*==\s*([^\s;#]+)")
    for line in text.splitlines():
        clean = line.split("#", 1)[0].strip()
        if not clean or clean.startswith(("-", "http:", "https:")):
            continue
        match = pattern.match(clean)
        if match:
            item = _dependency("PyPI", match.group(1), match.group(2), source)
            if item:
                found.append(item)
    return found


def _walk_npm_dependencies(node: Any, source: str, found: list[dict[str, Any]]) -> None:
    if not isinstance(node, dict):
        return
    for name, item in node.items():
        if not isinstance(item, dict):
            continue
        version = item.get("version")
        if isinstance(version, str):
            dep = _dependency("npm", name, version, source)
            if dep:
                found.append(dep)
        _walk_npm_dependencies(item.get("dependencies", {}), source, found)


def _parse_npm_lock(data: dict[str, Any], source: str) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    packages = data.get("packages")
    if isinstance(packages, dict):
        for package_path, item in packages.items():
            if not package_path or not package_path.startswith("node_modules/") or not isinstance(item, dict):
                continue
            name = item.get("name")
            if not isinstance(name, str) or not name:
                parts = package_path.split("/")
                try:
                    marker = len(parts) - 1 - parts[::-1].index("node_modules")
                    name = "/".join(parts[marker + 1:])
                except ValueError:
                    continue
            version = item.get("version")
            if isinstance(version, str):
                dep = _dependency("npm", name, version, source)
                if dep:
                    found.append(dep)
    else:
        _walk_npm_dependencies(data.get("dependencies", {}), source, found)
    return found


def _parse_simple_toml_lock(text: str, source: str, ecosystem: str) -> list[dict[str, Any]]:
    """Read name/version pairs from [[package]] lockfile tables without a TOML dependency."""
    found: list[dict[str, Any]] = []
    current: dict[str, str] | None = None
    for line in text.splitlines():
        if line.strip() == "[[package]]":
            if current:
                item = _dependency(ecosystem, current.get("name", ""), current.get("version", ""), source)
                if item:
                    found.append(item)
            current = {}
            continue
        if current is not None:
            match = re.match(r'^\s*(name|version)\s*=\s*"([^"\r\n]+)"', line)
            if match:
                current[match.group(1)] = match.group(2)
    if current:
        item = _dependency(ecosystem, current.get("name", ""), current.get("version", ""), source)
        if item:
            found.append(item)
    return found

def _parse_pipfile_lock(data: dict[str, Any], source: str) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for section in ("default", "develop"):
        entries = data.get(section, {})
        if not isinstance(entries, dict):
            continue
        for name, item in entries.items():
            if not isinstance(item, dict):
                continue
            version = item.get("version", "")
            version = version[2:] if isinstance(version, str) and version.startswith("==") else version
            dep = _dependency("PyPI", name, version, source)
            if dep:
                found.append(dep)
    return found


def _parse_composer_lock(data: dict[str, Any], source: str) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for section in ("packages", "packages-dev"):
        entries = data.get(section, [])
        if not isinstance(entries, list):
            continue
        for item in entries:
            if isinstance(item, dict):
                dep = _dependency("Packagist", item.get("name", ""), item.get("version", ""), source)
                if dep:
                    found.append(dep)
    return found


def _parse_go_sum(text: str, source: str) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[1].endswith("/go.mod"):
            continue
        version = parts[1]
        dep = _dependency("Go", parts[0], version, source)
        if dep:
            found.append(dep)
    return found


def _parse_gemfile_lock(text: str, source: str) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    in_specs = False
    for line in text.splitlines():
        if line.strip() == "specs:":
            in_specs = True
            continue
        if line and not line.startswith(" "):
            in_specs = False
        if in_specs:
            match = re.match(r"^    ([A-Za-z0-9_.-]+) \(([^)]+)\)", line)
            if match:
                dep = _dependency("RubyGems", match.group(1), match.group(2), source)
                if dep:
                    found.append(dep)
    return found


def _parse_gradle_lock(text: str, source: str) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for line in text.splitlines():
        clean = line.strip()
        if not clean or clean.startswith("#") or "=" not in clean:
            continue
        coordinate = clean.split("=", 1)[0]
        parts = coordinate.split(":")
        if len(parts) == 3:
            dep = _dependency("Maven", f"{parts[0]}:{parts[1]}", parts[2], source)
            if dep:
                found.append(dep)
    return found


def _parse_lockfile(path: Path, source: str, text: str) -> list[dict[str, Any]]:
    name = path.name.lower()
    if name.startswith("requirements") and name.endswith(".txt"):
        return _parse_requirements(text, source)
    if name in {"package-lock.json", "npm-shrinkwrap.json"}:
        data = json.loads(text)
        return _parse_npm_lock(data if isinstance(data, dict) else {}, source)
    if name == "pipfile.lock":
        data = json.loads(text)
        return _parse_pipfile_lock(data if isinstance(data, dict) else {}, source)
    if name == "composer.lock":
        data = json.loads(text)
        return _parse_composer_lock(data if isinstance(data, dict) else {}, source)
    if name == "poetry.lock":
        return _parse_simple_toml_lock(text, source, "PyPI")
    if name == "cargo.lock":
        return _parse_simple_toml_lock(text, source, "crates.io")
    if name == "go.sum":
        return _parse_go_sum(text, source)
    if name == "gemfile.lock":
        return _parse_gemfile_lock(text, source)
    if name == "gradle.lockfile":
        return _parse_gradle_lock(text, source)
    return []


def collect_dependencies(target: str | Path) -> dict[str, Any]:
    root = Path(target).expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(f"target does not exist: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"target must be a directory: {root}")

    files: list[Path] = []
    errors: list[str] = []
    entries_seen = 0
    directories_seen = 0
    stop_walk = False
    for current, dirs, names in os.walk(root, followlinks=False):
        directories_seen += 1
        if directories_seen > MAX_WALK_DIRECTORIES:
            errors.append(f"directory traversal limit reached ({MAX_WALK_DIRECTORIES})")
            break
        dirs[:] = sorted(name for name in dirs if name not in EXCLUDED_DIRS and not (Path(current) / name).is_symlink())
        entries_seen += len(dirs) + len(names)
        if entries_seen > MAX_WALK_ENTRIES:
            errors.append(f"directory entry traversal limit reached ({MAX_WALK_ENTRIES})")
            break
        for name in sorted(names):
            path = Path(current) / name
            if not is_supported_lockfile(path):
                continue
            if path.is_symlink():
                errors.append(f"{path.relative_to(root).as_posix()}: symbolic link skipped")
                continue
            files.append(path)
            if len(files) > MAX_LOCKFILES:
                files.pop()
                errors.append(f"lockfile limit reached ({MAX_LOCKFILES})")
                stop_walk = True
                break
        if stop_walk:
            break

    dependencies: dict[tuple[str, str, str], dict[str, Any]] = {}
    read_count = 0
    total_lockfile_bytes = 0
    for path in files:
        rel = path.relative_to(root).as_posix()
        try:
            file_info = path.lstat()
            if not stat.S_ISREG(file_info.st_mode):
                raise ValueError("refusing non-regular or symbolic-link lockfile")
            if total_lockfile_bytes + file_info.st_size > MAX_TOTAL_LOCKFILE_BYTES:
                errors.append(f"aggregate lockfile byte limit reached ({MAX_TOTAL_LOCKFILE_BYTES})")
                break
            parsed = _parse_lockfile(path, rel, _safe_text(path))
            total_lockfile_bytes += file_info.st_size
            read_count += 1
            for item in parsed:
                key_name = re.sub(r"[-_.]+", "-", item["name"]).lower() if item["ecosystem"] == "PyPI" else item["name"]
                key = (item["ecosystem"], key_name, item["version"])
                if key not in dependencies:
                    dependencies[key] = {**item, "sources": [rel]}
                elif rel not in dependencies[key]["sources"]:
                    dependencies[key]["sources"].append(rel)
                if len(dependencies) >= MAX_DEPENDENCIES:
                    errors.append(f"dependency limit reached ({MAX_DEPENDENCIES})")
                    break
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            errors.append(f"{rel}: {exc}")
        if len(dependencies) >= MAX_DEPENDENCIES:
            break

    items = sorted(dependencies.values(), key=lambda item: (item["ecosystem"], item["name"].lower(), item["version"]))
    return {
        "root": str(root),
        "lockfiles_found": len(files),
        "lockfiles_read": read_count,
        "dependency_count": len(items),
        "dependencies": items,
        "errors": errors,
    }


def _post_json(url: str, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
    data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "AegisForge/0.6.0"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        decoded = json.loads(response.read(8 * 1024 * 1024 + 1).decode("utf-8"))
    if not isinstance(decoded, dict):
        raise ValueError("OSV returned an invalid response")
    return decoded


def _get_advisory(vulnerability_id: str, timeout: float) -> dict[str, Any]:
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,120}", vulnerability_id):
        raise ValueError("OSV returned an invalid vulnerability identifier")
    url = OSV_VULN_URL + urllib.parse.quote(vulnerability_id, safe="")
    request = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "AegisForge/0.6.0"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        decoded = json.loads(response.read(2 * 1024 * 1024 + 1).decode("utf-8"))
    if not isinstance(decoded, dict):
        raise ValueError("OSV returned an invalid advisory record")
    return decoded


def query_osv(dependencies: list[dict[str, Any]], timeout: float = 12.0) -> tuple[list[dict[str, Any]], list[str]]:
    """Query OSV.dev with package coordinates only and follow bounded per-query pages."""
    findings: list[dict[str, Any]] = []
    errors: list[str] = []
    advisory_cache: dict[str, dict[str, Any]] = {}

    for offset in range(0, len(dependencies), BATCH_SIZE):
        batch = dependencies[offset:offset + BATCH_SIZE]
        pending = [(index, item, None) for index, item in enumerate(batch)]
        seen_for_dependency: dict[int, set[str]] = {
            index: set() for index in range(len(batch))
        }

        for page_number in range(1, MAX_QUERY_PAGES + 1):
            if not pending:
                break
            queries = []
            for _, dependency, page_token in pending:
                query = {
                    "package": {"name": dependency["name"], "ecosystem": dependency["ecosystem"]},
                    "version": dependency["version"],
                }
                if page_token is not None:
                    query["page_token"] = page_token
                queries.append(query)

            try:
                response = _post_json(OSV_BATCH_URL, {"queries": queries}, timeout)
            except (OSError, urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
                errors.append(f"OSV query failed: {exc}")
                break

            results = response.get("results")
            if not isinstance(results, list) or len(results) != len(pending):
                errors.append("OSV returned a result count that did not match the submitted dependency batch")
                break

            next_pending = []
            for (dependency_index, dependency, _), result in zip(pending, results):
                if not isinstance(result, dict):
                    errors.append(f"OSV returned an invalid result for {dependency['name']} {dependency['version']}")
                    continue

                vulnerabilities = result.get("vulns", [])
                if not isinstance(vulnerabilities, list):
                    errors.append(f"OSV returned an invalid vulnerability list for {dependency['name']} {dependency['version']}")
                    vulnerabilities = []

                seen_ids = seen_for_dependency[dependency_index]
                for vulnerability in vulnerabilities:
                    if not isinstance(vulnerability, dict):
                        continue
                    vuln_id = vulnerability.get("id")
                    if not isinstance(vuln_id, str) or not vuln_id or vuln_id in seen_ids:
                        continue
                    seen_ids.add(vuln_id)

                    record = advisory_cache.get(vuln_id)
                    if record is None and vuln_id not in advisory_cache and len(advisory_cache) < MAX_ADVISORY_DETAILS:
                        try:
                            record = _get_advisory(vuln_id, timeout)
                        except (OSError, urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
                            errors.append(f"Could not load advisory {vuln_id}: {exc}")
                            record = {"id": vuln_id, "summary": "", "details": ""}
                        advisory_cache[vuln_id] = record

                    if record is None:
                        record = {"id": vuln_id, "summary": "", "details": ""}
                    severity = record.get("severity", [])
                    cvss = [
                        entry.get("score") for entry in severity
                        if isinstance(entry, dict) and isinstance(entry.get("score"), str)
                    ] if isinstance(severity, list) else []
                    references = record.get("references", [])
                    urls = [
                        entry.get("url") for entry in references
                        if isinstance(entry, dict) and isinstance(entry.get("url"), str)
                    ] if isinstance(references, list) else []

                    findings.append({
                        "ecosystem": dependency["ecosystem"],
                        "package": dependency["name"],
                        "version": dependency["version"],
                        "sources": dependency.get("sources", [dependency.get("source", "")]),
                        "id": vuln_id,
                        "summary": str(record.get("summary", ""))[:500],
                        "modified": str(vulnerability.get("modified", "")),
                        "severity_vectors": cvss[:3],
                        "references": urls[:4],
                        "url": f"https://osv.dev/vulnerability/{urllib.parse.quote(vuln_id, safe='')}",
                    })
                    if len(findings) >= MAX_VULNERABILITY_FINDINGS:
                        errors.append(f"vulnerability finding limit reached ({MAX_VULNERABILITY_FINDINGS})")
                        return findings, errors

                token = result.get("next_page_token")
                if token is not None:
                    if not isinstance(token, str) or not token or len(token) > 2048 or any(ch in token for ch in "\\r\\n\\x00"):
                        errors.append(f"OSV returned an invalid pagination token for {dependency['name']} {dependency['version']}")
                    else:
                        next_pending.append((dependency_index, dependency, token))

            pending = next_pending
            if pending and page_number == MAX_QUERY_PAGES:
                errors.append(
                    f"OSV pagination stopped at the safety limit of {MAX_QUERY_PAGES} pages; results may be incomplete"
                )

    return findings, errors

def audit_dependencies(target: str | Path, online: bool = False, timeout: float = 12.0) -> dict[str, Any]:
    inventory = collect_dependencies(target)
    findings: list[dict[str, Any]] = []
    errors = list(inventory["errors"])
    if online and inventory["dependencies"]:
        findings, online_errors = query_osv(inventory["dependencies"], timeout=timeout)
        errors.extend(online_errors)
    return {
        "tool": "AegisForge Dependency Audit",
        "input": inventory["root"],
        "database": "OSV.dev" if online else None,
        "online": online,
        "lockfiles_found": inventory["lockfiles_found"],
        "lockfiles_read": inventory["lockfiles_read"],
        "dependency_count": inventory["dependency_count"],
        "dependencies": inventory["dependencies"],
        "findings": findings,
        "errors": errors,
        "limitations": [
            "Only supported lockfiles and exact resolved versions are included; unpinned requirements and manifests are not resolved.",
            "Offline mode inventories dependencies but cannot report current known vulnerabilities.",
            "Online mode contacts OSV.dev and sends only package ecosystem, package name and resolved version; no source code, secrets or local file contents are transmitted.",
            "An OSV match is an advisory lead; confirm affected version ranges, reachability and deployment context before changing dependencies.",
            "Large OSV responses are paginated per dependency with a bounded safety limit; reaching that limit is reported as an incomplete result.",
        ],
    }
