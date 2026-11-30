"""Local, integrity-checked finding baselines for regression tracking."""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import stat
from pathlib import Path, PurePosixPath
from typing import Any

from . import __version__
from .models import Finding, ScanResult, SEVERITY_ORDER

BASELINE_SCHEMA_VERSION = 1
MAX_BASELINE_BYTES = 20 * 1024 * 1024

def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def _open_destination_directory(path: Path) -> int:
    """Open/create every destination directory component without following symlinks."""
    required = (os.open, os.mkdir, os.rename, os.unlink)
    if (
        not hasattr(os, "O_DIRECTORY")
        or not hasattr(os, "O_NOFOLLOW")
        or any(operation not in os.supports_dir_fd for operation in required)
    ):
        raise RuntimeError(
            "safe baseline writes require descriptor-relative, no-follow filesystem support"
        )

    absolute = Path(os.path.abspath(path))
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    descriptor = os.open(absolute.anchor, flags)
    try:
        for component in absolute.parts[1:]:
            try:
                child = os.open(component, flags, dir_fd=descriptor)
            except FileNotFoundError:
                try:
                    os.mkdir(component, 0o700, dir_fd=descriptor)
                    os.fsync(descriptor)
                except FileExistsError:
                    pass
                child = os.open(component, flags, dir_fd=descriptor)
            if not stat.S_ISDIR(os.fstat(child).st_mode):
                os.close(child)
                raise ValueError(f"baseline destination component is not a directory: {component}")
            os.close(descriptor)
            descriptor = child
        return descriptor
    except Exception:
        os.close(descriptor)
        raise


def _write_atomic_baseline(path: Path, data: bytes) -> None:
    if not path.name or path.name in {".", ".."}:
        raise ValueError("baseline destination must name a file")
    parent_fd = _open_destination_directory(path.parent)
    temporary_name = f".{path.name}.{secrets.token_hex(16)}.tmp"
    descriptor: int | None = None
    try:
        flags = (
            os.O_WRONLY | os.O_CREAT | os.O_EXCL
            | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        )
        descriptor = os.open(temporary_name, flags, 0o600, dir_fd=parent_fd)
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("short write while creating baseline")
            view = view[written:]
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = None
        # On POSIX this atomically replaces an existing file entry, including a
        # symlink, without following the destination or any parent path.
        os.rename(
            temporary_name,
            path.name,
            src_dir_fd=parent_fd,
            dst_dir_fd=parent_fd,
        )
        temporary_name = ""
        os.fsync(parent_fd)
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if temporary_name:
            try:
                os.unlink(temporary_name, dir_fd=parent_fd)
            except FileNotFoundError:
                pass
        os.close(parent_fd)


def _read_bounded_regular_file(path: Path, max_bytes: int) -> bytes:
    """Read a bounded regular file without following a final symlink or blocking on a FIFO."""
    try:
        before = path.lstat()
    except OSError:
        raise
    if not stat.S_ISREG(before.st_mode):
        raise ValueError("baseline input must be a regular file")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(path, flags)
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino)
        ):
            raise ValueError("baseline file changed while opening or is not a regular file")
        if opened.st_size > max_bytes:
            raise ValueError(f"baseline exceeds the {max_bytes}-byte read limit")

        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining:
            block = os.read(descriptor, min(65536, remaining))
            if not block:
                break
            chunks.append(block)
            remaining -= len(block)
        raw = b"".join(chunks)
        if len(raw) > max_bytes:
            raise ValueError(f"baseline exceeds the {max_bytes}-byte read limit")

        after = os.fstat(descriptor)
        before_state = (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns)
        after_state = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
        if before_state != after_state or len(raw) != after.st_size:
            raise ValueError("baseline file changed while being read")
        return raw
    finally:
        os.close(descriptor)


def finding_fingerprint(finding: Finding) -> str:
    """Create a deterministic identity for one exact finding location/evidence."""
    identity = {
        "rule_id": finding.rule_id,
        "path": finding.path,
        "line": finding.line,
        "column": finding.column,
        "evidence": finding.evidence,
    }
    canonical = json.dumps(identity, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

def create_baseline(result: ScanResult, destination: str | Path) -> dict[str, Any]:
    """Write a complete scan as a baseline using an atomic local file replace."""
    if result.errors:
        raise ValueError("cannot create a baseline from an incomplete scan; resolve scan warnings first")
    payload: dict[str, Any] = {
        "tool": "AegisForge",
        "tool_version": __version__,
        "schema_version": BASELINE_SCHEMA_VERSION,
        "project": Path(result.root).name,
        "scanned_files": result.scanned_files,
        "findings": [
            {"fingerprint": finding_fingerprint(item), **item.to_dict()}
            for item in sorted(result.findings, key=lambda value: (value.path, value.line, value.column, value.rule_id))
        ],
    }
    serialized = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    if len(serialized.encode("utf-8")) > MAX_BASELINE_BYTES:
        raise ValueError(f"baseline exceeds the {MAX_BASELINE_BYTES}-byte write limit")
    path = Path(destination).expanduser()
    _write_atomic_baseline(path, serialized.encode("utf-8"))
    return payload

def _finding_from_entry(entry: dict[str, Any]) -> Finding:
    expected = {
        "fingerprint", "rule_id", "severity", "title", "message", "path", "line",
        "column", "evidence", "remediation", "confidence", "cwe",
    }
    if set(entry) != expected:
        raise ValueError("invalid baseline finding fields")
    fingerprint = entry["fingerprint"]
    if not isinstance(fingerprint, str) or len(fingerprint) != 64 or any(char not in "0123456789abcdef" for char in fingerprint.lower()):
        raise ValueError("invalid baseline finding fingerprint")
    finding_data = {key: value for key, value in entry.items() if key != "fingerprint"}
    if not isinstance(finding_data["path"], str) or not finding_data["path"] or "\\" in finding_data["path"] or "\x00" in finding_data["path"]:
        raise ValueError("invalid baseline finding path")
    relative = PurePosixPath(finding_data["path"])
    if not relative.parts or relative.as_posix() != finding_data["path"] or relative.is_absolute() or any(part in {"", ".", ".."} for part in relative.parts):
        raise ValueError("baseline finding path must be a safe relative path")
    if type(finding_data["line"]) is not int or finding_data["line"] < 1:
        raise ValueError("invalid baseline finding line")
    if type(finding_data["column"]) is not int or finding_data["column"] < 1:
        raise ValueError("invalid baseline finding column")
    if not isinstance(finding_data["severity"], str) or finding_data["severity"] not in SEVERITY_ORDER:
        raise ValueError("invalid baseline finding severity")
    for field in ("rule_id", "title", "message", "evidence", "remediation", "confidence"):
        if not isinstance(finding_data[field], str):
            raise ValueError(f"invalid baseline finding {field}")
    if len(finding_data["evidence"]) > 180:
        raise ValueError("baseline finding evidence exceeds the supported limit")
    if finding_data["cwe"] is not None and not isinstance(finding_data["cwe"], str):
        raise ValueError("invalid baseline finding CWE")
    finding = Finding(**finding_data)
    if finding_fingerprint(finding) != fingerprint:
        raise ValueError("baseline finding fingerprint does not match its contents")
    return finding

def load_baseline(source: str | Path) -> dict[str, Any]:
    """Load and validate a baseline, including every finding fingerprint."""
    path = Path(source).expanduser()
    try:
        raw = _read_bounded_regular_file(path, MAX_BASELINE_BYTES)
        payload = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_json_object,
        )
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read baseline: {exc}") from exc
    if not isinstance(payload, dict) or type(payload.get("schema_version")) is not int or payload.get("schema_version") != BASELINE_SCHEMA_VERSION:
        raise ValueError(f"unsupported baseline schema; expected version {BASELINE_SCHEMA_VERSION}")
    if payload.get("tool") != "AegisForge" or not isinstance(payload.get("findings"), list):
        raise ValueError("invalid baseline structure")
    if not isinstance(payload.get("project"), str) or type(payload.get("scanned_files")) is not int or payload["scanned_files"] < 0:
        raise ValueError("invalid baseline metadata")
    seen: set[str] = set()
    for entry in payload["findings"]:
        if not isinstance(entry, dict):
            raise ValueError("invalid baseline finding entry")
        _finding_from_entry(entry)
        fingerprint = entry["fingerprint"]
        if fingerprint in seen:
            raise ValueError("duplicate baseline finding fingerprint")
        seen.add(fingerprint)
    return payload

def compare_with_baseline(result: ScanResult, baseline: dict[str, Any]) -> dict[str, list[Finding]]:
    """Classify current findings as new/known and baseline-only findings as resolved."""
    baseline_by_fingerprint = {entry["fingerprint"]: _finding_from_entry(entry) for entry in baseline["findings"]}
    current_by_fingerprint = {finding_fingerprint(item): item for item in result.findings}
    new = [item for key, item in current_by_fingerprint.items() if key not in baseline_by_fingerprint]
    known = [item for key, item in current_by_fingerprint.items() if key in baseline_by_fingerprint]
    resolved = [item for key, item in baseline_by_fingerprint.items() if key not in current_by_fingerprint]
    return {"new": new, "known": known, "resolved": resolved}
