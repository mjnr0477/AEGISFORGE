"""Hash-preconditioned, preview-first source text editing.

Edits are declarative data. This module never imports or executes the project.
All writes flow through the repair transaction engine for backups, journaling,
atomic replacement, post-write verification, rollback and recovery.
"""
from __future__ import annotations

import ast
import difflib
import hashlib
import json
import os
import stat
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from .repairs import (
    MAX_FILES,
    MAX_TOTAL_BYTES,
    RepairProposal,
    _open_directory_chain,
    _open_relative_directory,
    _read_regular_file_at,
    apply_repairs,
)
from .scanner import MAX_FILE_BYTES

PLAN_SCHEMA_VERSION = 1
MAX_EDIT_PLAN_BYTES = 2 * 1024 * 1024
MAX_EDITS = min(MAX_FILES, 100)
MAX_EDIT_BYTES = min(MAX_FILE_BYTES, 1_000_000)
MAX_TOTAL_EDIT_BYTES = min(MAX_TOTAL_BYTES, 10_000_000)
_EDIT_RULE_ID = "AF-EDIT-001"
_HEX = frozenset("0123456789abcdef")
_TEXT_EXTENSIONS = {
    ".py", ".pyw", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".json", ".toml", ".yaml", ".yml", ".xml", ".html", ".htm",
    ".css", ".scss", ".sass", ".md", ".markdown", ".txt", ".rst",
    ".ini", ".cfg", ".conf", ".env", ".sh", ".bash", ".zsh",
    ".go", ".rs", ".java", ".kt", ".kts", ".php", ".rb", ".sql",
    ".tf", ".hcl", ".properties", ".gradle", ".make", ".dockerfile",
}
_TEXT_FILENAMES = {
    "Dockerfile", "Containerfile", "Makefile", "GNUmakefile", "Procfile",
    ".gitignore", ".dockerignore", ".gitattributes", ".editorconfig",
    ".env", ".env.example", ".env.sample", ".npmrc", ".prettierrc",
}


class EditPlanError(ValueError):
    """Raised when an edit plan is ambiguous, unsafe, stale, or malformed."""


@dataclass(frozen=True, slots=True)
class TextEditProposal:
    path: str
    expected_sha256: str
    replacement_sha256: str
    diff: str

    def to_dict(self) -> dict[str, str]:
        return {
            "path": self.path,
            "expected_sha256": self.expected_sha256,
            "replacement_sha256": self.replacement_sha256,
            "diff": self.diff,
        }


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise EditPlanError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _read_plan_bytes(path: str | Path) -> bytes:
    plan_path = Path(path).expanduser()
    try:
        before = plan_path.lstat()
    except OSError as exc:
        raise EditPlanError(f"cannot inspect edit plan: {exc}") from exc
    if not stat.S_ISREG(before.st_mode):
        raise EditPlanError("edit plan must be a regular, non-symlink file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor: int | None = None
    try:
        descriptor = os.open(plan_path, flags)
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino)
        ):
            raise EditPlanError("edit plan changed while opening or is not a regular file")
        if opened.st_size > MAX_EDIT_PLAN_BYTES:
            raise EditPlanError(f"edit plan exceeds {MAX_EDIT_PLAN_BYTES} bytes")
        chunks: list[bytes] = []
        remaining = MAX_EDIT_PLAN_BYTES + 1
        while remaining:
            block = os.read(descriptor, min(65536, remaining))
            if not block:
                break
            chunks.append(block)
            remaining -= len(block)
        raw = b"".join(chunks)
        if len(raw) > MAX_EDIT_PLAN_BYTES:
            raise EditPlanError(f"edit plan exceeds {MAX_EDIT_PLAN_BYTES} bytes")
        after = os.fstat(descriptor)
        if (
            (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns)
            != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
            or len(raw) != after.st_size
        ):
            raise EditPlanError("edit plan changed while being read")
        return raw
    except OSError as exc:
        raise EditPlanError(f"cannot read edit plan: {exc}") from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)


def load_edit_plan(path: str | Path) -> list[dict[str, str]]:
    """Read a strict, bounded JSON edit plan; reject duplicate or unknown fields."""
    try:
        payload = json.loads(
            _read_plan_bytes(path).decode("utf-8"),
            object_pairs_hook=_unique_json_object,
        )
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise EditPlanError(f"invalid UTF-8 JSON edit plan: {type(exc).__name__}") from exc
    if (
        type(payload) is not dict
        or set(payload) != {"schema_version", "edits"}
        or type(payload.get("schema_version")) is not int
        or payload["schema_version"] != PLAN_SCHEMA_VERSION
        or type(payload.get("edits")) is not list
    ):
        raise EditPlanError("edit plan must contain only schema_version and edits; schema_version must equal 1")
    if not 1 <= len(payload["edits"]) <= MAX_EDITS:
        raise EditPlanError(f"edit plan must contain 1 to {MAX_EDITS} edits")
    edits: list[dict[str, str]] = []
    for index, item in enumerate(payload["edits"]):
        if type(item) is not dict or set(item) != {
            "path", "expected_sha256", "find", "replace"
        }:
            raise EditPlanError(f"edit {index} must contain exactly path, expected_sha256, find, and replace")
        if any(type(item[key]) is not str for key in ("path", "expected_sha256", "find", "replace")):
            raise EditPlanError(f"edit {index} fields must all be strings")
        edits.append(dict(item))
    return edits


def _normalize_edit(edit: Mapping[str, Any], index: int) -> dict[str, str]:
    if not isinstance(edit, Mapping) or set(edit) != {
        "path", "expected_sha256", "find", "replace"
    }:
        raise EditPlanError(
            f"edit {index} must contain exactly path, expected_sha256, find, and replace"
        )
    values = {key: edit[key] for key in ("path", "expected_sha256", "find", "replace")}
    if any(type(value) is not str for value in values.values()):
        raise EditPlanError(f"edit {index} fields must all be strings")
    return values


def _validate_relative_path(value: str) -> PurePosixPath:
    if not value or "\x00" in value or "\\" in value or ":" in value:
        raise EditPlanError(f"unsafe edit path: {value!r}")
    relative = PurePosixPath(value)
    if (
        relative.is_absolute()
        or not relative.parts
        or relative.as_posix() != value
        or any(part in {"", ".", ".."} for part in relative.parts)
    ):
        raise EditPlanError(f"edit path must be a canonical in-project relative POSIX path: {value!r}")
    reserved = {".aegisforge", ".git", ".hg", ".svn"}
    if any(part.lower() in reserved for part in relative.parts):
        raise EditPlanError(f"refusing to edit repository/tool metadata: {value!r}")
    return relative


def _validate_candidate_text(path: PurePosixPath, text: str) -> None:
    """Perform non-executing syntax checks where the format is unambiguous."""
    suffix = Path(path.name).suffix.lower()
    if suffix in {".py", ".pyw"}:
        try:
            ast.parse(text, filename=path.as_posix())
        except (SyntaxError, ValueError, TypeError) as exc:
            raise EditPlanError(f"edited Python source does not parse: {path.as_posix()}") from exc
    elif suffix == ".json":
        try:
            json.loads(text)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise EditPlanError(f"edited JSON file is invalid: {path.as_posix()}") from exc


def _validate_text_target(path: PurePosixPath, raw: bytes, info: os.stat_result) -> str:
    if not stat.S_ISREG(info.st_mode):
        raise EditPlanError(f"edit target is not a regular file: {path.as_posix()}")
    if info.st_nlink != 1:
        raise EditPlanError(f"refusing hard-linked edit target: {path.as_posix()}")
    if len(raw) > MAX_EDIT_BYTES:
        raise EditPlanError(f"edit target exceeds {MAX_EDIT_BYTES} bytes: {path.as_posix()}")
    suffix = Path(path.name).suffix.lower()
    if suffix not in _TEXT_EXTENSIONS and path.name not in _TEXT_FILENAMES:
        raise EditPlanError(f"unsupported text-file type: {path.as_posix()}")
    if b"\x00" in raw:
        raise EditPlanError(f"binary/NUL-containing edit target is not supported: {path.as_posix()}")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise EditPlanError(f"edit target is not valid UTF-8 text: {path.as_posix()}") from exc


def _unique_match_count(text: str, needle: str) -> int:
    """Count overlapping occurrences so ambiguous patches are never guessed."""
    if not needle:
        return 0
    return sum(
        1 for position in range(len(text) - len(needle) + 1)
        if text.startswith(needle, position)
    )


def _make_diff(path: str, original: str, replacement: str) -> str:
    return "".join(difflib.unified_diff(
        original.splitlines(keepends=True),
        replacement.splitlines(keepends=True),
        fromfile=f"a/{path}",
        tofile=f"b/{path}",
    ))


def preview_text_edits(
    target: str | Path,
    edits: Sequence[Mapping[str, Any]],
) -> list[TextEditProposal]:
    """Validate edits and return a diff preview without changing project files."""
    if isinstance(edits, (str, bytes)) or not isinstance(edits, Sequence):
        raise EditPlanError("edits must be a sequence of edit objects")
    if not 1 <= len(edits) <= MAX_EDITS:
        raise EditPlanError(f"edit batch must contain 1 to {MAX_EDITS} edits")
    root = Path(target).expanduser().resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"target must be an existing project directory: {root}")

    root_fd = _open_directory_chain(root)
    parent_fds: list[int] = []
    try:
        proposals: list[TextEditProposal] = []
        seen_paths: set[str] = set()
        total_bytes = 0
        for index, raw_edit in enumerate(edits):
            edit = _normalize_edit(raw_edit, index)
            relative = _validate_relative_path(edit["path"])
            normalized = relative.as_posix()
            if normalized in seen_paths:
                raise EditPlanError(f"duplicate edit target: {normalized}")
            seen_paths.add(normalized)

            digest = edit["expected_sha256"]
            if len(digest) != 64 or any(char not in _HEX for char in digest):
                raise EditPlanError(f"edit {index} expected_sha256 must be 64 lowercase hexadecimal characters")
            needle = edit["find"]
            replacement_text = edit["replace"]
            if not needle:
                raise EditPlanError(f"edit {index} find text must not be empty")
            if "\x00" in needle or "\x00" in replacement_text:
                raise EditPlanError(f"edit {index} contains NUL characters")
            try:
                needle_bytes = needle.encode("utf-8")
                replacement_bytes = replacement_text.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise EditPlanError(f"edit {index} contains invalid Unicode text") from exc
            if len(replacement_bytes) > MAX_EDIT_BYTES or len(needle_bytes) > MAX_EDIT_BYTES:
                raise EditPlanError(f"edit {index} find/replace text exceeds {MAX_EDIT_BYTES} bytes")

            parent_fd = _open_relative_directory(root_fd, tuple(relative.parts[:-1]))
            parent_fds.append(parent_fd)
            original_bytes, info = _read_regular_file_at(
                parent_fd, relative.parts[-1], MAX_EDIT_BYTES
            )
            if info.st_nlink != 1:
                raise EditPlanError(f"refusing hard-linked edit target: {normalized}")
            if _sha256(original_bytes) != digest:
                raise EditPlanError(f"stale edit plan: SHA-256 changed for {normalized}")
            original_text = _validate_text_target(relative, original_bytes, info)
            occurrences = _unique_match_count(original_text, needle)
            if occurrences != 1:
                raise EditPlanError(
                    f"edit {index} requires exactly one match in {normalized}; found {occurrences}"
                )
            new_text = original_text.replace(needle, replacement_text, 1)
            if new_text == original_text:
                raise EditPlanError(f"edit {index} makes no change to {normalized}")
            new_bytes = new_text.encode("utf-8")
            if len(new_bytes) > MAX_EDIT_BYTES:
                raise EditPlanError(f"edited file exceeds {MAX_EDIT_BYTES} bytes: {normalized}")
            _validate_candidate_text(relative, new_text)
            total_bytes += len(original_bytes) + len(new_bytes)
            if total_bytes > MAX_TOTAL_EDIT_BYTES:
                raise EditPlanError(f"edit batch exceeds {MAX_TOTAL_EDIT_BYTES} total bytes")
            proposals.append(TextEditProposal(
                path=normalized,
                expected_sha256=digest,
                replacement_sha256=_sha256(new_bytes),
                diff=_make_diff(normalized, original_text, new_text),
            ))
        return proposals
    finally:
        for descriptor in parent_fds:
            os.close(descriptor)
        os.close(root_fd)


def apply_text_edits(
    target: str | Path,
    edits: Sequence[Mapping[str, Any]],
    *,
    approved: bool = False,
    backup_dir: str | Path | None = None,
) -> list[Path]:
    """Apply a previously previewable edit batch through the repair transaction engine."""
    if approved is not True:
        raise PermissionError("controlled source editing requires explicit approval")
    root = Path(target).expanduser().resolve()
    validated = preview_text_edits(root, edits)
    by_path = {item.path: item for item in validated}

    # Rebuild the proposal content from the same strict, unique-match operations.
    # apply_repairs then checks the captured originals again before taking the
    # project lock, and pins inode/content through the atomic replacement phase.
    proposals: list[RepairProposal] = []
    root_fd = _open_directory_chain(root)
    parent_fds: list[int] = []
    try:
        for index, raw_edit in enumerate(edits):
            edit = _normalize_edit(raw_edit, index)
            relative = _validate_relative_path(edit["path"])
            parent_fd = _open_relative_directory(root_fd, tuple(relative.parts[:-1]))
            parent_fds.append(parent_fd)
            original_bytes, info = _read_regular_file_at(
                parent_fd, relative.parts[-1], MAX_EDIT_BYTES
            )
            original_text = _validate_text_target(relative, original_bytes, info)
            if _sha256(original_bytes) != edit["expected_sha256"]:
                raise EditPlanError(f"stale edit plan: SHA-256 changed for {edit['path']}")
            if _unique_match_count(original_text, edit["find"]) != 1:
                raise EditPlanError(f"edit requires exactly one match at apply time: {edit['path']}")
            new_text = original_text.replace(edit["find"], edit["replace"], 1)
            proposal = RepairProposal(
                path=relative.as_posix(),
                rule_ids=(_EDIT_RULE_ID,),
                original=original_text,
                replacement=new_text,
                diff=_make_diff(relative.as_posix(), original_text, new_text),
                expected_sha256=edit["expected_sha256"],
            )
            preview = by_path[proposal.path]
            if (
                preview.expected_sha256 != edit["expected_sha256"]
                or preview.replacement_sha256 != _sha256(new_text.encode("utf-8"))
                or preview.diff != proposal.diff
            ):
                raise EditPlanError(f"edit preview no longer matches apply input: {proposal.path}")
            proposals.append(proposal)
    finally:
        for descriptor in parent_fds:
            os.close(descriptor)
        os.close(root_fd)

    return apply_repairs(root, proposals, backup_dir, _controlled_edits=True)
