"""Conservative, reviewable source repairs. Applying is always explicit."""
from __future__ import annotations

import ast
import difflib
import os
import re
import secrets
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from .scanner import MAX_FILE_BYTES, MAX_FILES, MAX_TOTAL_BYTES, _open_directory_chain, collect_files, read_source_file, scan_directory

DEBUG_ASSIGNMENT_RE = re.compile(r"^(\s*(?:DEBUG|debug)\s*[:=]\s*)(true|1|yes)\b", re.IGNORECASE)

@dataclass(frozen=True, slots=True)
class RepairProposal:
    path: str
    rule_ids: tuple[str, ...]
    original: str
    replacement: str
    diff: str

def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""

def _fix_debug_assignments(text: str) -> tuple[str, bool]:
    changed = False
    def replace(match: re.Match[str]) -> str:
        nonlocal changed
        token = match.group(2)
        normalized = token.lower()
        replacement = {"true": "false", "1": "0", "yes": "no"}[normalized]
        if token.isupper():
            replacement = replacement.upper()
        elif token[:1].isupper():
            replacement = replacement.capitalize()
        changed = True
        return match.group(1) + replacement
    lines = text.splitlines(keepends=True)
    rewritten = [DEBUG_ASSIGNMENT_RE.sub(replace, line, count=1) for line in lines]
    return "".join(rewritten), changed

def _fix_python_tls_verification(text: str) -> tuple[str, bool]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return text, False
    lines = text.splitlines(keepends=True)
    offsets: list[int] = []
    offset = 0
    for line in lines:
        offsets.append(offset)
        offset += len(line.encode("utf-8"))
    source = text.encode("utf-8")
    replacements: list[tuple[int, int]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not _dotted_name(node.func).startswith(("requests.", "httpx.")):
            continue
        for keyword in node.keywords:
            value = keyword.value
            if keyword.arg != "verify" or not isinstance(value, ast.Constant) or value.value is not False:
                continue
            if not hasattr(value, "end_lineno") or not hasattr(value, "end_col_offset"):
                continue
            start = offsets[value.lineno - 1] + value.col_offset
            end = offsets[value.end_lineno - 1] + value.end_col_offset
            if source[start:end] == b"False":
                replacements.append((start, end))
    if not replacements:
        return text, False
    for start, end in sorted(set(replacements), reverse=True):
        source = source[:start] + b"True" + source[end:]
    return source.decode("utf-8"), True

def _repair_text(path: Path, relative_path: str, text: str) -> RepairProposal | None:
    replacement = text
    rule_ids: list[str] = []
    replacement, debug_changed = _fix_debug_assignments(replacement)
    if debug_changed:
        rule_ids.append("AF-CFG-001")
    if path.suffix.lower() in {".py", ".pyw"}:
        replacement, tls_changed = _fix_python_tls_verification(replacement)
        if tls_changed:
            rule_ids.append("AF-PY-003")
    if not rule_ids or replacement == text:
        return None
    diff = "".join(difflib.unified_diff(
        text.splitlines(keepends=True),
        replacement.splitlines(keepends=True),
        fromfile=f"a/{relative_path}",
        tofile=f"b/{relative_path}",
    ))
    return RepairProposal(relative_path, tuple(rule_ids), text, replacement, diff)

def propose_repairs(target: str | Path) -> list[RepairProposal]:
    """Build supported local patch proposals without changing files."""
    root = Path(target).expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(f"Target does not exist: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Target must be a directory: {root}")
    paths, _skipped, errors = collect_files(root)
    if errors:
        raise ValueError("repair preview requires a complete file walk: " + "; ".join(errors[:5]))
    proposals: list[RepairProposal] = []
    for path in paths:
        try:
            text = read_source_file(path, root=root)
        except (OSError, UnicodeError, ValueError):
            continue
        relative_path = path.relative_to(root).as_posix()
        proposal = _repair_text(path, relative_path, text)
        if proposal is not None:
            proposals.append(proposal)
    return proposals

def _reject_symlink_components(root: Path, candidate: Path) -> None:
    try:
        relative = candidate.relative_to(root)
    except ValueError as exc:
        raise RuntimeError("repair path is outside scan root") from exc
    current = root
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise RuntimeError(f"refusing symlink component in repair path: {current}")


def _supports_safe_repair_dir_fd() -> bool:
    required = (os.open, os.mkdir, os.stat, os.unlink, os.rename)
    return (
        all(item in getattr(os, "supports_dir_fd", set()) for item in required)
        and hasattr(os, "O_DIRECTORY")
        and hasattr(os, "O_NOFOLLOW")
    )


def _directory_flags() -> int:
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)


def _open_directory_path(path: Path, *, create: bool) -> int:
    """Open an absolute directory chain without following any component symlink."""
    absolute = Path(os.path.abspath(path))
    fd = os.open(absolute.anchor or os.sep, _directory_flags())
    try:
        for component in absolute.parts[1:]:
            try:
                next_fd = os.open(component, _directory_flags(), dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(component, 0o700, dir_fd=fd)
                    os.fsync(fd)
                except FileExistsError:
                    pass
                next_fd = os.open(component, _directory_flags(), dir_fd=fd)
            os.close(fd)
            fd = next_fd
        return fd
    except OSError as exc:
        os.close(fd)
        raise RuntimeError(
            f"refusing backup directory symlink or unsafe component: {absolute}"
        ) from exc
    except Exception:
        os.close(fd)
        raise


def _open_relative_directory(parent_fd: int, parts: tuple[str, ...], *, create: bool = False) -> int:
    """Open a descendant directory beneath an already-open directory descriptor."""
    fd = os.dup(parent_fd)
    try:
        for component in parts:
            try:
                next_fd = os.open(component, _directory_flags(), dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(component, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                next_fd = os.open(component, _directory_flags(), dir_fd=fd)
            os.close(fd)
            fd = next_fd
        return fd
    except OSError as exc:
        os.close(fd)
        raise RuntimeError(f"refusing unsafe directory component: {component}") from exc
    except Exception:
        os.close(fd)
        raise


def _read_regular_file_at(
    parent_fd: int, name: str, max_bytes: int = MAX_FILE_BYTES
) -> tuple[bytes, os.stat_result]:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(name, flags, dir_fd=parent_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise RuntimeError(f"refusing non-regular repair source: {name}")
        if info.st_size > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} bytes: {name}")
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining:
            block = os.read(fd, min(65536, remaining))
            if not block:
                break
            chunks.append(block)
            remaining -= len(block)
        raw = b"".join(chunks)
        if len(raw) > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} bytes: {name}")
        return raw, info
    finally:
        os.close(fd)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("short write while creating repair artifact")
        view = view[written:]


def _write_new_file_at(
    parent_fd: int, name: str, data: bytes, source_info: os.stat_result
) -> None:
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(name, flags, 0o600, dir_fd=parent_fd)
    try:
        _write_all(fd, data)
        os.fchmod(fd, stat.S_IMODE(source_info.st_mode))
        if os.utime in getattr(os, "supports_fd", set()):
            os.utime(fd, ns=(source_info.st_atime_ns, source_info.st_mtime_ns))
        os.fsync(fd)
    except Exception:
        os.close(fd)
        try:
            os.unlink(name, dir_fd=parent_fd)
        except OSError:
            pass
        raise
    else:
        os.close(fd)


def _atomic_replace_file_at(
    parent_fd: int,
    name: str,
    data: bytes,
    source_info: os.stat_result,
    *,
    expected_info: os.stat_result | None = None,
    expected_bytes: bytes | None = None,
) -> os.stat_result:
    """Write and fsync a sibling temp file, then atomically replace by dirfd."""
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    temporary = f".aegisforge-{secrets.token_hex(12)}.tmp"
    fd = os.open(temporary, flags, 0o600, dir_fd=parent_fd)
    try:
        _write_all(fd, data)
        os.fchmod(fd, stat.S_IMODE(source_info.st_mode))
        if os.utime in getattr(os, "supports_fd", set()):
            os.utime(fd, ns=(source_info.st_atime_ns, source_info.st_mtime_ns))
        os.fsync(fd)
        replacement_info = os.fstat(fd)
    except Exception:
        os.close(fd)
        try:
            os.unlink(temporary, dir_fd=parent_fd)
        except OSError:
            pass
        raise
    else:
        os.close(fd)
    try:
        current_bytes, current_info = _read_regular_file_at(parent_fd, name)
        expected = expected_info or source_info
        if (
            not stat.S_ISREG(current_info.st_mode)
            or (current_info.st_dev, current_info.st_ino)
            != (expected.st_dev, expected.st_ino)
            or (expected_bytes is not None and current_bytes != expected_bytes)
        ):
            raise RuntimeError("repair target changed before atomic replacement")
        os.rename(
            temporary, name,
            src_dir_fd=parent_fd,
            dst_dir_fd=parent_fd,
        )
        return replacement_info
    except Exception:
        try:
            os.unlink(temporary, dir_fd=parent_fd)
        except OSError:
            pass
        raise


def apply_repairs(
    target: str | Path,
    proposals: list[RepairProposal],
    backup_dir: str | Path | None = None,
) -> list[Path]:
    """Apply deterministic repairs with descriptor-relative backups and replacement.

    On platforms without the required descriptor-relative filesystem primitives,
    mutation fails closed rather than falling back to race-prone path-based writes.
    """
    root = Path(target).expanduser().resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"Target must be a directory: {root}")
    if not proposals:
        return []
    if not _supports_safe_repair_dir_fd():
        raise RuntimeError(
            "safe repair writes require descriptor-relative filesystem operations on this platform"
        )
    if len(proposals) > MAX_FILES:
        raise ValueError(f"repair proposal count exceeds {MAX_FILES}")

    root_fd = _open_directory_chain(root)
    parent_fds: list[int] = []
    backup_fd: int | None = None
    validated: list[dict[str, Any]] = []
    written: list[dict[str, Any]] = []
    try:
        total_bytes = 0
        seen_paths: set[str] = set()
        for proposal in proposals:
            relative = PurePosixPath(proposal.path)
            if (
                relative.is_absolute()
                or not relative.parts
                or any(part in {"", ".", ".."} for part in relative.parts)
                or "\\" in proposal.path
                or ":" in proposal.path
            ):
                raise RuntimeError(f"Repair proposal path must be relative and safe: {proposal.path}")
            normalized = relative.as_posix()
            if normalized != proposal.path:
                raise RuntimeError(f"Repair proposal must use a canonical relative path: {proposal.path}")
            if normalized in seen_paths:
                raise RuntimeError(f"Duplicate repair proposal path: {proposal.path}")
            seen_paths.add(normalized)

            parent_fd = _open_relative_directory(root_fd, tuple(relative.parts[:-1]))
            parent_fds.append(parent_fd)
            raw, original_info = _read_regular_file_at(parent_fd, relative.parts[-1])
            total_bytes += len(raw)
            if total_bytes > MAX_TOTAL_BYTES:
                raise ValueError(f"repair source budget exceeds {MAX_TOTAL_BYTES} bytes")
            current = raw.decode("utf-8", errors="replace")
            if current != proposal.original:
                raise RuntimeError(f"Source changed since preview: {proposal.path}")
            candidate = root.joinpath(*relative.parts)
            expected = _repair_text(candidate, normalized, current)
            if (
                expected is None
                or expected.rule_ids != proposal.rule_ids
                or expected.replacement != proposal.replacement
                or expected.diff != proposal.diff
            ):
                raise RuntimeError(f"Repair proposal is not a supported deterministic repair: {proposal.path}")
            validated.append({
                "path": candidate,
                "name": relative.parts[-1],
                "parent_fd": parent_fd,
                "proposal": proposal,
                "original_bytes": raw,
                "original_info": original_info,
                "replacement_bytes": proposal.replacement.encode("utf-8"),
            })

        if backup_dir is None:
            backup_base = root / ".aegisforge" / "backups"
            backup_parent_fd = _open_directory_path(backup_base, create=True)
            try:
                stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
                stamp = f"{stamp}-{secrets.token_hex(4)}"
                os.mkdir(stamp, 0o700, dir_fd=backup_parent_fd)
                os.fsync(backup_parent_fd)
                backup_fd = os.open(stamp, _directory_flags(), dir_fd=backup_parent_fd)
                backup_root = backup_base / stamp
            finally:
                os.close(backup_parent_fd)
        else:
            backup_root = Path(os.path.abspath(Path(backup_dir).expanduser()))
            backup_fd = _open_directory_path(backup_root, create=True)

        backups: list[Path] = []
        for item in validated:
            proposal = item["proposal"]
            relative = PurePosixPath(proposal.path)
            destination_fd = _open_relative_directory(
                backup_fd, tuple(relative.parts[:-1]), create=True
            )
            try:
                _write_new_file_at(
                    destination_fd,
                    relative.parts[-1],
                    item["original_bytes"],
                    item["original_info"],
                )
                os.fsync(destination_fd)
            finally:
                os.close(destination_fd)
            backups.append(backup_root.joinpath(*relative.parts))

        for item in validated:
            current_bytes, current_info = _read_regular_file_at(
                item["parent_fd"], item["name"]
            )
            original_info = item["original_info"]
            if (
                current_bytes != item["original_bytes"]
                or (current_info.st_dev, current_info.st_ino)
                != (original_info.st_dev, original_info.st_ino)
            ):
                raise RuntimeError(f"Source changed before replacement: {item['proposal'].path}")
            replacement_info = _atomic_replace_file_at(
                item["parent_fd"],
                item["name"],
                item["replacement_bytes"],
                original_info,
                expected_bytes=item["original_bytes"],
            )
            item["replacement_info"] = replacement_info
            written.append(item)
            os.fsync(item["parent_fd"])

        verification = scan_directory(root)
        remaining = [
            f"{finding.path}:{finding.line} ({finding.rule_id})"
            for item in validated
            for finding in verification.findings
            if finding.path == item["proposal"].path
            and finding.rule_id in item["proposal"].rule_ids
        ]
        if verification.errors:
            raise RuntimeError(
                "Repair verification scan was incomplete: "
                + "; ".join(verification.errors[:5])
            )
        if remaining:
            raise RuntimeError(
                "Repair verification failed; targeted finding(s) remain: "
                + ", ".join(sorted(set(remaining)))
            )
        return backups
    except BaseException as original_error:
        rollback_errors: list[str] = []
        for item in reversed(written):
            try:
                current_bytes, current_info = _read_regular_file_at(
                    item["parent_fd"], item["name"]
                )
                replacement_info = item["replacement_info"]
                if (
                    current_bytes != item["replacement_bytes"]
                    or (current_info.st_dev, current_info.st_ino)
                    != (replacement_info.st_dev, replacement_info.st_ino)
                ):
                    raise RuntimeError("target changed after repair; refusing unsafe rollback")
                _atomic_replace_file_at(
                    item["parent_fd"],
                    item["name"],
                    item["original_bytes"],
                    item["original_info"],
                    expected_info=replacement_info,
                    expected_bytes=item["replacement_bytes"],
                )
                os.fsync(item["parent_fd"])
            except (OSError, RuntimeError, ValueError) as rollback_error:
                rollback_errors.append(
                    f"{item['proposal'].path}: {type(rollback_error).__name__}"
                )
        if rollback_errors:
            raise RuntimeError(
                f"{original_error}; rollback incomplete: " + "; ".join(rollback_errors)
            ) from original_error
        raise
    finally:
        if backup_fd is not None:
            os.close(backup_fd)
        for parent_fd in parent_fds:
            os.close(parent_fd)
        os.close(root_fd)
