"""Conservative, reviewable source repairs. Applying is always explicit."""
from __future__ import annotations

import ast
import difflib
import hashlib
import json
import os
import re
import secrets
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

try:
    import fcntl
except ImportError:  # pragma: no cover - repair writes fail closed without flock
    fcntl = None

from .scanner import MAX_FILE_BYTES, MAX_FILES, MAX_TOTAL_BYTES, _open_directory_chain, collect_files, read_source_file, scan_directory

DEBUG_ASSIGNMENT_RE = re.compile(r"^(\s*(?:DEBUG|debug)\s*[:=]\s*)(true|1|yes)\b", re.IGNORECASE)

@dataclass(frozen=True, slots=True)
class RepairProposal:
    path: str
    rule_ids: tuple[str, ...]
    original: str
    replacement: str
    diff: str
    expected_sha256: str | None = None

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
    required_dir_fd = (os.open, os.mkdir, os.stat, os.unlink, os.rename, os.rmdir)
    return (
        fcntl is not None
        and all(item in getattr(os, "supports_dir_fd", set()) for item in required_dir_fd)
        and os.listdir in getattr(os, "supports_fd", set())
        and hasattr(os, "O_DIRECTORY")
        and hasattr(os, "O_NOFOLLOW")
    )


def _acquire_repair_lock(root_fd: int) -> int:
    """Serialize apply/recovery operations for one project directory."""
    if fcntl is None:
        raise RuntimeError("safe repair locking is unavailable on this platform")
    aegis_fd = _open_relative_directory(root_fd, (".aegisforge",), create=True)
    try:
        flags = (
            os.O_RDWR
            | os.O_CREAT
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        lock_fd = os.open("repair.lock", flags, 0o600, dir_fd=aegis_fd)
        try:
            info = os.fstat(lock_fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or (hasattr(os, "getuid") and info.st_uid != os.getuid())
                or (stat.S_IMODE(info.st_mode) & 0o077)
            ):
                raise RuntimeError(
                    "repair lock must be a private, single-link regular file owned by this user"
                )
            os.fsync(aegis_fd)
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            return lock_fd
        except Exception:
            os.close(lock_fd)
            raise
    finally:
        os.close(aegis_fd)


def _release_repair_lock(lock_fd: int) -> None:
    try:
        if fcntl is not None:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
    finally:
        os.close(lock_fd)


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
                    os.fsync(fd)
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



MAX_REPAIR_JOURNAL_BYTES = 16 * 1024 * 1024


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build a JSON object while rejecting ambiguous duplicate keys."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def _loads_repair_journal(raw: bytes) -> Any:
    """Decode a transaction journal with duplicate-key rejection at every depth."""
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_json_object)


def _write_json_file_at(parent_fd: int, name: str, payload: dict[str, Any]) -> None:
    """Persist a bounded transaction manifest using an exclusive temp + rename."""
    raw = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    if len(raw) > MAX_REPAIR_JOURNAL_BYTES:
        raise ValueError("repair transaction journal exceeds the size limit")
    flags = (
        os.O_WRONLY | os.O_CREAT | os.O_EXCL
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    temporary = f".{name}.{secrets.token_hex(12)}.tmp"
    fd = os.open(temporary, flags, 0o600, dir_fd=parent_fd)
    try:
        _write_all(fd, raw)
        os.fsync(fd)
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
        os.rename(temporary, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        os.fsync(parent_fd)
    except Exception:
        try:
            os.unlink(temporary, dir_fd=parent_fd)
        except OSError:
            pass
        raise


def _remove_tree_at(parent_fd: int, name: str) -> None:
    """Remove one transaction-owned tree without following symlinks."""
    child_fd = os.open(name, _directory_flags(), dir_fd=parent_fd)
    try:
        for child in os.listdir(child_fd):
            info = os.stat(child, dir_fd=child_fd, follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode):
                _remove_tree_at(child_fd, child)
            else:
                os.unlink(child, dir_fd=child_fd)
        os.fsync(child_fd)
    finally:
        os.close(child_fd)
    os.rmdir(name, dir_fd=parent_fd)
    os.fsync(parent_fd)


def _cleanup_recovery_backup(root_fd: int, transaction_id: str) -> None:
    """Remove one private recovery backup tree and its empty parent if possible."""
    aegis_fd = _open_relative_directory(root_fd, (".aegisforge",))
    try:
        try:
            recovery_fd = os.open("recovery", _directory_flags(), dir_fd=aegis_fd)
        except FileNotFoundError:
            return
        try:
            try:
                _remove_tree_at(recovery_fd, transaction_id)
            except FileNotFoundError:
                pass
            os.fsync(recovery_fd)
        finally:
            os.close(recovery_fd)
        try:
            os.rmdir("recovery", dir_fd=aegis_fd)
            os.fsync(aegis_fd)
        except OSError:
            # Other pending transactions may still own entries in this directory.
            pass
    finally:
        os.close(aegis_fd)


def _validate_journal(
    journal: Any, transaction_id: str
) -> tuple[tuple[str, ...], list[dict[str, str]], str]:
    if not isinstance(journal, dict) or journal.get("version") != 1:
        raise RuntimeError(f"unsupported repair transaction journal: {transaction_id}")
    if journal.get("transaction_id") != transaction_id:
        raise RuntimeError(f"repair transaction identity mismatch: {transaction_id}")
    phase = journal.get("phase", "pending")
    if phase not in ("pending", "committed"):
        raise RuntimeError(f"invalid repair transaction phase: {transaction_id}")
    backup_root = journal.get("backup_root")
    if not isinstance(backup_root, str):
        raise RuntimeError(f"invalid recovery backup location: {transaction_id}")
    backup_parts = PurePosixPath(backup_root)
    if (
        backup_parts.is_absolute()
        or backup_parts.as_posix() != backup_root
        or len(backup_parts.parts) != 3
        or backup_parts.parts[:2] not in {
            (".aegisforge", "backups"),
            (".aegisforge", "recovery"),
        }
        or backup_parts.parts[2] != transaction_id
    ):
        raise RuntimeError(f"unsafe recovery backup location: {transaction_id}")
    entries = journal.get("entries")
    if not isinstance(entries, list) or not entries or len(entries) > MAX_FILES:
        raise RuntimeError(f"invalid repair transaction entries: {transaction_id}")
    clean_entries: list[dict[str, str]] = []
    seen: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise RuntimeError(f"invalid repair transaction entry: {transaction_id}")
        path = entry.get("path")
        original = entry.get("original_sha256")
        replacement = entry.get("replacement_sha256")
        if not isinstance(path, str):
            raise RuntimeError(f"invalid repair transaction path: {transaction_id}")
        relative = PurePosixPath(path)
        if (
            not relative.parts
            or relative.is_absolute()
            or relative.as_posix() != path
            or any(part in {"", ".", ".."} for part in relative.parts)
            or "\\" in path
            or ":" in path
            or path in seen
        ):
            raise RuntimeError(f"unsafe or duplicate repair transaction path: {path}")
        seen.add(path)
        for digest in (original, replacement):
            if (
                not isinstance(digest, str)
                or len(digest) != 64
                or any(char not in "0123456789abcdef" for char in digest)
            ):
                raise RuntimeError(f"invalid repair transaction digest: {path}")
        if original == replacement:
            raise RuntimeError(f"repair transaction has identical source and replacement: {path}")
        clean_entries.append({
            "path": path,
            "original_sha256": original,
            "replacement_sha256": replacement,
        })
    return backup_parts.parts, clean_entries, phase


def _journal_is_committed(parent_fd: int, filename: str) -> bool:
    """Re-read a journal after an uncertain fsync/rename result."""
    try:
        raw, _info = _read_regular_file_at(
            parent_fd, filename, MAX_REPAIR_JOURNAL_BYTES
        )
        data = _loads_repair_journal(raw)
        return isinstance(data, dict) and data.get("phase") == "committed"
    except (OSError, ValueError, UnicodeError, json.JSONDecodeError, RecursionError):
        return False


def recover_repairs(target: str | Path) -> list[dict[str, Any]]:
    """Recover interrupted repair transactions without overwriting unrelated changes.

    A file is restored only when its current digest exactly matches the recorded
    replacement digest. Original files are left alone; any third state is reported
    as a conflict and its journal is retained for manual reconciliation.
    """
    root = Path(target).expanduser().resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"Target must be a directory: {root}")
    if not _supports_safe_repair_dir_fd():
        raise RuntimeError(
            "safe repair recovery requires descriptor-relative filesystem operations on this platform"
        )
    root_fd = _open_directory_chain(root)
    transactions_fd: int | None = None
    lock_fd: int | None = None
    reports: list[dict[str, Any]] = []
    try:
        try:
            aegis_fd = _open_relative_directory(root_fd, (".aegisforge",))
        except FileNotFoundError:
            return []
        else:
            os.close(aegis_fd)
        lock_fd = _acquire_repair_lock(root_fd)
        try:
            transactions_fd = _open_relative_directory(
                root_fd, (".aegisforge", "transactions")
            )
        except FileNotFoundError:
            return []
        for filename in sorted(os.listdir(transactions_fd)):
            if not filename.endswith(".json"):
                continue
            if not re.fullmatch(r"[0-9a-f]{32}\.json", filename):
                raise RuntimeError(f"unrecognized repair transaction journal name: {filename}")
            transaction_id = filename[:-5]
            raw, _journal_info = _read_regular_file_at(
                transactions_fd, filename, MAX_REPAIR_JOURNAL_BYTES
            )
            try:
                journal = _loads_repair_journal(raw)
            except (UnicodeError, ValueError, RecursionError) as exc:
                raise RuntimeError(f"invalid repair transaction journal: {filename}") from exc
            backup_parts, entries, phase = _validate_journal(journal, transaction_id)
            if phase == "committed":
                reports.append({
                    "transaction_id": transaction_id,
                    "status": "committed",
                    "restored": [],
                    "unchanged": [],
                    "conflicts": [],
                })
                os.unlink(filename, dir_fd=transactions_fd)
                os.fsync(transactions_fd)
                if backup_parts[1] == "recovery":
                    _cleanup_recovery_backup(root_fd, transaction_id)
                continue

            backup_fd = _open_relative_directory(root_fd, backup_parts)
            restored: list[str] = []
            unchanged: list[str] = []
            conflicts: list[str] = []
            try:
                for entry in entries:
                    relative = PurePosixPath(entry["path"])
                    target_fd: int | None = None
                    backup_parent_fd: int | None = None
                    try:
                        target_fd = _open_relative_directory(
                            root_fd, tuple(relative.parts[:-1])
                        )
                        current_bytes, current_info = _read_regular_file_at(
                            target_fd, relative.parts[-1]
                        )
                        current_hash = _sha256(current_bytes)
                        if current_hash == entry["original_sha256"]:
                            unchanged.append(entry["path"])
                            continue
                        if current_hash != entry["replacement_sha256"]:
                            conflicts.append(entry["path"])
                            continue
                        backup_parent_fd = _open_relative_directory(
                            backup_fd, tuple(relative.parts[:-1])
                        )
                        original_bytes, backup_info = _read_regular_file_at(
                            backup_parent_fd, relative.parts[-1]
                        )
                        if _sha256(original_bytes) != entry["original_sha256"]:
                            raise RuntimeError(
                                f"recovery backup integrity check failed: {entry['path']}"
                            )
                        _atomic_replace_file_at(
                            target_fd,
                            relative.parts[-1],
                            original_bytes,
                            backup_info,
                            expected_info=current_info,
                            expected_bytes=current_bytes,
                        )
                        os.fsync(target_fd)
                        restored.append(entry["path"])
                    except (OSError, RuntimeError, ValueError):
                        conflicts.append(entry["path"])
                    finally:
                        if backup_parent_fd is not None:
                            os.close(backup_parent_fd)
                        if target_fd is not None:
                            os.close(target_fd)
            finally:
                os.close(backup_fd)

            report = {
                "transaction_id": transaction_id,
                "status": "recovered",
                "restored": restored,
                "unchanged": unchanged,
                "conflicts": conflicts,
            }
            reports.append(report)
            if not conflicts:
                os.unlink(filename, dir_fd=transactions_fd)
                os.fsync(transactions_fd)
                if backup_parts[1] == "recovery":
                    _cleanup_recovery_backup(root_fd, transaction_id)
        return reports
    finally:
        if lock_fd is not None:
            _release_repair_lock(lock_fd)
        if transactions_fd is not None:
            os.close(transactions_fd)
        os.close(root_fd)



def _acquire_existing_repair_lock(root_fd: int) -> int | None:
    """Take a shared lock without creating or changing any project files."""
    if fcntl is None:
        raise RuntimeError("safe repair locking is unavailable on this platform")
    try:
        aegis_fd = _open_relative_directory(root_fd, (".aegisforge",))
    except FileNotFoundError:
        return None
    try:
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            lock_fd = os.open("repair.lock", flags, dir_fd=aegis_fd)
        except FileNotFoundError:
            return None
        try:
            info = os.fstat(lock_fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or (hasattr(os, "getuid") and info.st_uid != os.getuid())
                or (stat.S_IMODE(info.st_mode) & 0o077)
            ):
                raise RuntimeError(
                    "repair lock must be a private, single-link regular file owned by this user"
                )
            fcntl.flock(lock_fd, fcntl.LOCK_SH)
            return lock_fd
        except Exception:
            os.close(lock_fd)
            raise
    finally:
        os.close(aegis_fd)


def inspect_repair_recovery(target: str | Path) -> list[dict[str, Any]]:
    """Preview interrupted-repair recovery without changing project files.

    The preview shares the project repair lock with other readers and blocks
    concurrent apply/recovery operations while it checks journals, targets, and
    backup digests. It never creates a lock, removes a journal, or restores a file.
    """
    root = Path(target).expanduser().resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"Target must be a directory: {root}")
    if not _supports_safe_repair_dir_fd():
        raise RuntimeError(
            "safe repair recovery preview requires descriptor-relative filesystem operations on this platform"
        )
    root_fd = _open_directory_chain(root)
    lock_fd: int | None = None
    transactions_fd: int | None = None
    reports: list[dict[str, Any]] = []
    try:
        lock_fd = _acquire_existing_repair_lock(root_fd)
        try:
            transactions_fd = _open_relative_directory(
                root_fd, (".aegisforge", "transactions")
            )
        except FileNotFoundError:
            return []
        filenames = sorted(os.listdir(transactions_fd))
        if filenames and lock_fd is None:
            raise RuntimeError(
                "cannot safely preview repair journals without the existing project repair lock"
            )
        for filename in filenames:
            if not filename.endswith(".json"):
                continue
            if not re.fullmatch(r"[0-9a-f]{32}", filename[:-5]):
                raise RuntimeError(f"unrecognized repair transaction journal name: {filename}")
            transaction_id = filename[:-5]
            raw, _journal_info = _read_regular_file_at(
                transactions_fd, filename, MAX_REPAIR_JOURNAL_BYTES
            )
            try:
                journal = _loads_repair_journal(raw)
            except (UnicodeError, ValueError, RecursionError) as exc:
                raise RuntimeError(
                    f"invalid repair transaction journal: {filename}"
                ) from exc
            backup_parts, entries, phase = _validate_journal(journal, transaction_id)
            if phase == "committed":
                reports.append({
                    "transaction_id": transaction_id,
                    "status": "committed",
                    "would_cleanup": True,
                    "would_restore": [],
                    "unchanged": [],
                    "conflicts": [],
                    "conflict_reasons": {},
                })
                continue

            would_restore: list[str] = []
            unchanged: list[str] = []
            conflicts: list[str] = []
            conflict_reasons: dict[str, str] = {}
            backup_fd: int | None = None
            try:
                backup_fd = _open_relative_directory(root_fd, backup_parts)
            except (OSError, RuntimeError, ValueError) as exc:
                for entry in entries:
                    conflicts.append(entry["path"])
                    conflict_reasons[entry["path"]] = (
                        f"backup directory unavailable ({type(exc).__name__})"
                    )

            if backup_fd is not None:
                try:
                    for entry in entries:
                        relative = PurePosixPath(entry["path"])
                        target_fd: int | None = None
                        backup_parent_fd: int | None = None
                        try:
                            target_fd = _open_relative_directory(
                                root_fd, tuple(relative.parts[:-1])
                            )
                            current_bytes, _current_info = _read_regular_file_at(
                                target_fd, relative.parts[-1]
                            )
                            current_hash = _sha256(current_bytes)
                            if current_hash == entry["original_sha256"]:
                                unchanged.append(entry["path"])
                                continue
                            if current_hash != entry["replacement_sha256"]:
                                conflicts.append(entry["path"])
                                conflict_reasons[entry["path"]] = (
                                    "current file matches neither original nor replacement digest"
                                )
                                continue
                            backup_parent_fd = _open_relative_directory(
                                backup_fd, tuple(relative.parts[:-1])
                            )
                            original_bytes, _backup_info = _read_regular_file_at(
                                backup_parent_fd, relative.parts[-1]
                            )
                            if _sha256(original_bytes) != entry["original_sha256"]:
                                conflicts.append(entry["path"])
                                conflict_reasons[entry["path"]] = (
                                    "recovery backup digest does not match the journal"
                                )
                                continue
                            would_restore.append(entry["path"])
                        except (OSError, RuntimeError, ValueError) as exc:
                            conflicts.append(entry["path"])
                            conflict_reasons[entry["path"]] = (
                                f"target or backup cannot be safely inspected ({type(exc).__name__})"
                            )
                        finally:
                            if backup_parent_fd is not None:
                                os.close(backup_parent_fd)
                            if target_fd is not None:
                                os.close(target_fd)
                finally:
                    os.close(backup_fd)

            reports.append({
                "transaction_id": transaction_id,
                "status": "pending",
                "would_cleanup": not conflicts,
                "would_restore": would_restore,
                "unchanged": unchanged,
                "conflicts": conflicts,
                "conflict_reasons": conflict_reasons,
            })
        return reports
    finally:
        if lock_fd is not None:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)
        if transactions_fd is not None:
            os.close(transactions_fd)
        os.close(root_fd)

def apply_repairs(
    target: str | Path,
    proposals: list[RepairProposal],
    backup_dir: str | Path | None = None,
    *,
    _controlled_edits: bool = False,
) -> list[Path]:
    """Apply repairs with durable recovery records and descriptor-relative writes.

    A transaction journal is fsynced before the first source replacement. If the
    process stops mid-batch, recover_repairs() can restore files whose contents
    still match the recorded replacement digest. Unrelated concurrent edits are
    reported and never overwritten.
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

    transaction_id = secrets.token_hex(16)
    journal_name = f"{transaction_id}.json"
    root_fd = _open_directory_chain(root)
    transactions_fd: int | None = None
    lock_fd: int | None = None
    backup_fd: int | None = None
    recovery_fd: int | None = None
    recovery_parent_fd: int | None = None
    parent_fds: list[int] = []
    validated: list[dict[str, Any]] = []
    written: list[dict[str, Any]] = []
    journal_created = False
    recovery_is_user_backup = backup_dir is None
    recovery_created = False
    backup_root: Path
    recovery_backup_root: Path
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
            if _controlled_edits:
                if proposal.rule_ids != ("AF-EDIT-001",):
                    raise RuntimeError(f"Invalid controlled-edit proposal type: {proposal.path}")
                if (
                    not isinstance(proposal.expected_sha256, str)
                    or len(proposal.expected_sha256) != 64
                    or any(char not in "0123456789abcdef" for char in proposal.expected_sha256)
                    or _sha256(raw) != proposal.expected_sha256
                ):
                    raise RuntimeError(f"Controlled edit is stale: SHA-256 changed for {proposal.path}")
                if info_nlink := getattr(original_info, "st_nlink", 1):
                    if info_nlink != 1:
                        raise RuntimeError(f"Refusing hard-linked controlled-edit target: {proposal.path}")
                if b"\\x00" in raw:
                    raise RuntimeError(f"Refusing binary controlled-edit target: {proposal.path}")
                try:
                    original_text = raw.decode("utf-8")
                    replacement_bytes = proposal.replacement.encode("utf-8")
                except UnicodeError as exc:
                    raise RuntimeError(f"Controlled edits require valid UTF-8 text: {proposal.path}") from exc
                if original_text != proposal.original or len(replacement_bytes) > MAX_FILE_BYTES:
                    raise RuntimeError(f"Invalid controlled-edit content: {proposal.path}")
                expected_diff = "".join(difflib.unified_diff(
                    proposal.original.splitlines(keepends=True),
                    proposal.replacement.splitlines(keepends=True),
                    fromfile=f"a/{normalized}",
                    tofile=f"b/{normalized}",
                ))
                if proposal.diff != expected_diff or proposal.original == proposal.replacement:
                    raise RuntimeError(f"Controlled-edit diff/content mismatch: {proposal.path}")
                total_bytes += len(replacement_bytes)
                if total_bytes > MAX_TOTAL_BYTES:
                    raise ValueError(f"repair source/replacement budget exceeds {MAX_TOTAL_BYTES} bytes")
            else:
                if proposal.expected_sha256 is not None:
                    raise RuntimeError("expected_sha256 is reserved for controlled-edit proposals")
                expected = _repair_text(candidate, normalized, current)
                if (
                    expected is None
                    or expected.rule_ids != proposal.rule_ids
                    or expected.replacement != proposal.replacement
                    or expected.diff != proposal.diff
                ):
                    raise RuntimeError(f"Repair proposal is not a supported deterministic repair: {proposal.path}")
                replacement_bytes = proposal.replacement.encode("utf-8")
            validated.append({
                "path": candidate,
                "name": relative.parts[-1],
                "relative_path": normalized,
                "parent_fd": parent_fd,
                "proposal": proposal,
                "original_bytes": raw,
                "original_info": original_info,
                "replacement_bytes": replacement_bytes,
            })

        if backup_dir is None:
            backup_base = root / ".aegisforge" / "backups"
            backup_parent_fd = _open_directory_path(backup_base, create=True)
            try:
                os.mkdir(transaction_id, 0o700, dir_fd=backup_parent_fd)
                os.fsync(backup_parent_fd)
                backup_fd = os.open(transaction_id, _directory_flags(), dir_fd=backup_parent_fd)
            finally:
                os.close(backup_parent_fd)
            backup_root = backup_base / transaction_id
            recovery_backup_root = backup_root
            recovery_fd = backup_fd
        else:
            backup_root = Path(os.path.abspath(Path(backup_dir).expanduser()))
            backup_fd = _open_directory_path(backup_root, create=True)
            recovery_base = root / ".aegisforge" / "recovery"
            recovery_parent_fd = _open_directory_path(recovery_base, create=True)
            try:
                os.mkdir(transaction_id, 0o700, dir_fd=recovery_parent_fd)
                os.fsync(recovery_parent_fd)
                recovery_created = True
                recovery_fd = os.open(transaction_id, _directory_flags(), dir_fd=recovery_parent_fd)
            finally:
                os.close(recovery_parent_fd)
                recovery_parent_fd = None
            recovery_backup_root = recovery_base / transaction_id

        backups: list[Path] = []
        for item in validated:
            relative = PurePosixPath(item["relative_path"])
            recovery_destination_fd = _open_relative_directory(
                recovery_fd, tuple(relative.parts[:-1]), create=True
            )
            try:
                _write_new_file_at(
                    recovery_destination_fd,
                    relative.parts[-1],
                    item["original_bytes"],
                    item["original_info"],
                )
                os.fsync(recovery_destination_fd)
            finally:
                os.close(recovery_destination_fd)

            if not recovery_is_user_backup:
                user_destination_fd = _open_relative_directory(
                    backup_fd, tuple(relative.parts[:-1]), create=True
                )
                try:
                    _write_new_file_at(
                        user_destination_fd,
                        relative.parts[-1],
                        item["original_bytes"],
                        item["original_info"],
                    )
                    os.fsync(user_destination_fd)
                finally:
                    os.close(user_destination_fd)
            backups.append(backup_root.joinpath(*relative.parts))

        lock_fd = _acquire_repair_lock(root_fd)
        transactions_fd = _open_relative_directory(
            root_fd, (".aegisforge", "transactions"), create=True
        )
        manifest = {
            "version": 1,
            "transaction_id": transaction_id,
            "phase": "pending",
            "backup_root": recovery_backup_root.relative_to(root).as_posix(),
            "entries": [
                {
                    "path": item["relative_path"],
                    "original_sha256": _sha256(item["original_bytes"]),
                    "replacement_sha256": _sha256(item["replacement_bytes"]),
                }
                for item in validated
            ],
        }
        _write_json_file_at(transactions_fd, journal_name, manifest)
        journal_created = True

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

        if _controlled_edits:
            # Verify exact committed bytes and inode identities. A concurrent
            # writer is never treated as a successful edit, and rollback will
            # refuse to overwrite any third-party change.
            for item in written:
                actual_bytes, actual_info = _read_regular_file_at(
                    item["parent_fd"], item["name"]
                )
                written_info = item["replacement_info"]
                if (
                    actual_bytes != item["replacement_bytes"]
                    or (actual_info.st_dev, actual_info.st_ino)
                    != (written_info.st_dev, written_info.st_ino)
                ):
                    raise RuntimeError(
                        f"Controlled-edit post-write verification failed: {item['relative_path']}"
                    )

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

        manifest["phase"] = "committed"
        _write_json_file_at(transactions_fd, journal_name, manifest)
        try:
            os.unlink(journal_name, dir_fd=transactions_fd)
            os.fsync(transactions_fd)
            journal_created = False
        except OSError:
            # The verified operation is committed. Leave the committed journal
            # for a later --recover pass rather than rolling back after commit.
            return backups
        if not recovery_is_user_backup:
            if recovery_fd is not None:
                os.close(recovery_fd)
                recovery_fd = None
            try:
                _cleanup_recovery_backup(root_fd, transaction_id)
                recovery_created = False
            except (OSError, RuntimeError, ValueError):
                # The transaction is already committed; leftover private recovery
                # data is safer than attempting a post-commit rollback.
                pass
        return backups
    except BaseException as original_error:
        if journal_created and transactions_fd is not None and _journal_is_committed(
            transactions_fd, journal_name
        ):
            # The durable commit marker landed even if its final fsync reported
            # an error. Do not roll back a verified transaction.
            return backups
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
                f"{original_error}; rollback incomplete; run 'aegisforge repair "
                f"{root} --recover' after reconciling external changes: "
                + "; ".join(rollback_errors)
            ) from original_error

        if journal_created and transactions_fd is not None:
            try:
                os.unlink(journal_name, dir_fd=transactions_fd)
                os.fsync(transactions_fd)
                journal_created = False
            except OSError:
                # Keep the durable record if it cannot be safely removed.
                pass
        if recovery_created and not journal_created:
            try:
                if recovery_fd is not None:
                    os.close(recovery_fd)
                    recovery_fd = None
                _cleanup_recovery_backup(root_fd, transaction_id)
                recovery_created = False
            except OSError:
                pass
        raise
    finally:
        if lock_fd is not None:
            _release_repair_lock(lock_fd)
        if recovery_fd is not None and recovery_fd is not backup_fd:
            os.close(recovery_fd)
        if backup_fd is not None:
            os.close(backup_fd)
        if recovery_parent_fd is not None:
            os.close(recovery_parent_fd)
        if transactions_fd is not None:
            os.close(transactions_fd)
        for parent_fd in parent_fds:
            os.close(parent_fd)
        os.close(root_fd)
