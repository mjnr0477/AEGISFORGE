"""Conservative, offline Solidity source heuristics.

No bytecode is deployed, no contract is called, and no transaction is constructed.
The findings are review leads, not proofs of exploitability.
"""
from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from typing import Any

MAX_SOURCE_BYTES = 2_000_000
MAX_FILES = 5_000
MAX_TOTAL_BYTES = 50_000_000

RULES = [
    ("SOL-001", "medium", "tx.origin usage", re.compile(r"\btx\s*\.\s*origin\b"),
     "Review whether tx.origin is used for authorization; prefer explicit role or msg.sender checks where appropriate."),
    ("SOL-002", "medium", "delegatecall use", re.compile(r"\bdelegatecall\s*\("),
     "Review the delegatecall target, storage layout, caller permissions and upgrade boundary."),
    ("SOL-003", "high", "Contract destruction primitive", re.compile(r"\b(?:selfdestruct|suicide)\s*\("),
     "Review whether this operation is required, who can invoke it, and its chain/compiler semantics."),
    ("SOL-004", "medium", "Value-bearing low-level call", re.compile(r"\.\s*call\s*\{[^}]*\bvalue\s*:" , re.S),
     "Review reentrancy, checks-effects-interactions ordering, reentrancy guards and recipient assumptions."),
    ("SOL-005", "low", "Unchecked arithmetic block", re.compile(r"\bunchecked\s*\{"),
     "Verify arithmetic invariants and boundary conditions inside the unchecked block."),
    ("SOL-006", "medium", "Potentially unguarded initializer", re.compile(r"\bfunction\s+initialize\s*\([^)]*\)\s*(?:public|external)"),
     "Verify the initializer is protected by initializer/reinitializer logic and cannot be invoked again."),
]

def _solidity_files(root: Path) -> tuple[list[Path], list[str]]:
    files: list[Path] = []
    errors: list[str] = []
    total = 0
    if root.is_file():
        candidates = [root]
    else:
        candidates = []
        for current, dirs, names in os.walk(root, followlinks=False):
            dirs[:] = [name for name in dirs if name not in {".git", "node_modules", "vendor", "build", "out"} and not (Path(current) / name).is_symlink()]
            for name in names:
                candidate = Path(current) / name
                if candidate.suffix.lower() == ".sol":
                    candidates.append(candidate)
                    if len(candidates) >= MAX_FILES:
                        errors.append(f"file limit reached ({MAX_FILES})")
                        break
            if len(candidates) >= MAX_FILES:
                break
    for path in sorted(candidates):
        if path.suffix.lower() != ".sol":
            continue
        try:
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode):
                errors.append(f"skipped non-regular file: {path.name}")
                continue
            if info.st_size > MAX_SOURCE_BYTES:
                errors.append(f"source size limit exceeded: {path.name}")
                continue
            total += info.st_size
            if total > MAX_TOTAL_BYTES:
                errors.append(f"aggregate source limit reached ({MAX_TOTAL_BYTES} bytes)")
                break
            files.append(path)
        except OSError as exc:
            errors.append(f"{path.name}: {exc}")
    return files, errors

def audit_smart_contracts(target: str | Path) -> dict[str, Any]:
    source = Path(target).expanduser().resolve()
    if not source.exists():
        raise FileNotFoundError(f"target does not exist: {source}")
    if not source.is_file() and not source.is_dir():
        raise ValueError("target must be a Solidity file or project directory")
    files, errors = _solidity_files(source)
    findings: list[dict[str, Any]] = []
    for path in files:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append(f"{path.name}: {exc}")
            continue
        lines = text.splitlines()
        relative = path.name if source.is_file() else path.relative_to(source).as_posix()
        for rule_id, severity, title, pattern, recommendation in RULES:
            for match in pattern.finditer(text):
                line = text.count("\n", 0, match.start()) + 1
                evidence = lines[line - 1].strip()[:200] if 0 < line <= len(lines) else ""
                if rule_id == "SOL-006":
                    start = match.start()
                    context = text[start:min(len(text), start + 500)]
                    if re.search(r"\b(?:initializer|reinitializer)\s*\(", context):
                        continue
                findings.append({
                    "code": rule_id,
                    "severity": severity,
                    "path": relative,
                    "line": line,
                    "title": title,
                    "evidence": evidence,
                    "recommendation": recommendation,
                    "confidence": "low" if rule_id in {"SOL-004", "SOL-006"} else "medium",
                })
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda item: (order[item["severity"]], item["path"], item["line"], item["code"]))
    return {
        "tool": "AegisForge Smart Contract Source Audit",
        "version": 1,
        "files_analyzed": len(files),
        "findings": findings,
        "errors": errors,
        "limitations": [
            "This is source-pattern analysis, not EVM execution, formal verification, bytecode analysis or proof of exploitability.",
            "The heuristics can produce false positives and miss important vulnerabilities.",
            "Use isolated unit, fuzz, invariant and formal tests before any deployment.",
            "No wallet, private key, RPC endpoint, blockchain node or transaction is accessed.",
        ],
    }
