"""Command-line interface for offline scanning, baselines, and repair previews."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .authority import AuthorityKernel, DEFAULT_CAPABILITIES
from .engine import load_plan_file, run_repair_trial, run_trial
from .engineering import build_engineering_plan, discover_project, run_python_tests
from .editing import apply_text_edits, load_edit_plan, preview_text_edits
from .autonomy import create_local_registry, run_audit_mission
from .baselines import compare_with_baseline, create_baseline, load_baseline
from .models import SEVERITY_ORDER
from .project_map import build_project_map
from .reporters import to_json, to_markdown, to_sarif, to_text
from .repairs import apply_repairs, inspect_repair_recovery, propose_repairs, recover_repairs
from .rules import RULES
from .scanner import scan_directory
from .webserver import serve

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aegisforge", description="Offline, evidence-based source/configuration security analysis.")
    parser.add_argument("--version", action="version", version=f"AegisForge {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    project_map = commands.add_parser("map", help="Index Python modules, symbols, imports and call sites without executing code")
    project_map.add_argument("target", help="Local project directory")
    project_map.add_argument("--format", choices=("text", "json"), default="text")
    project_map.add_argument("--output", help="Write the index to a file instead of stdout")

    plan = commands.add_parser("plan", help="Discover a project and create a deterministic engineering plan")
    plan.add_argument("target", help="Local project directory")
    plan.add_argument("--format", choices=("text", "json"), default="text")

    test = commands.add_parser("test", help="Preview or explicitly run a discovered Python unittest suite")
    test.add_argument("target", help="Local project directory whose tests you own or trust")
    test.add_argument("--run", action="store_true", help="Explicitly approve execution of the selected project test suite")
    test.add_argument("--test-id", help="Select one discovered suite when more than one exists")
    test.add_argument("--timeout", type=int, default=120, help="Execution timeout in seconds (1-300; default: 120)")
    test.add_argument("--format", choices=("text", "json"), default="text")


    scan = commands.add_parser("scan", help="Scan a local project directory")
    scan.add_argument("target", help="Directory you own or are authorized to assess")
    scan.add_argument("--format", choices=("text", "markdown", "json", "sarif"), default="text")
    scan.add_argument("--output", help="Write the report to this file instead of stdout")
    scan.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "info", "none"), default="high")

    edit = commands.add_parser("edit", help="Preview and apply hash-checked text changes safely")
    edit_actions = edit.add_subparsers(dest="edit_action", required=True)
    edit_preview = edit_actions.add_parser("preview", help="Validate an edit plan and display its diff without writing")
    edit_preview.add_argument("target", help="Local project directory")
    edit_preview.add_argument("--plan", required=True, help="Strict JSON edit plan")
    edit_preview.add_argument("--format", choices=("text", "json"), default="text")
    edit_apply = edit_actions.add_parser("apply", help="Apply a validated edit plan only with explicit approval")
    edit_apply.add_argument("target", help="Local project directory")
    edit_apply.add_argument("--plan", required=True, help="Strict JSON edit plan")
    edit_apply.add_argument("--approve", action="store_true", help="Explicitly approve writing the proposed edits")
    edit_apply.add_argument("--backup-dir", help="Optional directory for user-visible original-file backups")
    edit_apply.add_argument("--format", choices=("text", "json"), default="text")

    repair = commands.add_parser("repair", help="Preview conservative local repairs; use --apply to write them")
    repair.add_argument("target", help="Project directory you own or are authorized to modify")
    repair.add_argument("--apply", action="store_true", help="Apply supported changes after creating backups")
    repair.add_argument("--backup-dir", help="Optional directory for original-file backups")
    repair.add_argument("--recover", action="store_true", help="Recover interrupted repair transactions without overwriting conflicting external changes")
    repair.add_argument("--dry-run", action="store_true", help="Preview --recover without changing files or journals")

    server = commands.add_parser("serve", help="Open the local browser security workbench")
    server.add_argument("--host", choices=("127.0.0.1", "::1"), default="127.0.0.1")
    server.add_argument("--port", type=int, default=8765)

    commands.add_parser("rules", help="List checks included in this release")

    doctor = commands.add_parser("doctor", help="Run read-only installation and integration health checks")
    doctor.add_argument("--format", choices=("text", "json"), default="text")

    tools = commands.add_parser("tools", help="List the explicitly registered local tools")
    tools.add_argument("--format", choices=("text", "json"), default="text")

    mission = commands.add_parser("mission", help="Run a deterministic local engineering mission")
    mission_actions = mission.add_subparsers(dest="mission_action", required=True)
    audit = mission_actions.add_parser("audit", help="Scan a project and prepare supported repair steps")
    audit.add_argument("target", help="Local project directory you own or are authorized to modify")
    audit.add_argument("--apply-supported-repairs", action="store_true", help="Explicitly approve built-in local file changes")
    audit.add_argument("--backup-dir", help="Optional directory for repair backups")
    audit.add_argument("--format", choices=("text", "markdown", "json"), default="text")
    audit.add_argument("--output", help="Write the report to this file instead of stdout")

    trial = mission_actions.add_parser(
        "trial",
        help="Evaluate proposed edits in a disposable workspace without changing project files",
    )
    trial.add_argument("target", help="Local project directory you own or are authorized to assess")
    trial.add_argument("--plan", help="Optional strict JSON replacement plan with expected SHA-256 hashes")
    trial.add_argument("--format", choices=("text", "json"), default="text")
    trial.add_argument("--output", help="Write the trial report to this file instead of stdout")

    authority = commands.add_parser("authority", help="Evaluate a scoped capability policy and record the decision")
    authority_actions = authority.add_subparsers(dest="authority_action", required=True)
    check = authority_actions.add_parser("check", help="Check one exact-scope capability (never runs the requested action)")
    check.add_argument("--policy", required=True, help="Version 1 JSON policy file")
    check.add_argument("--audit-log", required=True, help="Append-only JSONL decision log path")
    check.add_argument("--subject", required=True, help="Caller identity asserted by the invoking host")
    check.add_argument("--capability", required=True, help="Named capability, e.g. project.inspect")
    check.add_argument("--resource", required=True, help="Exact resource identifier; no wildcard matching")
    check.add_argument("--format", choices=("text", "json"), default="text")

    inspect = authority_actions.add_parser("audit", help="Verify and inspect a saved authority audit ledger")
    inspect.add_argument("--audit-log", required=True, help="Existing append-only JSONL audit log")
    inspect.add_argument("--format", choices=("text", "json"), default="text")

    baseline = commands.add_parser("baseline", help="Create or compare a local finding baseline")
    actions = baseline.add_subparsers(dest="baseline_action", required=True)
    create = actions.add_parser("create", help="Record the current complete scan as a baseline")
    create.add_argument("target")
    create.add_argument("--output", help="Baseline JSON path (default: TARGET/.aegisforge/baseline.json)")
    compare = actions.add_parser("compare", help="Compare current findings with a saved baseline")
    compare.add_argument("target")
    compare.add_argument("--input", dest="baseline_path", required=True)
    compare.add_argument("--format", choices=("text", "json"), default="text")

    return parser

def _write_report(report: str, destination: str | None) -> int:
    if not destination:
        sys.stdout.write(report)
        return 0
    path = Path(destination).expanduser()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(report, encoding="utf-8")
    except OSError as exc:
        print(f"AegisForge: cannot write report: {exc}", file=sys.stderr)
        return 2
    print(f"Report written to {path}")
    return 0

def _run_doctor(args: argparse.Namespace) -> int:
    from .doctor import run_doctor

    report = run_doctor()
    if args.format == "json":
        sys.stdout.write(json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n")
    else:
        print(f"AegisForge doctor — version {report.version}")
        for check in report.checks:
            status = "PASS" if check.ok else ("WARN" if not check.required else "FAIL")
            print(f"[{status}] {check.name}: {check.detail}")
        overall = "HEALTHY" if report.ok else "NEEDS ATTENTION"
        print(f"Overall: {overall}")
    return 0 if report.ok else 2


def _run_plan(args: argparse.Namespace) -> int:
    plan = build_engineering_plan(args.target)
    if args.format == "json":
        sys.stdout.write(json.dumps(plan.to_dict(), indent=2, ensure_ascii=False) + "\n")
    else:
        print("AegisForge engineering plan")
        print(f"Project: {plan.project}")
        print(f"Plan status: {plan.status}")
        print("Detected stacks: " + (", ".join(plan.profile.detected_stacks) or "not identified"))
        print(f"Supported files: {plan.profile.source_file_count} | skipped: {plan.profile.skipped_file_count}")
        if plan.profile.manifest_paths:
            print("Manifests: " + ", ".join(plan.profile.manifest_paths))
        if plan.profile.entrypoint_candidates:
            print("Entrypoint candidates: " + ", ".join(plan.profile.entrypoint_candidates))
        print("\nTasks:")
        for task in plan.tasks:
            approval = " [APPROVAL REQUIRED]" if task.requires_approval else ""
            dependencies = f" (after: {', '.join(task.depends_on)})" if task.depends_on else ""
            print(f"  [{task.status.upper()}] {task.task_id}{approval}{dependencies}")
            print(f"    {task.title} — {task.description}")
        for warning in plan.warnings:
            print(f"WARNING: {warning}")
        print("\nPlanning did not execute project code or modify files.")
    return 2 if plan.status == "incomplete" else 0


def _run_test(args: argparse.Namespace) -> int:
    profile = discover_project(args.target)
    result = None
    if args.run:
        result = run_python_tests(
            args.target,
            test_id=args.test_id,
            approve_execution=True,
            timeout_seconds=args.timeout,
        )
    elif args.test_id:
        matches = [item for item in profile.test_commands if item.test_id == args.test_id]
        if not matches:
            raise ValueError(f"unknown test_id {args.test_id!r}")
    if args.format == "json":
        payload = {
            "tool": "AegisForge",
            "operation": "test_execution" if args.run else "test_preview",
            "status": result.status if result else "preview_only",
            "execution_approval_required": not args.run,
            "profile": profile.to_dict(),
            "result": result.to_dict() if result else None,
        }
        sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    else:
        print("AegisForge project test runner")
        print(f"Project: {profile.project}")
        if not profile.test_commands:
            print("No supported Python unittest suites were discovered.")
        for candidate in profile.test_commands:
            print(f"\n{candidate.test_id} ({len(candidate.test_files)} test file(s))")
            print("  " + " ".join(candidate.command))
        if result is None:
            print("\nPreview only. No project code was executed.")
            if profile.test_commands:
                print("Review the command, then rerun with --run to explicitly approve execution.")
        else:
            print(f"\nTest status: {result.status}")
            print(f"Exit code: {result.return_code} | duration: {result.duration_seconds:.3f}s")
            sys.stdout.write(result.output)
    if profile.warnings:
        return 2
    if result is None:
        return 0
    return 0 if result.status == "passed" else (1 if result.status == "failed" else 2)


def _run_scan(args: argparse.Namespace) -> int:
    result = scan_directory(args.target)
    renderers = {"text": to_text, "markdown": to_markdown, "json": to_json, "sarif": to_sarif}
    status = _write_report(renderers[args.format](result), args.output)
    if status:
        return status
    if args.fail_on != "none":
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[item.severity] <= threshold for item in result.findings):
            return 1
    if result.errors:
        return 2
    return 0

def _run_map(args: argparse.Namespace) -> int:
    project_map = build_project_map(args.target)
    if args.format == "json":
        report = json.dumps(project_map.to_dict(), indent=2, ensure_ascii=False) + "\n"
    else:
        lines = [
            f"AegisForge project map: {project_map.project}",
            f"Python files indexed: {project_map.scanned_files} | skipped: {project_map.skipped_files}",
            "Summary: " + ", ".join(f"{key}={value}" for key, value in project_map.summary.items()),
        ]
        for module in project_map.modules:
            lines.extend(["", f"MODULE {module.module} ({module.path})"])
            for item in module.imports:
                imported = f" import {item.imported_name}" if item.imported_name else ""
                alias = f" as {item.alias}" if item.alias else ""
                relative = "." * item.relative_level
                lines.append(f"  IMPORT {relative}{item.module}{imported}{alias} [line {item.line}]")
            for symbol in module.symbols:
                params = f" parameters={symbol.parameters}" if symbol.kind != "class" else ""
                lines.append(f"  {symbol.kind.upper()} {symbol.qualified_name} [lines {symbol.line}-{symbol.end_line}]{params}")
            for call in module.calls:
                lines.append(f"  CALL {call.caller} -> {call.callee} [line {call.line}]")
        if project_map.dependencies:
            lines.extend(["", "INTERNAL DEPENDENCIES"])
            for dependency in project_map.dependencies:
                relation = " (possible submodule)" if dependency.resolution == "possible_submodule" else ""
                imported = f" [{dependency.import_kind} {dependency.imported_name}]" if dependency.imported_name else " [import]"
                lines.append(
                    f"  DEPENDENCY {dependency.source_module} -> {dependency.target_module}"
                    f" [line {dependency.line}]{imported}{relation}"
                )
        if project_map.cross_file_calls:
            lines.extend(["", "CROSS-FILE CALLS"])
            for call in project_map.cross_file_calls:
                resolution = f" ({call.resolution})" if call.resolution != "direct" else ""
                lines.append(
                    f"  CROSS-FILE {call.source_module}.{call.caller} -> "
                    f"{call.target_module}.{call.target_symbol}"
                    f" [line {call.line}]{resolution}"
                )
        if project_map.circular_dependencies:
            lines.extend(["", "CIRCULAR IMPORT GROUPS"])
            for group in project_map.circular_dependencies:
                details = f"edges={group.edge_count}"
                if group.possible_edges:
                    details += f", possible={group.possible_edges}"
                lines.append(
                    f"  CYCLE [{group.resolution}] {', '.join(group.modules)} [{details}]"
                )
                for edge in group.edges:
                    target = f"{edge.target_module}"
                    imported = f" {edge.imported_name}" if edge.imported_name else ""
                    lines.append(
                        f"    {edge.source_module} -> {target} [line {edge.line}, "
                        f"{edge.import_kind}{imported}, {edge.resolution}]"
                    )
        if project_map.warnings:
            lines.extend(["", "WARNINGS:"] + [f"  {warning}" for warning in project_map.warnings])
        report = "\n".join(lines) + "\n"
    status = _write_report(report, args.output)
    if status:
        return status
    return 2 if project_map.warnings else 0

def _run_edit(args: argparse.Namespace) -> int:
    edits = load_edit_plan(args.plan)
    previews = preview_text_edits(args.target, edits)
    applying = args.edit_action == "apply" and args.approve

    if not applying:
        if args.format == "json":
            payload = {
                "tool": "AegisForge",
                "operation": "controlled_text_edit",
                "status": "preview_only",
                "source_project_modified": False,
                "changes": [item.to_dict() for item in previews],
            }
            sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
        else:
            print("AegisForge controlled edit preview")
            print(f"Project: {Path(args.target).expanduser().resolve()}")
            print(f"Proposed files: {len(previews)}")
            for item in previews:
                print(f"\n{item.path} (SHA-256: {item.expected_sha256})")
                sys.stdout.write(item.diff)
            if args.edit_action == "apply":
                print("\nNo files were changed. Rerun with --approve after reviewing the diff.")
            else:
                print("\nPreview only. No files were changed.")
        return 0

    backups = apply_text_edits(
        args.target,
        edits,
        approved=True,
        backup_dir=args.backup_dir,
    )
    if args.format == "json":
        payload = {
            "tool": "AegisForge",
            "operation": "controlled_text_edit",
            "status": "applied_and_verified",
            "source_project_modified": True,
            "backup_count": len(backups),
            "backups": [str(path) for path in backups],
            "changes": [item.to_dict() for item in previews],
        }
        sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    else:
        print("AegisForge controlled edit — applied and verified")
        for item in previews:
            print(f"\n{item.path} (SHA-256: {item.expected_sha256})")
            sys.stdout.write(item.diff)
        print(f"\nApplied and verified {len(previews)} edit(s). Original-file backups: {len(backups)}.")
    return 0


def _run_repair(args: argparse.Namespace) -> int:
    if args.recover:
        if args.apply:
            raise ValueError("--recover and --apply cannot be used together")
        reports = (
            inspect_repair_recovery(args.target)
            if args.dry_run else recover_repairs(args.target)
        )
        if not reports:
            print("No interrupted repair transactions were found.")
            if args.dry_run:
                print("Dry run only; no files or journals were changed.")
            return 0
        conflicts_found = False
        for report in reports:
            print(f"Repair transaction {report['transaction_id']}:")
            if report["status"] == "committed":
                if args.dry_run:
                    print("  Action: would remove committed journal (no rollback)")
                else:
                    print("  Status: committed journal cleaned")
                continue
            if args.dry_run:
                print(f"  Would restore: {len(report['would_restore'])}")
                print(f"  Already original: {len(report['unchanged'])}")
            else:
                print(f"  Restored: {len(report['restored'])}")
                print(f"  Already original: {len(report['unchanged'])}")
            print(f"  Conflicts: {len(report['conflicts'])}")
            for path in report["conflicts"]:
                reason = report.get("conflict_reasons", {}).get(path)
                suffix = f" — {reason}" if reason else ""
                print(f"    CONFLICT — {path}{suffix}")
            conflicts_found = conflicts_found or bool(report["conflicts"])
        if args.dry_run:
            print("Dry run only; no files or journals were changed.")
            if conflicts_found:
                print("Resolve the reported conflicts before running recovery.")
                return 2
            print("Recovery preview is clean; rerun without --dry-run to apply it.")
            return 0
        if conflicts_found:
            print("Conflicting files were left untouched; journals were retained for manual reconciliation.")
            return 2
        print("Interrupted repair transactions recovered.")
        return 0
    if args.dry_run:
        raise ValueError("--dry-run is only valid with --recover")
    proposals = propose_repairs(args.target)
    if not proposals:
        print("No supported conservative repairs were found.")
        return 0
    print(f"{'Applying' if args.apply else 'Preview only'}: {len(proposals)} proposed file change(s).")
    for proposal in proposals:
        print(f"\n{proposal.path} [{', '.join(proposal.rule_ids)}]")
        sys.stdout.write(proposal.diff)
    if not args.apply:
        print("\nNo files were changed. Review the diff, then rerun with --apply to write changes.")
        return 0
    backups = apply_repairs(args.target, proposals, args.backup_dir)
    print(f"\nApplied and verified {len(proposals)} file change(s). Backups: {len(backups)}")
    return 0

def _run_tools(args: argparse.Namespace) -> int:
    catalog = create_local_registry().describe()
    if args.format == "json":
        sys.stdout.write(json.dumps(catalog, indent=2, ensure_ascii=False) + "\n")
    else:
        print("AegisForge local tool catalog")
        for item in catalog:
            permission = "MUTATES — approval required" if item["mutates"] else "READ ONLY"
            print(f"{item['name']:28} {permission}\n  {item['description']}")
    return 0

def _mission_markdown(result: Any) -> str:
    """Render a shareable, evidence-led Markdown report for a completed mission."""
    current = result.final_findings if result.final_scan is not None else result.initial_findings
    project_name = Path(result.target).name or "project"
    counts = {
        level: sum(1 for finding in current if finding.severity == level)
        for level in ("critical", "high", "medium", "low", "info")
    }
    scanned_files = result.initial_scan.scanned_files if result.initial_scan else 0
    map_summary = result.project_map.summary if result.project_map is not None else None

    lines = [
        "# AegisForge project review",
        "",
        f"**Project:** {project_name}",
        f"**Review status:** {result.status}",
        f"**Files scanned:** {scanned_files}",
        f"**Current findings:** {len(current)}",
        "",
        "> This report contains static-analysis signals for human validation. It is not a penetration test, a guarantee that the project is secure, or a security certification.",
        "",
        "## Findings summary",
        "",
        "| Severity | Count |",
        "|---|---:|",
    ]
    for level, count in counts.items():
        lines.append(f"| {level.title()} | {count} |")

    if map_summary is not None:
        lines.extend([
            "",
            "## Python structure",
            "",
            f"- Modules: {map_summary.get('modules', 0)}",
            f"- Classes: {map_summary.get('classes', 0)}",
            f"- Functions: {map_summary.get('functions', 0)}",
            f"- Call sites: {map_summary.get('calls', 0)}",
            f"- Internal import links: {map_summary.get('dependency_edges', 0)}",
            f"- Cross-file call candidates: {map_summary.get('cross_file_calls', 0)}",
            f"- Circular-import groups: {map_summary.get('circular_dependency_groups', 0)}",
        ])

    lines.extend(["", "## Review workflow", ""])
    for step in result.steps:
        detail = str(step.detail).replace(result.target, project_name)
        lines.append(f"- **{step.status.upper()} — {step.name}:** {detail}")

    if result.backups:
        lines.extend([
            "",
            f"**Changes applied:** {len(result.backups)} file(s). Original-file backups were created.",
        ])
    else:
        lines.extend(["", "**Changes applied:** None. This mission did not apply repairs."])

    lines.extend(["", "## Findings to review", ""])
    if not current:
        lines.append("No findings matched the current rules. This does not establish that the project is secure.")
    for finding in current:
        evidence = str(finding.evidence)
        fence = chr(96) * 3
        while fence in evidence:
            fence += chr(96)
        lines.extend([
            f"### [{finding.severity.upper()}] {finding.title}",
            "",
            f"- Rule: {finding.rule_id}",
            f"- Location: {finding.path}:{finding.line}:{finding.column}",
            "",
            finding.message,
            "",
            "**Evidence:**",
            fence + "text",
            evidence,
            fence,
            "",
            f"**Suggested remediation:** {finding.remediation}",
            "",
        ])

    if result.proposed_repairs:
        lines.extend(["## Built-in repair previews", ""])
        for proposal in result.proposed_repairs:
            diff = str(proposal.diff)
            fence = chr(96) * 3
            while fence in diff:
                fence += chr(96)
            lines.extend([
                f"### {proposal.path}",
                "",
                f"Rules: {', '.join(proposal.rule_ids)}",
                "",
                fence + "diff",
                diff.rstrip(),
                fence,
                "",
            ])

    if result.manual_review_findings:
        lines.extend([
            "## Manual review",
            "",
            f"{len(result.manual_review_findings)} current finding(s) are not covered by a built-in repair. Review them in context before changing the project.",
            "",
        ])

    if result.errors:
        lines.extend(["## Warnings and incomplete work", ""])
        for error in result.errors:
            lines.append(f"- {str(error).replace(result.target, project_name)}")

    lines.extend([
        "",
        "## Scope and limitations",
        "",
        "AegisForge checks only the supported source and configuration patterns listed for this release. Static analysis can produce false positives and can miss unsafe behavior outside its supported rules, frameworks, and data-flow boundaries. Validate every finding against the actual application, its runtime configuration, and its threat model.",
        "",
        "The report is an aid to engineering review, not a substitute for human security assessment or functional testing.",
    ])
    return "\n".join(lines) + "\n"


def _run_mission(args: argparse.Namespace) -> int:
    result = run_audit_mission(
        args.target,
        apply_supported_repairs=args.apply_supported_repairs,
        backup_dir=args.backup_dir,
    )
    if args.format == "json":
        report = json.dumps(result.to_dict(), indent=2, ensure_ascii=False) + "\n"
    elif args.format == "markdown":
        report = _mission_markdown(result)
    else:
        lines = [
            "AegisForge mission: local security audit",
            f"Target: {result.target}",
            f"Status: {result.status}",
        ]
        if result.project_map is not None:
            mapped = result.project_map.summary
            lines.append(
                "Project map: "
                f"{mapped['modules']} modules, {mapped['classes']} classes, "
                f"{mapped['functions']} functions, {mapped['calls']} call sites"
            )
        for step in result.steps:
            mutation = " [MUTATING]" if step.mutates else ""
            lines.append(f"  [{step.status.upper()}] {step.name}{mutation} — {step.detail}")
        lines.append(f"Initial findings: {len(result.initial_findings)}")
        for finding in result.initial_findings:
            lines.append(f"  [{finding.severity.upper()}] {finding.rule_id} {finding.path}:{finding.line} — {finding.title}")
        if result.proposed_repairs:
            lines.append(f"\nSupported repair proposals: {len(result.proposed_repairs)}")
            for proposal in result.proposed_repairs:
                lines.append(f"\n{proposal.path} [{', '.join(proposal.rule_ids)}]")
                lines.append(proposal.diff.rstrip())
        if result.backups:
            lines.append(f"\nBackups created: {len(result.backups)}")
        if result.manual_review_findings:
            lines.append(f"\nManual review required: {len(result.manual_review_findings)} finding(s)")
            for finding in result.manual_review_findings:
                lines.append(f"  [{finding.severity.upper()}] {finding.rule_id} {finding.path}:{finding.line} — {finding.title}")
        if result.final_scan is not None:
            lines.append(f"Final findings: {len(result.final_findings)}")
        for error in result.errors:
            lines.append(f"ERROR: {error}")
        if result.status == "approval_required":
            lines.append("\nNo files were changed. Review proposals, then rerun with --apply-supported-repairs to authorize them.")
        report = "\n".join(lines) + "\n"

    status = _write_report(report, args.output)
    if status:
        return status
    return 2 if result.status in {"failed", "incomplete"} else 0

def _run_mission_trial(args: argparse.Namespace) -> int:
    result = (
        run_trial(args.target, load_plan_file(args.plan))
        if args.plan else run_repair_trial(args.target)
    )
    if args.format == "json":
        report = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    else:
        lines = [
            "AegisForge mission trial",
            f"Target: {result['target']}",
            f"Decision: {result['decision']}",
            f"Reason: {result.get('reason', '')}",
            f"Changed files: {', '.join(result.get('changed_files', [])) or 'none'}",
        ]
        for item in result.get("resolved_findings", []):
            lines.append(f"RESOLVED {item['rule_id']} {item['path']}:{item['line']}")
        for item in result.get("introduced_findings", []):
            lines.append(
                f"INTRODUCED [{item['severity'].upper()}] "
                f"{item['rule_id']} {item['path']}:{item['line']}"
            )
        lines.append("Original project modified: no")
        lines.append("Candidate project code executed: no")
        report = "\n".join(lines) + "\n"

    status = _write_report(report, args.output)
    if status:
        return status
    return 1 if result["decision"] == "rejected" else 0


def _run_authority_check(args: argparse.Namespace) -> int:
    kernel = AuthorityKernel.from_policy_file(
        DEFAULT_CAPABILITIES,
        args.policy,
        audit_path=args.audit_log,
    )
    decision = kernel.authorize(
        subject=args.subject,
        capability=args.capability,
        resource=args.resource,
    )
    if args.format == "json":
        sys.stdout.write(json.dumps(decision.to_dict(), indent=2, ensure_ascii=False) + "\n")
    else:
        status = "ALLOW" if decision.allowed else "DENY"
        print(f"Authority decision: {status}")
        print(f"Subject: {decision.subject}")
        print(f"Capability: {decision.capability}")
        print(f"Exact resource: {decision.resource}")
        print(f"Reason: {decision.reason}")
        print(f"Audit sequence: {decision.audit_sequence}")
        print("No operation was executed by this check.")
    return 0 if decision.allowed else 1


def _run_authority_audit(args: argparse.Namespace) -> int:
    path = Path(args.audit_log).expanduser()
    if not path.is_file():
        raise FileNotFoundError(f"audit log does not exist or is not a regular file: {path}")

    # Construction verifies the complete hash chain before any data is displayed.
    # This command intentionally performs no writes and never retries an execution.
    kernel = AuthorityKernel(DEFAULT_CAPABILITIES, audit_path=path)
    entries = kernel.audit_entries()
    pending = kernel.pending_executions()
    if args.format == "json":
        payload = {
            "tool": "AegisForge",
            "verified": True,
            "entry_count": len(entries),
            "entries": entries,
            "pending_count": len(pending),
            "pending_executions": pending,
        }
        sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
        return 0

    print("Authority audit ledger: VERIFIED")
    print(f"Entries: {len(entries)}")
    for entry in entries:
        event = entry["event"]
        event_type = event.get("type", "unknown")
        prefix = f"[{entry['sequence']:04d}] {entry['timestamp']} {event_type}"
        if event_type == "authorization_decision":
            verdict = "ALLOW" if event.get("allowed") else "DENY"
            detail = (
                f"{verdict} {event.get('subject')} {event.get('capability')} "
                f"@ {event.get('resource')} ({event.get('reason')})"
            )
        elif event_type == "execution_started":
            detail = (
                f"{event.get('adapter_id')}.{event.get('operation')} "
                f"execution={event.get('execution_id')} "
                f"@ {event.get('resource')}"
            )
        elif event_type == "execution_result":
            detail = (
                f"{event.get('outcome')} execution={event.get('execution_id')} "
                f"duration_ms={event.get('duration_ms')}"
            )
        elif event_type == "approval_issued":
            detail = (
                f"{event.get('subject')} {event.get('capability')} "
                f"@ {event.get('resource')} approver={event.get('approver')}"
            )
        else:
            detail = "unrecognized event"
        print(f"{prefix} — {detail}")

    print(f"Unresolved executions: {len(pending)}")
    for item in pending:
        print(
            f"  OUTCOME UNKNOWN {item['adapter_id']}.{item['operation']} "
            f"execution={item['execution_id']} @ {item['resource']}"
        )
    if not pending:
        print("  None")
    print("This command is read-only. Reconcile unknown outcomes before retrying.")
    return 0


def _run_baseline_create(args: argparse.Namespace) -> int:
    result = scan_directory(args.target)
    destination = args.output or str(Path(result.root) / ".aegisforge" / "baseline.json")
    payload = create_baseline(result, destination)
    print(f"Baseline created: {destination}")
    print(f"Recorded {len(payload['findings'])} finding(s) across {payload['scanned_files']} scanned file(s).")
    return 0

def _run_baseline_compare(args: argparse.Namespace) -> int:
    baseline = load_baseline(args.baseline_path)
    result = scan_directory(args.target)
    comparison = compare_with_baseline(result, baseline)
    if args.format == "json":
        payload = {
            "tool": "AegisForge",
            "baseline": str(Path(args.baseline_path).expanduser()),
            "new": [item.to_dict() for item in comparison["new"]],
            "known": [item.to_dict() for item in comparison["known"]],
            "resolved": [item.to_dict() for item in comparison["resolved"]],
            "scan_errors": result.errors,
        }
        sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    else:
        print(f"Baseline comparison: {args.target}")
        print(f"New: {len(comparison['new'])} | Known: {len(comparison['known'])} | Resolved: {len(comparison['resolved'])}")
        for label in ("new", "known", "resolved"):
            print(f"\n{label.title()} findings:")
            for item in comparison[label]:
                print(f"  [{item.severity.upper()}] {item.rule_id} {item.path}:{item.line} — {item.title}")
        for error in result.errors:
            print(f"WARNING: {error}")
    return 2 if result.errors else 0

def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "doctor":
            return _run_doctor(args)
        if args.command == "rules":
            for rule in RULES:
                print(f"{rule.rule_id:12} {rule.severity.upper():8} {rule.title}\n             {rule.description}")
            return 0
        if args.command == "tools":
            return _run_tools(args)
        if args.command == "plan":
            return _run_plan(args)
        if args.command == "test":
            return _run_test(args)
        if args.command == "mission" and args.mission_action == "audit":
            return _run_mission(args)
        if args.command == "mission" and args.mission_action == "trial":
            return _run_mission_trial(args)
        if args.command == "authority" and args.authority_action == "check":
            return _run_authority_check(args)
        if args.command == "authority" and args.authority_action == "audit":
            return _run_authority_audit(args)
        if args.command == "scan":
            return _run_scan(args)
        if args.command == "map":
            return _run_map(args)
        if args.command == "serve":
            serve(args.host, args.port)
            return 0
        if args.command == "edit":
            return _run_edit(args)
        if args.command == "repair":
            return _run_repair(args)
        if args.command == "baseline" and args.baseline_action == "create":
            return _run_baseline_create(args)
        if args.command == "baseline" and args.baseline_action == "compare":
            return _run_baseline_compare(args)
        print("AegisForge: unsupported command", file=sys.stderr)
        return 2
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"AegisForge: {exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
