"""Command-line interface for offline scanning, baselines, and repair previews."""
import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .autonomy import create_local_registry, run_audit_mission
from .baselines import compare_with_baseline, create_baseline, load_baseline
from .engineering import build_engineering_plan, discover_project, run_python_tests
from .models import SEVERITY_ORDER
from .project_map import build_project_map
from .reporters import to_json, to_markdown, to_sarif, to_text
from .repairs import apply_repairs, propose_repairs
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

    repair = commands.add_parser("repair", help="Preview conservative local repairs; use --apply to write them")
    repair.add_argument("target", help="Project directory you own or are authorized to modify")
    repair.add_argument("--apply", action="store_true", help="Apply supported changes after creating backups")
    repair.add_argument("--backup-dir", help="Optional directory for original-file backups")

    server = commands.add_parser("serve", help="Open the local browser security workbench")
    server.add_argument("--host", choices=("127.0.0.1", "::1"), default="127.0.0.1")
    server.add_argument("--port", type=int, default=8765)

    commands.add_parser("rules", help="List checks included in this release")

    tools = commands.add_parser("tools", help="List the explicitly registered local tools")
    tools.add_argument("--format", choices=("text", "json"), default="text")

    mission = commands.add_parser("mission", help="Run a deterministic local engineering mission")
    mission_actions = mission.add_subparsers(dest="mission_action", required=True)
    audit = mission_actions.add_parser("audit", help="Scan a project and prepare supported repair steps")
    audit.add_argument("target", help="Local project directory you own or are authorized to modify")
    audit.add_argument("--apply-supported-repairs", action="store_true", help="Explicitly approve built-in local file changes")
    audit.add_argument("--backup-dir", help="Optional directory for repair backups")
    audit.add_argument("--format", choices=("text", "json"), default="text")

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
        if project_map.warnings:
            lines.extend(["", "WARNINGS:"] + [f"  {warning}" for warning in project_map.warnings])
        report = "\n".join(lines) + "\n"
    status = _write_report(report, args.output)
    if status:
        return status
    return 2 if project_map.warnings else 0

def _run_repair(args: argparse.Namespace) -> int:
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

def _run_mission(args: argparse.Namespace) -> int:
    result = run_audit_mission(
        args.target,
        apply_supported_repairs=args.apply_supported_repairs,
        backup_dir=args.backup_dir,
    )
    if args.format == "json":
        sys.stdout.write(json.dumps(result.to_dict(), indent=2, ensure_ascii=False) + "\n")
    else:
        print("AegisForge mission: local security audit")
        print(f"Target: {result.target}")
        print(f"Status: {result.status}")
        if result.project_map is not None:
            mapped = result.project_map.summary
            print(
                "Project map: "
                f"{mapped['modules']} modules, {mapped['classes']} classes, "
                f"{mapped['functions']} functions, {mapped['calls']} call sites"
            )
        for step in result.steps:
            mutation = " [MUTATING]" if step.mutates else ""
            print(f"  [{step.status.upper()}] {step.name}{mutation} — {step.detail}")
        print(f"Initial findings: {len(result.initial_findings)}")
        for finding in result.initial_findings:
            print(f"  [{finding.severity.upper()}] {finding.rule_id} {finding.path}:{finding.line} — {finding.title}")
        if result.proposed_repairs:
            print(f"\nSupported repair proposals: {len(result.proposed_repairs)}")
            for proposal in result.proposed_repairs:
                print(f"\n{proposal.path} [{', '.join(proposal.rule_ids)}]")
                sys.stdout.write(proposal.diff)
        if result.backups:
            print(f"\nBackups created: {len(result.backups)}")
        if result.manual_review_findings:
            print(f"\nManual review required: {len(result.manual_review_findings)} finding(s)")
            for finding in result.manual_review_findings:
                print(f"  [{finding.severity.upper()}] {finding.rule_id} {finding.path}:{finding.line} — {finding.title}")
        if result.final_scan is not None:
            print(f"Final findings: {len(result.final_findings)}")
        for error in result.errors:
            print(f"ERROR: {error}")
        if result.status == "approval_required":
            print("\nNo files were changed. Review proposals, then rerun with --apply-supported-repairs to authorize them.")
    return 2 if result.status in {"failed", "incomplete"} else 0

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
        if args.command == "scan":
            return _run_scan(args)
        if args.command == "map":
            return _run_map(args)
        if args.command == "serve":
            serve(args.host, args.port)
            return 0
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
