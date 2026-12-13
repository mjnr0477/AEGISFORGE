"""Read-only installation and end-to-end health checks for AegisForge.

The doctor command uses a disposable temporary project and an in-memory
authority kernel. It never repairs, changes, or executes files in the target
project and never contacts a network service.
"""
from __future__ import annotations

import sys
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path

from . import __version__
from .authority import AuthorityKernel, DEFAULT_CAPABILITIES
from .autonomy import create_local_registry
from .project_map import build_project_map
from .scanner import _supports_safe_dir_fd_open, scan_directory
from .repairs import _supports_safe_repair_dir_fd


@dataclass(frozen=True, slots=True)
class DoctorCheck:
    name: str
    ok: bool
    detail: str
    required: bool = True


@dataclass(frozen=True, slots=True)
class DoctorReport:
    version: str
    checks: tuple[DoctorCheck, ...]

    @property
    def ok(self) -> bool:
        return all(check.ok for check in self.checks if check.required)

    def to_dict(self) -> dict[str, object]:
        return {
            "tool": "AegisForge",
            "version": self.version,
            "ok": self.ok,
            "checks": [asdict(check) for check in self.checks],
        }


def run_doctor() -> DoctorReport:
    """Run safe, bounded health checks without touching a user project."""
    checks: list[DoctorCheck] = []

    runtime_ok = sys.version_info >= (3, 10)
    checks.append(DoctorCheck(
        "python_runtime",
        runtime_ok,
        f"Python {sys.version_info.major}.{sys.version_info.minor}; requires 3.10 or newer",
    ))

    safe_scan_open = _supports_safe_dir_fd_open()
    checks.append(DoctorCheck(
        "safe_scan_file_open",
        safe_scan_open,
        "Descriptor-relative no-follow file reads are available"
        if safe_scan_open else
        "Descriptor-relative no-follow file reads are unavailable; scanner uses its guarded compatibility path",
        required=False,
    ))

    safe_mutations = _supports_safe_repair_dir_fd()
    checks.append(DoctorCheck(
        "safe_mutation_primitives",
        safe_mutations,
        "Descriptor-relative atomic repair/edit operations are available"
        if safe_mutations else
        "Safe repair/edit filesystem primitives are unavailable; mutation and recovery operations must remain disabled",
        required=False,
    ))

    assets = Path(__file__).resolve().parent / "web"
    required_assets = ("index.html", "app.css", "app.js")
    missing_assets = [name for name in required_assets if not (assets / name).is_file()]
    checks.append(DoctorCheck(
        "browser_assets",
        not missing_assets,
        "All packaged browser assets are present" if not missing_assets
        else "Missing browser assets: " + ", ".join(missing_assets),
    ))

    try:
        catalog = create_local_registry().describe()
        names = {item["name"] for item in catalog}
        expected = {
            "discover_project",
            "plan_engineering_work",
            "run_python_tests",
            "scan_project",
            "map_project",
            "propose_repairs",
            "trial_repairs",
            "apply_supported_repairs",
            "preview_text_edits",
            "apply_text_edits",
        }
        valid = (
            names == expected
            and all(item.get("capability") and item.get("scope_bound") for item in catalog)
            and sum(bool(item["mutates"]) for item in catalog) == 3
        )
        checks.append(DoctorCheck(
            "local_tool_registry",
            valid,
            f"{len(catalog)} explicit tools registered; mutation and scope metadata "
            + ("are consistent" if valid else "failed consistency checks"),
        ))
    except Exception as exc:
        checks.append(DoctorCheck(
            "local_tool_registry", False,
            f"Registry initialization failed ({type(exc).__name__})",
        ))

    try:
        kernel = AuthorityKernel(DEFAULT_CAPABILITIES)
        decision = kernel.authorize(
            subject="aegisforge-doctor",
            capability="project.inspect",
            resource="project:doctor-probe",
        )
        denied_by_default = (
            not decision.allowed
            and decision.reason == "no_active_exact_scope_grant"
        )
        checks.append(DoctorCheck(
            "authority_default_deny",
            denied_by_default,
            "An ungranted inspection request was denied"
            if denied_by_default else "An ungranted inspection request was not denied",
        ))
    except Exception as exc:
        checks.append(DoctorCheck(
            "authority_default_deny", False,
            f"Authority check failed ({type(exc).__name__})",
        ))

    try:
        with tempfile.TemporaryDirectory(prefix="aegisforge-doctor-") as folder:
            root = Path(folder)
            (root / "sample.py").write_text(
                "def health_probe():\n    return 'ok'\n",
                encoding="utf-8",
            )
            scan = scan_directory(root)
            project_map = build_project_map(root)
            smoke_ok = (
                scan.scanned_files == 1
                and not scan.errors
                and project_map.summary.get("modules") == 1
                and not project_map.warnings
            )
            detail = (
                "Temporary project scanned and mapped successfully"
                if smoke_ok else
                "Temporary project scan/map did not meet the expected result"
            )
            checks.append(DoctorCheck("project_pipeline", smoke_ok, detail))
    except Exception as exc:
        checks.append(DoctorCheck(
            "project_pipeline", False,
            f"Temporary project pipeline failed ({type(exc).__name__})",
        ))

    return DoctorReport(version=__version__, checks=tuple(checks))
