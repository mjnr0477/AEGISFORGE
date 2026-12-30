"""Loopback-only browser console with strict, non-executing ZIP inspection."""
from __future__ import annotations

import hmac
import ipaddress
import json
import os
import socket
import stat
import tempfile
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from io import BytesIO
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import parse_qs, urlsplit

from .scanner import EXCLUDED, MAX_ENTRIES, MAX_FILE_BYTES, MAX_FILES, MAX_TOTAL_BYTES, scan_directory, should_scan
from .project_map import build_project_map
from .assessments import MAX_FINANCIAL_CSV_BYTES, audit_financial_csv, build_assessment_plan, load_scope_manifest
from .contracts import audit_smart_contracts
from .dependencies import audit_dependencies, is_supported_lockfile
from .models import Finding, SEVERITY_ORDER
from .site_audit import SiteAuditError, audit_public_site

MAX_ARCHIVE_BYTES = 25 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = min(MAX_ENTRIES, 10_000)
MAX_COMPRESSION_RATIO = 200
STATIC_ASSETS = {
    "/": ("web/index.html", "text/html; charset=utf-8"),
    "/index.html": ("web/index.html", "text/html; charset=utf-8"),
    "/app.css": ("web/app.css", "text/css; charset=utf-8"),
    "/app.js": ("web/app.js", "text/javascript; charset=utf-8"),
}

class ArchiveValidationError(ValueError):
    """An uploaded ZIP cannot be safely inspected under the local limits."""

def _validate_archive_name(name: str, is_directory: bool) -> tuple[str, tuple[str, ...]]:
    if not isinstance(name, str) or not name or "\x00" in name or "\\" in name or name.startswith("/"):
        raise ArchiveValidationError(f"unsafe archive path: {name!r}")
    raw = name[:-1] if is_directory and name.endswith("/") else name
    parts = raw.split("/")
    if (
        not raw
        or len(raw) > 240
        or any(part in {"", ".", ".."} for part in parts)
        or any(":" in part for part in parts)
        or any(part.endswith((" ", ".")) for part in parts)
        or any(part.upper().split(".")[0] in {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))} for part in parts)
    ):
        raise ArchiveValidationError(f"unsafe archive path: {name!r}")
    return "/".join(parts), tuple(parts)

def _validate_zip_info(info: zipfile.ZipInfo) -> tuple[str, tuple[str, ...], bool]:
    is_directory = info.is_dir()
    name, parts = _validate_archive_name(info.filename, is_directory)
    mode = info.external_attr >> 16
    file_type = stat.S_IFMT(mode)
    if file_type == stat.S_IFLNK:
        raise ArchiveValidationError(f"symlink entry is not allowed: {name}")
    allowed_type = stat.S_IFDIR if is_directory else stat.S_IFREG
    if file_type not in (0, allowed_type):
        raise ArchiveValidationError(f"special filesystem entry is not allowed: {name}")
    if info.flag_bits & 0x1:
        raise ArchiveValidationError(f"encrypted ZIP entries are not supported: {name}")
    return name, parts, is_directory

def _json_result(result: Any, project_map: Any) -> dict[str, Any]:
    structure = project_map.to_dict()
    # The map was built in a random temporary extraction folder; do not leak
    # that internal folder name into user-visible reports.
    structure["project"] = "uploaded-project"
    return {
        "root": "uploaded-project",
        "scanned_files": result.scanned_files,
        "skipped_files": result.skipped_files,
        "summary": result.summary(),
        "project_map": structure,
        "findings": [finding.to_dict() for finding in result.findings],
        "errors": list(result.errors),
    }

def scan_archive_bytes(archive_bytes: bytes, online_dependencies: bool = False) -> dict[str, Any]:
    """Safely extract supported source files to a temporary folder and scan them."""
    if not isinstance(archive_bytes, bytes) or not archive_bytes:
        raise ArchiveValidationError("archive is empty")
    if len(archive_bytes) > MAX_ARCHIVE_BYTES:
        raise ArchiveValidationError(f"archive exceeds the {MAX_ARCHIVE_BYTES}-byte limit")
    try:
        archive = zipfile.ZipFile(BytesIO(archive_bytes), "r")
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        raise ArchiveValidationError("invalid ZIP archive") from exc

    with archive:
        infos = archive.infolist()
        if len(infos) > MAX_ARCHIVE_ENTRIES:
            raise ArchiveValidationError(f"archive entry limit exceeded ({MAX_ARCHIVE_ENTRIES})")
        seen: set[str] = set()
        extracted_files = 0
        total_uncompressed = 0
        with tempfile.TemporaryDirectory(prefix="aegisforge-upload-") as temporary:
            root = Path(temporary).resolve()
            for info in infos:
                name, parts, is_directory = _validate_zip_info(info)
                canonical = name.casefold()
                if canonical in seen:
                    raise ArchiveValidationError(f"duplicate archive path: {name}")
                seen.add(canonical)
                if any(part.casefold() in EXCLUDED for part in parts):
                    continue
                if is_directory or not (should_scan(Path(name)) or is_supported_lockfile(Path(name))):
                    continue
                if info.file_size > MAX_FILE_BYTES:
                    raise ArchiveValidationError(f"source file exceeds the {MAX_FILE_BYTES}-byte limit: {name}")
                if info.file_size < 0 or info.compress_size < 0:
                    raise ArchiveValidationError(f"invalid ZIP entry size: {name}")
                if info.file_size and (info.compress_size == 0 or info.file_size > info.compress_size * MAX_COMPRESSION_RATIO):
                    raise ArchiveValidationError(f"compression ratio limit exceeded: {name}")
                extracted_files += 1
                total_uncompressed += info.file_size
                if extracted_files > MAX_FILES:
                    raise ArchiveValidationError(f"source file limit exceeded ({MAX_FILES})")
                if total_uncompressed > MAX_TOTAL_BYTES:
                    raise ArchiveValidationError(f"total extracted source limit exceeded ({MAX_TOTAL_BYTES} bytes)")
                destination = root.joinpath(*parts)
                try:
                    destination.resolve(strict=False).relative_to(root)
                except ValueError as exc:
                    raise ArchiveValidationError(f"unsafe archive path: {name}") from exc
                destination.parent.mkdir(parents=True, exist_ok=True)
                try:
                    with archive.open(info, "r") as source:
                        content = source.read(MAX_FILE_BYTES + 1)
                except (OSError, RuntimeError, zipfile.BadZipFile, EOFError) as exc:
                    raise ArchiveValidationError(f"could not read ZIP entry: {name}") from exc
                if len(content) != info.file_size or len(content) > MAX_FILE_BYTES:
                    raise ArchiveValidationError(f"ZIP entry size mismatch: {name}")
                destination.write_bytes(content)
            result = scan_directory(root)
            project_map = build_project_map(root)
            contract_result = audit_smart_contracts(root)
            for item in contract_result["findings"]:
                result.findings.append(Finding(
                    rule_id=item["code"],
                    severity=item["severity"],
                    title=item["title"],
                    message="Solidity source pattern detected; review the surrounding code and validate in an isolated test environment.",
                    path=item["path"],
                    line=item["line"],
                    column=1,
                    evidence=item["evidence"],
                    remediation=item["recommendation"],
                    confidence=item["confidence"],
                ))
            result.findings.sort(key=lambda finding: (SEVERITY_ORDER.get(finding.severity, 99), finding.path, finding.line, finding.rule_id))
            result.errors.extend(contract_result["errors"])
            payload = _json_result(result, project_map)
            payload["dependency_audit"] = audit_dependencies(root, online=online_dependencies)
            return payload

class AegisForgeLocalServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 16

class AegisForgeRequestHandler(BaseHTTPRequestHandler):
    server_version = "AegisForgeLocal/1"
    sys_version = ""

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(15)

    def log_message(self, format: str, *args: object) -> None:
        # Avoid writing client-supplied paths, headers, or report data to local logs.
        return

    def _allowed_hosts(self) -> set[str]:
        port = self.server.server_port
        if getattr(self.server, "is_public", False):
            allowed = set()
            hostname = os.environ.get("RENDER_EXTERNAL_HOSTNAME", "").strip().lower()
            if hostname:
                allowed.add(hostname)
            configured = os.environ.get("AEGISFORGE_ALLOWED_HOSTS", "")
            allowed.update(item.strip().lower() for item in configured.split(",") if item.strip())
            return allowed
        return {f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"}

    def _check_api_auth(self) -> bool:
        required = os.environ.get("AEGISFORGE_ACCESS_TOKEN", "")
        if not required and not getattr(self.server, "is_public", False):
            return True
        supplied = self.headers.get("Authorization", "")
        if not supplied.startswith("Bearer "):
            return False
        candidate = supplied[7:].strip()
        return bool(required) and hmac.compare_digest(candidate, required)


    def _send_bytes(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8")

    def _check_host(self) -> bool:
        host = self.headers.get("Host", "").strip().lower()
        return host in self._allowed_hosts()

    def _check_origin(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            return False
        parsed = urlsplit(origin)
        expected_scheme = "https" if getattr(self.server, "is_public", False) else "http"
        return (
            parsed.scheme.lower() == expected_scheme
            and parsed.netloc.lower() == self.headers.get("Host", "").strip().lower()
            and not parsed.username and not parsed.password
            and parsed.path in ("", "/") and not parsed.query and not parsed.fragment
        )

    def do_GET(self) -> None:
        if not self._check_host():
            self._send_json(403, {"error": "The request Host header is not allowed."})
            return
        path = urlsplit(self.path).path
        if path == "/healthz":
            self._send_json(200, {"status": "ok", "service": "AegisForge"})
            return
        asset = STATIC_ASSETS.get(path)
        if asset is None:
            self._send_json(404, {"error": "Not found."})
            return
        resource, content_type = asset
        try:
            body = files("aegisforge").joinpath(*resource.split("/")).read_bytes()
        except (OSError, ModuleNotFoundError) as exc:
            self._send_json(500, {"error": "Local interface asset is unavailable."})
            return
        self._send_bytes(200, body, content_type)

    def _read_body(self, expected_types: tuple[str, ...], max_bytes: int) -> bytes | None:
        if self.headers.get("Transfer-Encoding"):
            self._send_json(400, {"error": "Chunked transfer encoding is not supported."})
            return None
        if self.headers.get_content_type() not in expected_types:
            self._send_json(415, {"error": "Unsupported content type for this assessment."})
            return None
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self._send_json(411, {"error": "A valid Content-Length header is required."})
            return None
        if length <= 0:
            self._send_json(400, {"error": "Request body is empty."})
            return None
        if length > max_bytes:
            self._send_json(413, {"error": f"Request body exceeds the {max_bytes}-byte limit."})
            return None
        try:
            body = self.rfile.read(length)
        except (TimeoutError, OSError):
            self._send_json(408, {"error": "Upload timed out."})
            return None
        if len(body) != length:
            self._send_json(400, {"error": "Upload ended before the declared content length."})
            return None
        return body

    def do_POST(self) -> None:
        if not self._check_host():
            self._send_json(403, {"error": "Only loopback Host headers are accepted."})
            return
        if not self._check_origin():
            self._send_json(403, {"error": "Same-origin requests are required."})
            return
        if not self._check_api_auth():
            self._send_json(401, {"error": "A valid AegisForge access token is required."})
            return

        parsed_path = urlsplit(self.path)
        path = parsed_path.path
        if path == "/api/scan":
            body = self._read_body(("application/zip",), MAX_ARCHIVE_BYTES)
            if body is None:
                return
            options = parse_qs(parsed_path.query, keep_blank_values=True)
            online_dependencies = options.get("online-dependencies", []) == ["1"]
            try:
                result = scan_archive_bytes(body, online_dependencies=online_dependencies)
            except ArchiveValidationError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            except (OSError, ValueError, RuntimeError) as exc:
                self._send_json(422, {"error": f"Local scan could not be completed: {exc}"})
                return
            self._send_json(200, result)
            return

        if path == "/api/site-audit":
            body = self._read_body(("application/json",), 8192)
            if body is None:
                return
            try:
                payload = json.loads(body.decode("utf-8"))
                if not isinstance(payload, dict):
                    raise ValueError("request must be a JSON object")
                authorization = payload.get("authorization")
                if (
                    not isinstance(authorization, dict)
                    or authorization.get("confirmed") is not True
                    or authorization.get("basis") not in {"owned_asset", "written_permission", "approved_lab"}
                ):
                    self._send_json(403, {"error": "Confirm that you own the website, have written permission, or are using an approved lab."})
                    return
                target = payload.get("url")
                if not isinstance(target, str):
                    raise ValueError("url must be a website URL")
                result = audit_public_site(target)
            except SiteAuditError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                self._send_json(400, {"error": f"Website audit request is invalid: {exc}"})
                return
            except (OSError, RuntimeError) as exc:
                self._send_json(502, {"error": "The read-only website request could not be completed safely."})
                return
            self._send_json(200, result)
            return

        if path == "/api/finance-audit":
            body = self._read_body(("text/csv", "application/csv"), MAX_FINANCIAL_CSV_BYTES)
            if body is None:
                return
            with tempfile.TemporaryDirectory(prefix="aegisforge-finance-") as temporary:
                source = Path(temporary) / "financial-export.csv"
                try:
                    source.write_bytes(body)
                    result = audit_financial_csv(source)
                except (OSError, ValueError) as exc:
                    self._send_json(422, {"error": f"Financial export could not be analyzed: {exc}"})
                    return
            self._send_json(200, result)
            return

        if path == "/api/assessment-plan":
            body = self._read_body(("application/json",), 2 * 1024 * 1024)
            if body is None:
                return
            try:
                payload = json.loads(body.decode("utf-8"))
                if not isinstance(payload, dict):
                    raise ValueError("assessment manifest must be a JSON object")
                assets = payload.get("assets", [])
                if not isinstance(assets, list):
                    raise ValueError("assets must be a list")
                if any(not isinstance(asset, dict) or asset.get("artifacts", []) for asset in assets):
                    raise ValueError("Browser planning accepts asset metadata only; use the CLI for local evidence-file paths.")
                with tempfile.TemporaryDirectory(prefix="aegisforge-scope-") as temporary:
                    manifest_path = Path(temporary) / "scope.json"
                    manifest_path.write_text(json.dumps(payload), encoding="utf-8")
                    manifest = load_scope_manifest(manifest_path)
                    result = build_assessment_plan(manifest)
            except PermissionError as exc:
                self._send_json(403, {"error": str(exc)})
                return
            except (UnicodeDecodeError, json.JSONDecodeError, OSError, ValueError) as exc:
                self._send_json(400, {"error": f"Assessment manifest is invalid: {exc}"})
                return
            self._send_json(200, result)
            return

        self._send_json(404, {"error": "Not found."})

def create_server(host: str = "127.0.0.1", port: int = 8765) -> AegisForgeLocalServer:
    """Create a loopback server, or a token-protected public IPv4 server."""
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError("host must be 127.0.0.1, ::1, or 0.0.0.0") from exc
    is_public = address == ipaddress.ip_address("0.0.0.0")
    if not address.is_loopback and not is_public:
        raise ValueError("AegisForge may bind publicly only to 0.0.0.0; all other non-loopback binds are refused.")
    if is_public:
        token = os.environ.get("AEGISFORGE_ACCESS_TOKEN", "")
        hosts = {
            item.strip().lower()
            for item in os.environ.get("AEGISFORGE_ALLOWED_HOSTS", "").split(",")
            if item.strip()
        }
        render_hostname = os.environ.get("RENDER_EXTERNAL_HOSTNAME", "").strip().lower()
        if render_hostname:
            hosts.add(render_hostname)
        if len(token) < 32:
            raise ValueError("Public hosting requires AEGISFORGE_ACCESS_TOKEN with at least 32 characters.")
        if not hosts:
            raise ValueError("Public hosting requires RENDER_EXTERNAL_HOSTNAME or AEGISFORGE_ALLOWED_HOSTS.")
        if any("://" in item or "/" in item or " " in item for item in hosts):
            raise ValueError("Allowed hosts must be bare hostnames without schemes, paths, or spaces.")
    if type(port) is not int or not 0 <= port <= 65535:
        raise ValueError("port must be an integer from 0 to 65535")
    server_class = type(
        "AegisForgeHTTPServer",
        (AegisForgeLocalServer,),
        {"address_family": socket.AF_INET6 if address.version == 6 else socket.AF_INET},
    )
    server = server_class((str(address), port), AegisForgeRequestHandler)
    server.is_public = is_public
    return server

def serve(host: str = "127.0.0.1", port: int = 8765) -> None:
    server = create_server(host, port)
    printable_host = f"[{host}]" if ":" in host else host
    if getattr(server, "is_public", False):
        print(f"AegisForge protected website workbench listening on {printable_host}:{server.server_port}")
        print("HTTPS origin checks and a bearer access token are required for API requests.")
    else:
        print(f"AegisForge local workbench: http://{printable_host}:{server.server_port}")
        print("Local-only server. Keep this terminal open; press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping AegisForge local workbench.")
    finally:
        server.server_close()
