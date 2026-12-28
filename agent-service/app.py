"""Hosted AegisForge discovery and assessment agent.

The service discovers public repositories, inspects public source archives without
executing them, checks public website security headers with one passive HEAD request,
and returns evidence-backed remediation plans. It never modifies remote targets.
"""
from __future__ import annotations

import concurrent.futures
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import stat
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath
from typing import Any
from io import BytesIO

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in __import__("sys").path:
    __import__("sys").path.insert(0, str(ROOT))

from aegisforge.dependencies import audit_dependencies, is_supported_lockfile
from aegisforge.project_map import build_project_map
from aegisforge.scanner import EXCLUDED, scan_directory, should_scan

VERSION = "0.7.0-agent"
GITHUB_API = "https://api.github.com"
USER_AGENT = "AegisForge-Agent/0.7 (+https://github.com/mjnr0477/AEGISFORGE)"
MAX_ARCHIVE_BYTES = 20 * 1024 * 1024
MAX_EXTRACTED_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_FILES = 3500
MAX_SOURCE_FILE_BYTES = 1_000_000
LANES = {
    "web": {
        "label": "Websites & web applications",
        "query": "topic:website stars:>20 fork:false",
        "description": "Public web projects with a declared website or web application.",
    },
    "software": {
        "label": "Software",
        "query": "stars:>1000 fork:false",
        "description": "Established public software repositories.",
    },
    "ai": {
        "label": "AI & machine learning",
        "query": "topic:machine-learning stars:>100 fork:false",
        "description": "Public AI and machine-learning software.",
    },
    "robotics": {
        "label": "Robotics",
        "query": "topic:robotics stars:>20 fork:false",
        "description": "Public robotics, autonomy and robot-control projects.",
    },
}
ALLOWED_ORIGINS = {
    value.strip() for value in os.environ.get(
        "AEGISFORGE_ALLOWED_ORIGINS",
        "https://aegisforge-preview.onrender.com,http://localhost:8000,http://127.0.0.1:8000",
    ).split(",") if value.strip()
}
_cache: dict[str, tuple[float, Any]] = {}
_cache_lock = threading.Lock()
_rate_lock = threading.Lock()
_rate_events: dict[str, deque[float]] = defaultdict(deque)
RATE_LIMIT = 18
RATE_WINDOW = 60


class AgentError(ValueError):
    pass


def _cached(key: str, ttl: int) -> Any | None:
    now = time.monotonic()
    with _cache_lock:
        item = _cache.get(key)
        if item and item[0] > now:
            return item[1]
        _cache.pop(key, None)
    return None


def _store_cache(key: str, value: Any) -> None:
    with _cache_lock:
        _cache[key] = (time.monotonic() + 600, value)


def _http_json(url: str, *, timeout: float = 9.0) -> dict[str, Any]:
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": USER_AGENT,
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        if response.status != 200:
            raise AgentError(f"Public source returned HTTP {response.status}.")
        raw = response.read(4 * 1024 * 1024 + 1)
    if len(raw) > 4 * 1024 * 1024:
        raise AgentError("Public source response exceeded the size limit.")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AgentError("Public source returned invalid JSON.") from exc
    if not isinstance(payload, dict):
        raise AgentError("Public source returned an unexpected response.")
    return payload


def _safe_repo_slug(value: str) -> str:
    slug = str(value or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,39}/[A-Za-z0-9_.-]{1,100}", slug):
        raise AgentError("Repository must be a public GitHub owner/repository name.")
    owner, name = slug.split("/", 1)
    if owner in {".", ".."} or name in {".", ".."}:
        raise AgentError("Invalid repository name.")
    return f"{owner}/{name}"


def _repo_search(lane: str) -> dict[str, Any]:
    if lane not in LANES:
        raise AgentError("Unknown discovery lane.")
    cached = _cached("discover:" + lane, 600)
    if cached is not None:
        return cached

    query = urllib.parse.urlencode({
        "q": LANES[lane]["query"],
        "sort": "updated",
        "order": "desc",
        "per_page": "8",
    })
    payload = _http_json(f"{GITHUB_API}/search/repositories?{query}")
    items = payload.get("items", [])
    if not isinstance(items, list):
        raise AgentError("GitHub returned an invalid repository list.")

    targets = []
    for item in items:
        if not isinstance(item, dict):
            continue
        full_name = item.get("full_name")
        if not isinstance(full_name, str) or full_name.lower() == "mjnr0477/aegisforge":
            continue
        targets.append({
            "id": item.get("id"),
            "lane": lane,
            "lane_label": LANES[lane]["label"],
            "name": str(item.get("name") or full_name)[:120],
            "repository": full_name,
            "repository_url": item.get("html_url"),
            "homepage": _clean_homepage(item.get("homepage")),
            "description": str(item.get("description") or "No public description supplied.")[:360],
            "language": str(item.get("language") or "Not specified")[:60],
            "stars": int(item.get("stargazers_count") or 0),
            "updated_at": item.get("updated_at"),
            "default_branch": str(item.get("default_branch") or "main")[:120],
            "topics": [str(t)[:50] for t in item.get("topics", [])[:8] if isinstance(t, str)],
            "discovery_source": "GitHub public repository search",
            "assessment": "Public-source static analysis; no code execution or remote modification.",
        })
    result = {
        "lane": lane,
        "label": LANES[lane]["label"],
        "description": LANES[lane]["description"],
        "count": len(targets),
        "targets": targets,
        "source": "GitHub public repository search",
        "limitations": ["Discovery is a relevance-ranked sample, not a complete index of the internet."],
    }
    _store_cache("discover:" + lane, result)
    return result


def discover(lane: str) -> dict[str, Any]:
    if lane != "all":
        return _repo_search(lane)
    cached = _cached("discover:all", 600)
    if cached is not None:
        return cached
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        futures = {name: pool.submit(_repo_search, name) for name in LANES}
        lanes = [futures[name].result() for name in LANES]
    result = {
        "lane": "all",
        "count": sum(item["count"] for item in lanes),
        "lanes": lanes,
        "targets": [target for item in lanes for target in item["targets"]],
        "source": "GitHub public repository search",
        "limitations": ["Discovery covers public GitHub repositories, not every public website or private system."],
    }
    _store_cache("discover:all", result)
    return result


def _clean_homepage(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    candidate = value.strip()
    if not candidate.startswith(("https://", "http://")):
        candidate = "https://" + candidate
    try:
        parsed = urllib.parse.urlsplit(candidate)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
            return None
        if parsed.port not in (None, 80, 443):
            return None
        return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", "", ""))[:1000]
    except ValueError:
        return None


def _github_archive(slug: str, branch: str) -> bytes:
    owner, name = slug.split("/", 1)
    if not re.fullmatch(r"[A-Za-z0-9._/-]{1,120}", branch) or ".." in branch.split("/"):
        raise AgentError("Repository default branch name was not safe to use.")
    encoded_branch = urllib.parse.quote(branch, safe="/._-")
    url = f"https://codeload.github.com/{urllib.parse.quote(owner)}/{urllib.parse.quote(name)}/zip/refs/heads/{encoded_branch}"
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/zip"})
    try:
        with urllib.request.urlopen(request, timeout=18) as response:
            if response.status != 200:
                raise AgentError(f"Source archive returned HTTP {response.status}.")
            content = response.read(MAX_ARCHIVE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raise AgentError(f"GitHub source archive could not be retrieved (HTTP {exc.code}).") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise AgentError("GitHub source archive could not be reached.") from exc
    if len(content) > MAX_ARCHIVE_BYTES:
        raise AgentError("Repository archive is larger than the 20 MB inspection limit.")
    if not content:
        raise AgentError("Repository archive was empty.")
    return content


def _extract_supported_files(archive_bytes: bytes, destination: Path) -> tuple[int, list[str]]:
    extracted = 0
    total = 0
    warnings: list[str] = []
    try:
        archive = zipfile.ZipFile(BytesIO(archive_bytes), "r")
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        raise AgentError("GitHub returned an invalid source archive.") from exc
    with archive:
        infos = archive.infolist()
        if len(infos) > 6000:
            raise AgentError("Repository archive contains too many entries for a bounded inspection.")
        for info in infos:
            name = info.filename
            if not isinstance(name, str) or not name or "\\" in name or name.startswith("/") or "\x00" in name:
                warnings.append("An unsafe archive path was skipped.")
                continue
            raw = name[:-1] if info.is_dir() and name.endswith("/") else name
            parts = raw.split("/")
            if not raw or any(part in {"", ".", ".."} for part in parts) or re.match(r"^[A-Za-z]:", parts[0]):
                warnings.append("An unsafe archive path was skipped.")
                continue
            mode = stat.S_IFMT(info.external_attr >> 16)
            if mode == stat.S_IFLNK or mode not in (0, stat.S_IFREG, stat.S_IFDIR):
                warnings.append("A link or special filesystem entry was skipped.")
                continue
            if info.is_dir() or any(part.casefold() in EXCLUDED for part in parts):
                continue
            relative = PurePosixPath(*parts)
            if not (should_scan(Path(relative.name)) or is_supported_lockfile(Path(relative.name))):
                continue
            if info.file_size < 0 or info.file_size > MAX_SOURCE_FILE_BYTES:
                warnings.append(f"A source file exceeded the per-file limit and was skipped: {relative.name[:80]}")
                continue
            if info.file_size and (info.compress_size <= 0 or info.file_size > info.compress_size * 150):
                warnings.append(f"An unusually compressed source entry was skipped: {relative.name[:80]}")
                continue
            total += info.file_size
            if total > MAX_EXTRACTED_BYTES or extracted >= MAX_ARCHIVE_FILES:
                warnings.append("The inspection resource limit was reached; the result may be incomplete.")
                break
            output = destination.joinpath(*parts)
            try:
                output.resolve(strict=False).relative_to(destination.resolve())
            except ValueError:
                warnings.append("An unsafe archive path was skipped.")
                continue
            output.parent.mkdir(parents=True, exist_ok=True)
            try:
                with archive.open(info, "r") as stream:
                    data = stream.read(MAX_SOURCE_FILE_BYTES + 1)
            except (OSError, RuntimeError, zipfile.BadZipFile):
                warnings.append(f"A source entry could not be decompressed: {relative.name[:80]}")
                continue
            if len(data) != info.file_size or len(data) > MAX_SOURCE_FILE_BYTES:
                warnings.append(f"A source entry failed its size check: {relative.name[:80]}")
                continue
            output.write_bytes(data)
            extracted += 1
    return extracted, warnings[:40]


def _scrub(text: Any, limit: int = 420) -> str:
    value = str(text or "")
    value = re.sub(
        r"(?i)\b(password|passwd|secret|token|api[_-]?key|private[_-]?key)\b(\s*[:=]\s*)([\"'][^\"']{3,}[\"']|[^\s,;]{8,})",
        r"\1\2<redacted>",
        value,
    )
    value = re.sub(r"(?i)\bgh[pousr]_[A-Za-z0-9]{20,}\b", "<redacted-github-token>", value)
    return value[:limit]


def inspect_repository(
    repository: str,
    branch: str = "main",
    homepage: str = "",
    description: str = "",
    language: str = "",
) -> dict[str, Any]:
    """Inspect an explicitly selected public repository branch without executing it.

    Branch and project display metadata come from the live discovery result. This
    avoids a second GitHub API metadata lookup and its tighter unauthenticated quota.
    """
    slug = _safe_repo_slug(repository)
    branch = str(branch or "main").strip()
    if (
        not re.fullmatch(r"[A-Za-z0-9._/-]{1,120}", branch)
        or branch.startswith("/")
        or branch.endswith("/")
        or any(part in {"", ".", ".."} for part in branch.split("/"))
    ):
        raise AgentError("Repository branch name was not safe to use.")
    cache_key = "inspect:" + slug.lower() + ":" + branch
    cached = _cached(cache_key, 900)
    if cached is not None:
        return cached

    safe_homepage = _clean_homepage(homepage)
    safe_description = _scrub(description, 360)
    safe_language = _scrub(language, 60)
    archive_bytes = _github_archive(slug, branch)

    with tempfile.TemporaryDirectory(prefix="aegisforge-public-repo-") as temporary:
        root = Path(temporary).resolve()
        file_count, warnings = _extract_supported_files(archive_bytes, root)
        if not file_count:
            raise AgentError("No supported source files or dependency lockfiles were found in this repository.")
        scan = scan_directory(root)
        try:
            dependency = audit_dependencies(root, online=True, timeout=5.0)
        except Exception as exc:
            dependency = {
                "online": True,
                "dependency_count": 0,
                "findings": [],
                "errors": [f"Dependency lookup could not complete: {type(exc).__name__}"],
            }
        try:
            structure = build_project_map(root).to_dict()
            structure_summary = {
                "modules": len(structure.get("modules", [])),
                "classes": len(structure.get("classes", [])),
                "functions": len(structure.get("functions", [])),
                "imports": len(structure.get("imports", [])),
            }
        except Exception:
            structure_summary = {"available": False}

        findings = []
        fix_plan = []
        for item in scan.findings[:160]:
            finding = item.to_dict()
            finding["evidence"] = _scrub(finding.get("evidence", ""))
            finding["path"] = _scrub(finding.get("path", ""), 180)
            findings.append(finding)
            if item.severity in {"critical", "high", "medium"}:
                fix_plan.append({
                    "source": "static-analysis",
                    "finding": item.title,
                    "severity": item.severity,
                    "location": f"{item.path}:{item.line}",
                    "recommended_change": _scrub(item.remediation, 700),
                    "execution": "proposal_only",
                    "reason": "This is a public repository owned by another party; AegisForge will not alter its files or submit changes without maintainer authorization.",
                })

        advisory_findings = dependency.get("findings", [])
        if not isinstance(advisory_findings, list):
            advisory_findings = []
        for item in advisory_findings[:60]:
            if isinstance(item, dict):
                fix_plan.append({
                    "source": "OSV.dev",
                    "finding": _scrub(item.get("id") or item.get("summary") or "Dependency advisory", 240),
                    "severity": _scrub(item.get("severity") or "unknown", 40),
                    "recommended_change": "Review the advisory's affected range and upgrade to a fixed version when the maintainer's compatibility tests pass.",
                    "execution": "proposal_only",
                    "reason": "Dependency changes require project-owner approval and regression testing.",
                })

        result = {
            "repository": slug,
            "repository_url": f"https://github.com/{slug}",
            "homepage": safe_homepage,
            "description": safe_description,
            "default_branch": branch,
            "language": safe_language,
            "source_files_inspected": file_count,
            "source_archive_bytes": len(archive_bytes),
            "static_analysis": {
                "complete": not scan.errors and not warnings,
                "scanned_files": scan.scanned_files,
                "skipped_files": scan.skipped_files,
                "summary": scan.summary(),
                "findings": findings,
                "errors": [_scrub(error, 240) for error in scan.errors[:30]],
            },
            "project_structure": structure_summary,
            "dependency_audit": {
                "source": "OSV.dev",
                "online": bool(dependency.get("online")),
                "dependency_count": int(dependency.get("dependency_count") or 0),
                "findings": advisory_findings[:60],
                "errors": [_scrub(error, 240) for error in dependency.get("errors", [])[:20]],
            },
            "fix_plan": fix_plan[:120],
            "actions_taken": [
                "Fetched a bounded public source archive from the discovered repository branch.",
                "Extracted supported source and lockfiles without executing project code.",
                "Ran AegisForge static rules and optional package-coordinate advisory lookup.",
            ],
            "actions_not_taken": [
                "No files were changed.",
                "No tests, binaries, scripts or robot firmware were executed.",
                "No network requests were made to the project's running services.",
                "No issue, commit or pull request was submitted to the repository.",
            ],
            "warnings": warnings,
            "assessment_boundary": "Read-only assessment of public source. A finding is a lead for review, not proof of exploitability.",
        }
    _store_cache(cache_key, result)
    return result


def _resolve_public_address(host: str, port: int) -> str:
    try:
        records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise AgentError("The website hostname could not be resolved.") from exc
    addresses = []
    for record in records:
        address = record[4][0].split("%", 1)[0]
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            continue
        if not parsed.is_global:
            raise AgentError("The site resolved to a non-public network address; the request was blocked.")
        addresses.append(address)
    if not addresses:
        raise AgentError("The website did not resolve to a public IP address.")
    return addresses[0]


def _normalise_site_url(value: str) -> tuple[str, str, int, str, bool]:
    candidate = str(value or "").strip()
    if len(candidate) > 1800:
        raise AgentError("Website address is too long.")
    if "://" not in candidate:
        candidate = "https://" + candidate
    try:
        parsed = urllib.parse.urlsplit(candidate)
        if parsed.scheme not in {"https", "http"} or not parsed.hostname:
            raise AgentError("Enter a valid public website URL.")
        if parsed.username or parsed.password:
            raise AgentError("Website URLs must not contain credentials.")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if port not in (80, 443):
            raise AgentError("Only standard public web ports 80 and 443 are supported.")
        host = parsed.hostname.encode("idna").decode("ascii").lower()
        if host in {"localhost", "localhost.localdomain"} or "." not in host:
            raise AgentError("Only public internet hostnames can be checked.")
        path = parsed.path or "/"
        if not path.startswith("/") or any(ord(ch) < 32 for ch in path):
            raise AgentError("Website path is invalid.")
        path = path[:1000]
        https = parsed.scheme == "https"
        if (https and port != 443) or (not https and port != 80):
            raise AgentError("The URL scheme and port must match (HTTP 80 or HTTPS 443).")
        return host, path, port, parsed.scheme, https
    except (UnicodeError, ValueError) as exc:
        if isinstance(exc, AgentError):
            raise
        raise AgentError("Enter a valid public website URL.") from exc


def inspect_website(value: str) -> dict[str, Any]:
    url = _clean_homepage(value)
    if not url:
        raise AgentError("Enter a valid HTTP or HTTPS website address.")
    host, path, port, scheme, https = _normalise_site_url(url)
    cache_key = "site:" + scheme + "://" + host + path
    cached = _cached(cache_key, 600)
    if cached is not None:
        return cached
    address = _resolve_public_address(host, port)

    raw = None
    findings: list[dict[str, Any]] = []
    try:
        raw = socket.create_connection((address, port), timeout=8)
        if https:
            context = ssl.create_default_context()
            connection = context.wrap_socket(raw, server_hostname=host)
            raw = None
            tls_version = connection.version()
        else:
            connection = raw
            raw = None
            tls_version = None
        host_header = host if port in (80, 443) else f"{host}:{port}"
        request_path = urllib.parse.quote(path, safe="/%:@!$&'()*+,;=-._~")
        request = (
            f"HEAD {request_path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            "User-Agent: AegisForge-Agent/0.7\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii", errors="strict")
        connection.sendall(request)
        response = http.client.HTTPResponse(connection)
        response.begin()
        status = int(response.status)
        headers: dict[str, list[str]] = defaultdict(list)
        for key, header_value in response.getheaders():
            headers[key.lower()].append(header_value[:2000])
        connection.close()
    except ssl.SSLCertVerificationError:
        findings.append({
            "rule_id": "WEB_TLS_CERT_INVALID",
            "severity": "high",
            "title": "TLS certificate validation failed",
            "evidence": "The HTTPS certificate could not be verified by the platform trust store.",
            "remediation": "Install a valid certificate for this hostname and correct the certificate chain and expiry.",
        })
        return {
            "url": url, "hostname": host, "status": "tls_error",
            "findings": findings, "assessment": "One passive TLS connection attempt; no active probing.",
        }
    except (OSError, ssl.SSLError, http.client.HTTPException, UnicodeError) as exc:
        raise AgentError(f"The passive website check could not complete ({type(exc).__name__}).") from exc
    finally:
        if raw is not None:
            raw.close()

    def header(name: str) -> str:
        return ", ".join(headers.get(name.lower(), []))

    if https and not header("strict-transport-security"):
        findings.append({
            "rule_id": "WEB_HSTS_MISSING", "severity": "medium",
            "title": "HTTP Strict Transport Security is not advertised",
            "evidence": "Strict-Transport-Security response header is absent.",
            "remediation": "After confirming HTTPS works across the site and all subdomains, add a suitable Strict-Transport-Security policy.",
        })
    if not header("content-security-policy"):
        findings.append({
            "rule_id": "WEB_CSP_MISSING", "severity": "medium",
            "title": "Content Security Policy is not advertised",
            "evidence": "Content-Security-Policy response header is absent.",
            "remediation": "Define a restrictive Content-Security-Policy, starting in report-only mode and allowing only required script, style, image and connection sources.",
        })
    if header("x-content-type-options").lower() != "nosniff":
        findings.append({
            "rule_id": "WEB_NOSNIFF_MISSING", "severity": "low",
            "title": "MIME-sniffing protection is not confirmed",
            "evidence": "X-Content-Type-Options: nosniff was not present.",
            "remediation": "Set X-Content-Type-Options: nosniff.",
        })
    csp = header("content-security-policy").lower()
    if not header("x-frame-options") and "frame-ancestors" not in csp:
        findings.append({
            "rule_id": "WEB_FRAME_GUARD_MISSING", "severity": "low",
            "title": "Clickjacking protection is not confirmed",
            "evidence": "Neither X-Frame-Options nor a CSP frame-ancestors directive was observed.",
            "remediation": "Set a restrictive Content-Security-Policy frame-ancestors directive; use X-Frame-Options for legacy clients where appropriate.",
        })
    if not header("referrer-policy"):
        findings.append({
            "rule_id": "WEB_REFERRER_POLICY_MISSING", "severity": "low",
            "title": "Referrer policy is not advertised",
            "evidence": "Referrer-Policy response header is absent.",
            "remediation": "Set Referrer-Policy: strict-origin-when-cross-origin or a stricter policy suitable for the application.",
        })
    if not header("permissions-policy"):
        findings.append({
            "rule_id": "WEB_PERMISSIONS_POLICY_MISSING", "severity": "low",
            "title": "Permissions Policy is not advertised",
            "evidence": "Permissions-Policy response header is absent.",
            "remediation": "Set a Permissions-Policy that disables browser capabilities the site does not use.",
        })
    server = header("server")
    if server:
        findings.append({
            "rule_id": "WEB_SERVER_BANNER", "severity": "info",
            "title": "Server technology banner is exposed",
            "evidence": "A Server response header is present.",
            "remediation": "Remove unnecessary version and implementation details from public response headers.",
        })
    cookie_headers = headers.get("set-cookie", [])
    for cookie in cookie_headers[:8]:
        low = cookie.lower()
        flags = []
        if https and "secure" not in low:
            flags.append("Secure")
        if "httponly" not in low:
            flags.append("HttpOnly")
        if "samesite=" not in low:
            flags.append("SameSite")
        if flags:
            findings.append({
                "rule_id": "WEB_COOKIE_FLAGS",
                "severity": "medium" if "Secure" in flags or "HttpOnly" in flags else "low",
                "title": "A response cookie is missing recommended flags",
                "evidence": "Set-Cookie response observed without: " + ", ".join(flags) + ".",
                "remediation": "Set Secure on HTTPS cookies, HttpOnly for cookies not read by JavaScript, and an appropriate SameSite attribute.",
            })
    result = {
        "url": url, "hostname": host, "resolved_public_ip": address,
        "http_status": status, "tls": tls_version,
        "redirect_location": header("location") or None,
        "headers_observed": sorted(headers.keys()),
        "findings": findings,
        "finding_count": len(findings),
        "assessment": "Passive HEAD request and TLS handshake only. No crawling, payloads, login attempts, port scans, exploitation or changes.",
        "limitations": [
            "HEAD responses can differ from normal page responses and may omit cookies or application headers.",
            "A missing header is a hardening observation, not proof of an exploitable vulnerability.",
            "Redirects are reported but not followed; each additional host must be separately checked.",
            "No application routes, APIs, forms, scripts, authentication or business logic were tested.",
        ],
    }
    _store_cache(cache_key, result)
    return result


class Handler(BaseHTTPRequestHandler):
    server_version = "AegisForgeAgent"
    sys_version = ""

    def log_message(self, fmt: str, *args: Any) -> None:
        # Avoid writing user-supplied URLs or query strings into public logs.
        super().log_message("%s", "request")

    def _origin_allowed(self) -> bool:
        origin = self.headers.get("Origin")
        return not origin or origin in ALLOWED_ORIGINS

    def _send(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        origin = self.headers.get("Origin")
        if origin and origin in ALLOWED_ORIGINS:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _rate_ok(self) -> bool:
        client = self.client_address[0]
        now = time.monotonic()
        with _rate_lock:
            events = _rate_events[client]
            while events and now - events[0] > RATE_WINDOW:
                events.popleft()
            if len(events) >= RATE_LIMIT:
                return False
            events.append(now)
            return True

    def do_OPTIONS(self) -> None:
        if not self._origin_allowed():
            self._send(403, {"error": "Origin is not allowed."})
            return
        self._send(204, {})

    def do_GET(self) -> None:
        if not self._origin_allowed():
            self._send(403, {"error": "Origin is not allowed."})
            return
        parsed = urllib.parse.urlsplit(self.path)
        # Render's health probe must remain reliable even when user-facing API
        # traffic reaches its per-client quota.
        if parsed.path not in {"/health", "/api/health"} and not self._rate_ok():
            self._send(429, {"error": "Request limit reached. Try again shortly."})
            return
        query = urllib.parse.parse_qs(parsed.query, max_num_fields=12)
        try:
            if parsed.path in {"/health", "/api/health"}:
                self._send(200, {
                    "service": "AegisForge hosted agent",
                    "status": "ready",
                    "version": VERSION,
                    "capabilities": ["public-target-discovery", "source-static-analysis", "osv-dependency-audit", "passive-website-check", "remediation-plans"],
                })
            elif parsed.path == "/api/discover":
                lane = (query.get("lane") or ["all"])[0].lower()
                self._send(200, discover(lane))
            elif parsed.path == "/api/inspect":
                repository = (query.get("repo") or [""])[0]
                branch = (query.get("branch") or ["main"])[0]
                homepage = (query.get("homepage") or [""])[0]
                description = (query.get("description") or [""])[0]
                language = (query.get("language") or [""])[0]
                self._send(200, inspect_repository(repository, branch, homepage, description, language))
            elif parsed.path == "/api/site-check":
                website = (query.get("url") or [""])[0]
                self._send(200, inspect_website(website))
            else:
                self._send(404, {"error": "Unknown AegisForge endpoint."})
        except AgentError as exc:
            self._send(400, {"error": str(exc)})
        except urllib.error.HTTPError as exc:
            status = 429 if exc.code in {403, 429} else 502
            self._send(status, {"error": "A public discovery source refused or could not complete the request.", "source_status": exc.code})
        except (TimeoutError, urllib.error.URLError, OSError) as exc:
            self._send(502, {"error": f"A public source could not be reached ({type(exc).__name__})."})
        except Exception:
            self._send(500, {"error": "The assessment could not be completed. No target was modified."})

    def do_POST(self) -> None:
        self._send(405, {"error": "This read-only discovery API does not accept write or execution requests."})


def main() -> None:
    port = int(os.environ.get("PORT", "10000"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    server.daemon_threads = True
    server.serve_forever()


if __name__ == "__main__":
    main()
