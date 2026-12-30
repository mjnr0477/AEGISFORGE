"""Passive, read-only checks for an explicitly authorized public website.

This module is deliberately not a vulnerability scanner or penetration tester.
It performs a small number of bounded HTTP GET requests, follows only same-host
redirects, and reports observable security-header/configuration signals.
"""
from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit, urlunsplit

MAX_URL_LENGTH = 2048
MAX_REDIRECTS = 3
REQUEST_TIMEOUT_SECONDS = 6
USER_AGENT = "AegisForge-PassiveSiteAudit/0.1 (+read-only; authorized-assessment)"


class SiteAuditError(ValueError):
    """The target is outside the safe, public, read-only audit boundary."""


@dataclass(frozen=True)
class SiteResponse:
    requested_url: str
    final_url: str
    status_code: int
    reason: str
    headers: dict[str, list[str]]
    redirect_count: int
    tls_verified: bool
    certificate_expires_at: str | None
    redirect_blocked: str | None = None


def _validate_url(value: str) -> tuple[str, str, int, str]:
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_URL_LENGTH:
        raise SiteAuditError("Enter a valid public website URL (maximum 2048 characters).")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise SiteAuditError("The website URL contains unsupported control characters.")
    try:
        parsed = urlsplit(value.strip())
        port = parsed.port
    except ValueError as exc:
        raise SiteAuditError("The website URL is malformed.") from exc

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise SiteAuditError("Only HTTP or HTTPS website URLs are supported.")
    if not parsed.hostname or parsed.username or parsed.password:
        raise SiteAuditError("The URL must contain a hostname and must not contain credentials.")
    if parsed.query or parsed.fragment:
        raise SiteAuditError("Remove query strings and fragments; the audit accepts only a clean page URL.")
    expected_port = 443 if scheme == "https" else 80
    if port is not None and port != expected_port:
        raise SiteAuditError("Only the standard HTTP (80) and HTTPS (443) ports are allowed.")

    hostname = parsed.hostname.rstrip(".").lower()
    if not hostname or "%" in hostname:
        raise SiteAuditError("The hostname is not valid for a public website audit.")
    try:
        ipaddress.ip_address(hostname)
        is_ip_literal = True
    except ValueError:
        is_ip_literal = False
    if hostname in {"localhost", "localhost.localdomain"} or hostname.endswith(".localhost"):
        raise SiteAuditError("Local and private network targets are not eligible for a public website audit.")

    path = parsed.path or "/"
    if not path.startswith("/") or any(ord(char) < 32 or ord(char) == 127 for char in path):
        raise SiteAuditError("The website path is not valid.")
    display_host = f"[{hostname}]" if ":" in hostname else hostname
    canonical = urlunsplit((scheme, display_host, path, "", ""))
    return canonical, hostname, expected_port, scheme


def _resolve_public_ip(hostname: str, port: int) -> str:
    """Resolve a host and fail closed if any returned address is non-public."""
    try:
        literal = ipaddress.ip_address(hostname)
    except ValueError:
        literal = None
    if literal is not None:
        addresses = [str(literal)]
    else:
        try:
            answers = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise SiteAuditError("The website hostname could not be resolved.") from exc
        addresses = list(dict.fromkeys(answer[4][0] for answer in answers))

    if not addresses:
        raise SiteAuditError("The website hostname did not resolve to an IP address.")
    parsed_addresses = []
    for address in addresses:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError as exc:
            raise SiteAuditError("The website resolved to an invalid IP address.") from exc
        if not ip.is_global:
            raise SiteAuditError("The website resolves to a private, local, reserved, or otherwise non-public network address.")
        parsed_addresses.append(ip)
    # Prefer IPv4 for broad compatibility while keeping the validated address pinned.
    parsed_addresses.sort(key=lambda item: item.version != 4)
    return str(parsed_addresses[0])


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, hostname: str, address: str, port: int, timeout: float):
        super().__init__(hostname, port=port, timeout=timeout)
        self._pinned_address = address

    def connect(self) -> None:
        self.sock = socket.create_connection(
            (self._pinned_address, self.port), self.timeout, self.source_address
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, hostname: str, address: str, port: int, timeout: float, context: ssl.SSLContext):
        super().__init__(hostname, port=port, timeout=timeout, context=context)
        self._pinned_address = address

    def connect(self) -> None:
        raw = socket.create_connection(
            (self._pinned_address, self.port), self.timeout, self.source_address
        )
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


def _request_once(url: str, hostname: str, port: int, scheme: str, address: str) -> tuple[int, str, dict[str, list[str]], str | None]:
    parsed = urlsplit(url)
    connection: http.client.HTTPConnection
    if scheme == "https":
        connection = _PinnedHTTPSConnection(
            hostname, address, port, REQUEST_TIMEOUT_SECONDS, ssl.create_default_context()
        )
    else:
        connection = _PinnedHTTPConnection(hostname, address, port, REQUEST_TIMEOUT_SECONDS)

    request_path = parsed.path or "/"
    try:
        connection.request("GET", request_path, headers={
            "Host": (f"[{hostname}]" if ":" in hostname else hostname) if port in {80, 443} else f"{hostname}:{port}",
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1",
            "Range": "bytes=0-0",
            "Connection": "close",
        })
        response = connection.getresponse()
        headers: dict[str, list[str]] = {}
        for key, value in response.getheaders():
            headers.setdefault(key.lower(), []).append(value.strip())
        certificate_expires_at = None
        if scheme == "https" and getattr(connection, "sock", None):
            certificate = connection.sock.getpeercert()
            not_after = certificate.get("notAfter") if certificate else None
            if not_after:
                try:
                    expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    certificate_expires_at = expiry.isoformat()
                except ValueError:
                    certificate_expires_at = None
        # Do not consume or store the response body. Closing the connection after
        # reading headers bounds bandwidth and avoids downloading user content.
        return response.status, response.reason or "", headers, certificate_expires_at
    finally:
        connection.close()


def _fetch_site(url: str) -> SiteResponse:
    requested, original_host, _, _ = _validate_url(url)
    current = requested
    redirect_count = 0
    redirect_blocked = None
    tls_verified = True
    certificate_expires_at = None

    while True:
        canonical, hostname, port, scheme = _validate_url(current)
        if hostname != original_host:
            redirect_blocked = "A redirect to a different hostname was blocked."
            break
        address = _resolve_public_ip(hostname, port)
        try:
            status, reason, headers, certificate_expires_at = _request_once(
                canonical, hostname, port, scheme, address
            )
        except ssl.SSLError as exc:
            if scheme == "https":
                raise SiteAuditError("The website's HTTPS certificate or TLS handshake could not be verified.") from exc
            raise SiteAuditError("The website connection could not be completed.") from exc
        except (OSError, TimeoutError, http.client.HTTPException) as exc:
            raise SiteAuditError("The website did not respond within the safe connection limits.") from exc

        locations = headers.get("location", [])
        if status not in {301, 302, 303, 307, 308} or not locations:
            return SiteResponse(
                requested_url=requested,
                final_url=canonical,
                status_code=status,
                reason=reason,
                headers=headers,
                redirect_count=redirect_count,
                tls_verified=(scheme == "https"),
                certificate_expires_at=certificate_expires_at,
                redirect_blocked=redirect_blocked,
            )
        if redirect_count >= MAX_REDIRECTS:
            redirect_blocked = "The redirect limit was reached."
            break

        destination = urljoin(canonical, locations[0])
        try:
            next_canonical, next_host, _, next_scheme = _validate_url(destination)
        except SiteAuditError:
            redirect_blocked = "A redirect to an unsupported URL was blocked."
            break
        if next_host != original_host:
            redirect_blocked = "A redirect to a different hostname was blocked."
            break
        if scheme == "https" and next_scheme != "https":
            redirect_blocked = "A redirect from HTTPS to HTTP was blocked."
            break
        current = next_canonical
        redirect_count += 1

    return SiteResponse(
        requested_url=requested,
        final_url=current,
        status_code=0,
        reason="Redirect not followed",
        headers={},
        redirect_count=redirect_count,
        tls_verified=tls_verified,
        certificate_expires_at=certificate_expires_at,
        redirect_blocked=redirect_blocked,
    )


def _first(headers: dict[str, list[str]], name: str) -> str:
    values = headers.get(name.lower(), [])
    return values[0] if values else ""


def _make_check(code: str, title: str, status: str, severity: str, detail: str, recommendation: str) -> dict[str, str]:
    return {
        "code": code,
        "title": title,
        "status": status,
        "severity": severity,
        "detail": detail,
        "recommendation": recommendation,
    }


def audit_public_site(url: str) -> dict[str, object]:
    """Perform a small, passive audit of one public page on an authorized site."""
    response = _fetch_site(url)
    headers = response.headers
    https = response.final_url.lower().startswith("https://")
    checks: list[dict[str, str]] = []

    if https:
        checks.append(_make_check(
            "SITE-HTTPS", "HTTPS transport", "pass", "info",
            "The page was reached over HTTPS with certificate verification enabled.",
            "Keep HTTPS enabled and renew certificates before they expire.",
        ))
    else:
        checks.append(_make_check(
            "SITE-HTTPS", "HTTPS transport", "finding", "high",
            "The page was reached over unencrypted HTTP.",
            "Redirect all HTTP traffic to HTTPS and use a currently valid TLS certificate.",
        ))

    if response.status_code == 0:
        checks.append(_make_check(
            "SITE-REDIRECT", "Redirect handling", "review", "medium",
            response.redirect_blocked or "A redirect could not be safely completed.",
            "Review the redirect manually and keep the destination on the same approved hostname.",
        ))
    elif 200 <= response.status_code < 400:
        checks.append(_make_check(
            "SITE-HTTP", "HTTP response", "pass", "info",
            f"The page returned HTTP {response.status_code}.",
            "Monitor availability and ensure public pages return the expected status.",
        ))
    else:
        checks.append(_make_check(
            "SITE-HTTP", "HTTP response", "review", "low",
            f"The page returned HTTP {response.status_code}; this may be intentional for the selected path.",
            "Review the response and confirm that the URL points to the intended public page.",
        ))

    csp = ", ".join(headers.get("content-security-policy", []))
    if csp:
        checks.append(_make_check(
            "SITE-CSP", "Content Security Policy", "pass", "info",
            "A Content-Security-Policy header is present.",
            "Review the policy for unsafe directives and keep it aligned with the application.",
        ))
    else:
        checks.append(_make_check(
            "SITE-CSP", "Content Security Policy", "finding", "medium",
            "No Content-Security-Policy header was observed on this response.",
            "Define a restrictive Content-Security-Policy, starting with default-src 'self', and test required resources.",
        ))

    hsts = _first(headers, "strict-transport-security")
    if https and hsts:
        checks.append(_make_check(
            "SITE-HSTS", "HTTP Strict Transport Security", "pass", "info",
            "The HTTPS response includes Strict-Transport-Security.",
            "Use an appropriate max-age and includeSubDomains only when every subdomain supports HTTPS.",
        ))
    elif https:
        checks.append(_make_check(
            "SITE-HSTS", "HTTP Strict Transport Security", "finding", "medium",
            "No Strict-Transport-Security header was observed on the HTTPS response.",
            "Consider enabling HSTS after confirming all relevant subdomains support HTTPS.",
        ))
    else:
        checks.append(_make_check(
            "SITE-HSTS", "HTTP Strict Transport Security", "review", "info",
            "HSTS cannot be assessed from an unencrypted HTTP response.",
            "Enable HTTPS first, then add HSTS.",
        ))

    xfo = _first(headers, "x-frame-options").lower()
    has_frame_policy = "frame-ancestors" in csp.lower()
    if xfo in {"deny", "sameorigin"} or has_frame_policy:
        checks.append(_make_check(
            "SITE-FRAME", "Clickjacking protection", "pass", "info",
            "X-Frame-Options or CSP frame-ancestors is present.",
            "Keep framing restricted to the origins that the application genuinely needs.",
        ))
    else:
        checks.append(_make_check(
            "SITE-FRAME", "Clickjacking protection", "finding", "medium",
            "Neither a restrictive X-Frame-Options value nor CSP frame-ancestors was observed.",
            "Set X-Frame-Options to DENY or SAMEORIGIN, or define an appropriate CSP frame-ancestors directive.",
        ))

    for header, code, title, severity, recommendation in [
        ("x-content-type-options", "SITE-NOSNIFF", "MIME sniffing protection", "low", "Set X-Content-Type-Options: nosniff."),
        ("referrer-policy", "SITE-REFERRER", "Referrer policy", "low", "Set a privacy-preserving Referrer-Policy such as strict-origin-when-cross-origin."),
        ("permissions-policy", "SITE-PERMISSIONS", "Browser permissions policy", "low", "Set a Permissions-Policy that disables browser features the site does not use."),
    ]:
        value = _first(headers, header)
        if value and (header != "x-content-type-options" or value.lower() == "nosniff"):
            checks.append(_make_check(code, title, "pass", "info", f"{header} is present.", recommendation))
        else:
            checks.append(_make_check(code, title, "finding", severity, f"{header} was not observed with the expected value.", recommendation))

    set_cookies = headers.get("set-cookie", [])
    if set_cookies:
        insecure = []
        for index, cookie in enumerate(set_cookies, start=1):
            attributes = {part.strip().split("=", 1)[0].lower() for part in cookie.split(";")[1:] if part.strip()}
            missing = [flag for flag in ("secure", "httponly", "samesite") if flag not in attributes]
            if missing:
                insecure.append(f"cookie {index} is missing {', '.join(missing)}")
        if insecure:
            checks.append(_make_check(
                "SITE-COOKIE", "Cookie security attributes", "finding", "medium",
                f"{len(insecure)} cookie(s) may be missing recommended security attributes; cookie values are not collected.",
                "Set Secure, HttpOnly and an appropriate SameSite attribute on session cookies; review each cookie's actual purpose.",
            ))
        else:
            checks.append(_make_check(
                "SITE-COOKIE", "Cookie security attributes", "pass", "info",
                "Observed cookies include Secure, HttpOnly and SameSite attributes.",
                "Keep cookie attributes appropriate to each cookie's purpose.",
            ))
    else:
        checks.append(_make_check(
            "SITE-COOKIE", "Cookie security attributes", "review", "info",
            "The inspected response did not set cookies, so cookie flags could not be assessed.",
            "Review authentication and session cookies on the pages that issue them; this unauthenticated check cannot inspect private routes.",
        ))

    allow_origin = _first(headers, "access-control-allow-origin")
    allow_credentials = _first(headers, "access-control-allow-credentials").lower()
    if allow_origin == "*" and allow_credentials == "true":
        checks.append(_make_check(
            "SITE-CORS", "Cross-origin response policy", "finding", "medium",
            "The response combines wildcard Access-Control-Allow-Origin with credentials enabled.",
            "Use an explicit allowlist of trusted origins and avoid reflecting arbitrary Origin values.",
        ))
    else:
        checks.append(_make_check(
            "SITE-CORS", "Cross-origin response policy", "review", "info",
            "No wildcard-origin plus credentialed CORS combination was observed on this response.",
            "Review CORS rules on API endpoints separately; one page response cannot establish the policy of every route.",
        ))

    server = _first(headers, "server")
    powered = _first(headers, "x-powered-by")
    banners = [value for value in (server, powered) if value]
    if banners:
        checks.append(_make_check(
            "SITE-BANNER", "Technology banner disclosure", "review", "info",
            "The response discloses a server or framework banner: " + "; ".join(banners)[:180],
            "Consider removing unnecessary version details from public response headers.",
        ))
    else:
        checks.append(_make_check(
            "SITE-BANNER", "Technology banner disclosure", "pass", "info",
            "No common server/framework banner was observed in the inspected headers.",
            "Keep infrastructure version details out of public headers where practical.",
        ))

    if response.redirect_blocked:
        checks.append(_make_check(
            "SITE-REDIRECT", "Redirect safety", "review", "medium",
            response.redirect_blocked,
            "Keep redirects on the same approved hostname and on HTTPS.",
        ))

    finding_count = sum(check["status"] == "finding" for check in checks)
    review_count = sum(check["status"] == "review" for check in checks)
    return {
        "operation": "passive_public_site_audit",
        "scope": "One public page; unauthenticated GET request only; no crawling, payloads, login attempts, or state changes.",
        "requested_url": response.requested_url,
        "final_url": response.final_url,
        "http_status": response.status_code or None,
        "http_reason": response.reason,
        "redirect_count": response.redirect_count,
        "tls_verified": response.tls_verified,
        "certificate_expires_at": response.certificate_expires_at,
        "summary": {
            "checks": len(checks),
            "findings": finding_count,
            "reviews": review_count,
            "passed": sum(check["status"] == "pass" for check in checks),
        },
        "checks": checks,
        "limitations": [
            "This is a passive first-pass review, not a penetration test or security certification.",
            "Only one unauthenticated page response is inspected; private routes, APIs, JavaScript behavior, server-side code and dependencies are not assessed.",
            "No exploit payloads, brute force, crawling, form submissions, account access or changes are performed.",
            "A clean result does not prove that the website is secure; findings require human validation.",
            "The authorization declaration is supplied by the operator and is not independently verified.",
        ],
    }
