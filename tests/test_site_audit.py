import unittest
from unittest.mock import patch

from aegisforge.site_audit import (
    SiteAuditError,
    SiteResponse,
    _fetch_site,
    _resolve_public_ip,
    _validate_url,
    audit_public_site,
)


class WebsiteUrlBoundaryTests(unittest.TestCase):
    def test_accepts_clean_https_url(self):
        canonical, host, port, scheme = _validate_url("https://example.com/security")
        self.assertEqual(canonical, "https://example.com/security")
        self.assertEqual(host, "example.com")
        self.assertEqual(port, 443)
        self.assertEqual(scheme, "https")

    def test_rejects_non_http_scheme(self):
        with self.assertRaisesRegex(SiteAuditError, "Only HTTP or HTTPS"):
            _validate_url("ftp://example.com/file")

    def test_rejects_credentials(self):
        with self.assertRaisesRegex(SiteAuditError, "credentials"):
            _validate_url("https://user:password@example.com/")

    def test_rejects_query_and_fragment(self):
        for target in ("https://example.com/?token=secret", "https://example.com/#section"):
            with self.subTest(target=target):
                with self.assertRaisesRegex(SiteAuditError, "query strings and fragments"):
                    _validate_url(target)

    def test_rejects_nonstandard_ports(self):
        with self.assertRaisesRegex(SiteAuditError, "standard HTTP"):
            _validate_url("https://example.com:8443/")

    def test_rejects_localhost(self):
        with self.assertRaisesRegex(SiteAuditError, "Local and private"):
            _validate_url("http://localhost/")

    def test_rejects_private_and_reserved_ip_addresses(self):
        for address in ("127.0.0.1", "10.1.2.3", "192.168.1.2", "169.254.1.2"):
            with self.subTest(address=address):
                with patch("aegisforge.site_audit.socket.getaddrinfo") as resolver:
                    if address == "127.0.0.1":
                        with self.assertRaises(SiteAuditError):
                            _resolve_public_ip(address, 443)
                    else:
                        resolver.return_value = [(None, None, None, None, (address, 443))]
                        with self.assertRaises(SiteAuditError):
                            _resolve_public_ip("example.com", 443)

    def test_rejects_mixed_public_and_private_dns_answers(self):
        with patch("aegisforge.site_audit.socket.getaddrinfo") as resolver:
            resolver.return_value = [
                (None, None, None, None, ("93.184.216.34", 443)),
                (None, None, None, None, ("10.0.0.2", 443)),
            ]
            with self.assertRaises(SiteAuditError):
                _resolve_public_ip("example.com", 443)


class WebsiteAuditReportTests(unittest.TestCase):
    def test_cross_hostname_redirect_is_not_followed(self):
        with patch("aegisforge.site_audit._resolve_public_ip", return_value="93.184.216.34"), \
             patch("aegisforge.site_audit._request_once", return_value=(
                 302, "Found", {"location": ["https://other.example/private"]}, None
             )) as request:
            result = _fetch_site("https://example.com/")
        self.assertEqual(result.status_code, 0)
        self.assertIn("different hostname", result.redirect_blocked.lower())
        request.assert_called_once()

    def test_https_to_http_redirect_is_not_followed(self):
        with patch("aegisforge.site_audit._resolve_public_ip", return_value="93.184.216.34"), \
             patch("aegisforge.site_audit._request_once", return_value=(
                 301, "Moved", {"location": ["http://example.com/"]}, None
             )) as request:
            result = _fetch_site("https://example.com/")
        self.assertEqual(result.status_code, 0)
        self.assertIn("https to http", result.redirect_blocked.lower())
        request.assert_called_once()

    def test_builds_header_report_without_html_or_cookie_values(self):
        response = SiteResponse(
            requested_url="https://example.com/",
            final_url="https://example.com/",
            status_code=200,
            reason="OK",
            headers={
                "content-security-policy": ["default-src 'self'; frame-ancestors 'none'"],
                "strict-transport-security": ["max-age=31536000"],
                "x-frame-options": ["DENY"],
                "x-content-type-options": ["nosniff"],
                "referrer-policy": ["strict-origin-when-cross-origin"],
                "permissions-policy": ["camera=(), microphone=()"],
                "set-cookie": ["session=do-not-disclose; Secure; HttpOnly; SameSite=Lax"],
                "server": ["example"],
            },
            redirect_count=0,
            tls_verified=True,
            certificate_expires_at=None,
        )
        with patch("aegisforge.site_audit._fetch_site", return_value=response):
            result = audit_public_site("https://example.com/")
        self.assertEqual(result["operation"], "passive_public_site_audit")
        self.assertEqual(result["http_status"], 200)
        self.assertEqual(result["summary"]["findings"], 0)
        serialized = str(result)
        self.assertNotIn("do-not-disclose", serialized)
        self.assertIn("SITE-CORS", serialized)

    def test_reports_plain_http_as_high_severity_finding(self):
        response = SiteResponse(
            requested_url="http://example.com/",
            final_url="http://example.com/",
            status_code=200,
            reason="OK",
            headers={},
            redirect_count=0,
            tls_verified=True,
            certificate_expires_at=None,
        )
        with patch("aegisforge.site_audit._fetch_site", return_value=response):
            result = audit_public_site("http://example.com/")
        https_check = next(item for item in result["checks"] if item["code"] == "SITE-HTTPS")
        self.assertEqual(https_check["severity"], "high")
        self.assertEqual(https_check["status"], "finding")


if __name__ == "__main__":
    unittest.main()
