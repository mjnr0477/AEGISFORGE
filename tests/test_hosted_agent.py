from __future__ import annotations

import io
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "agent-service"))
import app as agent


class HostedAgentValidationTests(unittest.TestCase):
    def test_repository_slug_accepts_public_owner_and_repo(self):
        self.assertEqual(agent._safe_repo_slug("octocat/hello-world"), "octocat/hello-world")

    def test_repository_slug_rejects_url_and_extra_path(self):
        for value in ("https://github.com/octocat/repo", "octocat/repo/extra", "../repo", "owner with space/repo"):
            with self.subTest(value=value), self.assertRaises(agent.AgentError):
                agent._safe_repo_slug(value)

    def test_unknown_discovery_lane_is_rejected(self):
        with self.assertRaises(agent.AgentError):
            agent.discover("unknown")

    def test_repository_branch_rejects_traversal(self):
        for branch in ("../main", "/main", "main/../other", "main//evil"):
            with self.subTest(branch=branch), self.assertRaises(agent.AgentError):
                agent.inspect_repository("owner/repo", branch=branch)

    def test_site_url_blocks_loopback(self):
        host, path, port, scheme, https = agent._normalise_site_url("http://127.0.0.1/")
        self.assertEqual(host, "127.0.0.1")
        with self.assertRaises(agent.AgentError):
            agent._resolve_public_address(host, port)

    def test_site_url_rejects_non_web_ports(self):
        with self.assertRaises(agent.AgentError):
            agent._normalise_site_url("https://example.com:8443")

    def test_site_url_rejects_embedded_credentials(self):
        with self.assertRaises(agent.AgentError):
            agent._normalise_site_url("https://user:password@example.com")

    def test_extracts_supported_source_from_archive_without_execution(self):
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as output:
            output.writestr("demo-main/src/app.py", "value = input()\neval(value)\n")
            output.writestr("demo-main/README.md", "not scanned")
        with tempfile.TemporaryDirectory() as temporary:
            count, warnings = agent._extract_supported_files(archive.getvalue(), Path(temporary))
            self.assertEqual(count, 1)
            self.assertEqual(warnings, [])
            self.assertTrue((Path(temporary) / "demo-main/src/app.py").is_file())

    def test_archive_path_traversal_is_skipped(self):
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as output:
            output.writestr("../escape.py", "print('unsafe')")
            output.writestr("repo/main.py", "print('safe')")
        with tempfile.TemporaryDirectory() as temporary:
            count, warnings = agent._extract_supported_files(archive.getvalue(), Path(temporary))
            self.assertEqual(count, 1)
            self.assertTrue(warnings)
            self.assertFalse((Path(temporary).parent / "escape.py").exists())

    def test_secret_evidence_is_redacted(self):
        value = agent._scrub("token='ghp_abcdefghijklmnopqrstuvwxyz1234567890'")
        self.assertNotIn("abcdefghijklmnopqrstuvwxyz1234567890", value)
        self.assertIn("<redacted", value)

    def test_homepage_rejects_credential_urls(self):
        self.assertIsNone(agent._clean_homepage("https://u:p@example.com"))

    def test_discovery_lanes_cover_requested_fields(self):
        self.assertEqual(set(agent.LANES), {"web", "software", "ai", "robotics"})
        self.assertIn("robotics", agent.LANES)


if __name__ == "__main__":
    unittest.main()
