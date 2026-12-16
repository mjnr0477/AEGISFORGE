import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aegisforge.dependencies import (
    _parse_go_sum,
    _parse_npm_lock,
    _parse_pipfile_lock,
    _parse_composer_lock,
    _parse_gemfile_lock,
    _parse_gradle_lock,
    _parse_requirements,
    _parse_simple_toml_lock,
    audit_dependencies,
    query_osv,
)


class DependencyParserTests(unittest.TestCase):
    def test_requirements_only_accept_exact_pins(self):
        parsed = _parse_requirements(
            "requests==2.31.0\nflask>=2.0\n# comment\nDemo[extra]==1.2.3 ; python_version>='3.10'\n-e .\n",
            "requirements.txt",
        )
        self.assertEqual(
            [(item["name"], item["version"]) for item in parsed],
            [("requests", "2.31.0"), ("Demo", "1.2.3")],
        )

    def test_npm_lock_includes_nested_and_scoped_packages(self):
        parsed = _parse_npm_lock(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "app", "version": "1.0.0"},
                    "node_modules/lodash": {"version": "4.17.21"},
                    "node_modules/@scope/pkg": {"version": "2.0.0"},
                    "node_modules/parent/node_modules/child": {"version": "3.0.0"},
                    "node_modules/local": {"link": True},
                },
            },
            "package-lock.json",
        )
        self.assertEqual(
            {(item["name"], item["version"]) for item in parsed},
            {("lodash", "4.17.21"), ("@scope/pkg", "2.0.0"), ("child", "3.0.0")},
        )

    def test_poetry_and_cargo_lock_tables(self):
        poetry = _parse_simple_toml_lock(
            '[[package]]\nname = "urllib3"\nversion = "2.2.1"\n\n[[package]]\nname = "requests"\nversion = "2.31.0"\n',
            "poetry.lock",
            "PyPI",
        )
        cargo = _parse_simple_toml_lock(
            '[[package]]\nname = "serde"\nversion = "1.0.200"\n',
            "Cargo.lock",
            "crates.io",
        )
        self.assertEqual([item["name"] for item in poetry], ["urllib3", "requests"])
        self.assertEqual(cargo[0]["ecosystem"], "crates.io")

    def test_go_sum_preserves_resolved_version_prefix(self):
        parsed = _parse_go_sum("golang.org/x/text v0.15.0 h1:abc\ngolang.org/x/text v0.15.0/go.mod h1:def\n", "go.sum")
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["version"], "v0.15.0")

    def test_pipfile_composer_gems_and_gradle_lockfiles(self):
        pipfile = _parse_pipfile_lock(
            {"default": {"flask": {"version": "==3.0.0"}}, "develop": {"pytest": {"version": "==8.0.0"}}},
            "Pipfile.lock",
        )
        composer = _parse_composer_lock(
            {"packages": [{"name": "symfony/console", "version": "v7.0.0"}], "packages-dev": []},
            "composer.lock",
        )
        gems = _parse_gemfile_lock(
            "GEM\n  specs:\n    rack (3.0.0)\n    rails (7.1.0)\n\nPLATFORMS\n",
            "Gemfile.lock",
        )
        gradle = _parse_gradle_lock("org.example:library:1.2.3=compileClasspath,runtimeClasspath\n", "gradle.lockfile")
        self.assertEqual({item["name"] for item in pipfile}, {"flask", "pytest"})
        self.assertEqual(composer[0]["ecosystem"], "Packagist")
        self.assertEqual({item["name"] for item in gems}, {"rack", "rails"})
        self.assertEqual(gradle[0]["name"], "org.example:library")
        self.assertEqual(gradle[0]["version"], "1.2.3")

    def test_inventory_is_local_by_default(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
            with patch("aegisforge.dependencies.query_osv") as query:
                report = audit_dependencies(root, online=False)
            query.assert_not_called()
            self.assertFalse(report["online"])
            self.assertEqual(report["dependency_count"], 1)
            self.assertEqual(report["findings"], [])

    def test_inventory_skips_symlink_lockfiles(self):
        with tempfile.TemporaryDirectory() as folder, tempfile.TemporaryDirectory() as outside:
            root = Path(folder)
            source = Path(outside) / "requirements.txt"
            source.write_text("requests==2.31.0\\n", encoding="utf-8")
            link = root / "requirements.txt"
            try:
                link.symlink_to(source)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks are unavailable on this platform")
            report = audit_dependencies(root)
            self.assertEqual(report["dependency_count"], 0)
            self.assertTrue(any("symbolic link skipped" in error for error in report["errors"]))


class OsvClientTests(unittest.TestCase):
    def test_query_osv_hydrates_vulnerabilities_and_sends_only_coordinates(self):
        captured = []

        class Response:
            def __init__(self, payload):
                self.payload = payload
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def read(self, limit):
                return json.dumps(self.payload).encode("utf-8")

        def fake_urlopen(request, timeout):
            captured.append(request)
            if request.full_url.endswith("/querybatch"):
                return Response({"results": [{"vulns": [{"id": "GHSA-1234-abcd", "modified": "2026-12-01T00:00:00Z"}]}]})
            return Response({
                "id": "GHSA-1234-abcd",
                "summary": "A test advisory",
                "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L"}],
                "references": [{"type": "WEB", "url": "https://example.test/advisory"}],
            })

        dependencies = [{
            "ecosystem": "PyPI",
            "name": "requests",
            "version": "2.31.0",
            "sources": ["requirements.txt"],
        }]
        with patch("aegisforge.dependencies.urllib.request.urlopen", side_effect=fake_urlopen):
            findings, errors = query_osv(dependencies)

        self.assertEqual(errors, [])
        self.assertEqual(findings[0]["id"], "GHSA-1234-abcd")
        self.assertEqual(findings[0]["summary"], "A test advisory")
        self.assertEqual(findings[0]["severity_vectors"], ["CVSS:3.1/AV:N/AC:L"])
        self.assertEqual(len(captured), 2)
        sent = json.loads(captured[0].data.decode("utf-8"))
        self.assertEqual(sent["queries"][0]["package"], {"name": "requests", "ecosystem": "PyPI"})
        self.assertEqual(sent["queries"][0]["version"], "2.31.0")
        self.assertNotIn("requirements.txt", captured[0].data.decode("utf-8"))


    def test_query_osv_follows_per_dependency_pagination(self):
        dependencies = [{
            "ecosystem": "PyPI",
            "name": "sample",
            "version": "1.0.0",
            "sources": ["requirements.txt"],
        }]
        requests = []

        def fake_post(url, payload, timeout):
            requests.append(payload)
            if len(requests) == 1:
                return {"results": [{
                    "vulns": [{"id": "OSV-ONE", "modified": "2026-12-01"}],
                    "next_page_token": "page-two",
                }]}
            return {"results": [{"vulns": [{"id": "OSV-TWO", "modified": "2026-12-02"}]}]}

        with patch("aegisforge.dependencies._post_json", side_effect=fake_post):
            with patch("aegisforge.dependencies._get_advisory", return_value={"summary": "advisory", "severity": [], "references": []}):
                findings, errors = query_osv(dependencies)

        self.assertEqual(errors, [])
        self.assertEqual({item["id"] for item in findings}, {"OSV-ONE", "OSV-TWO"})
        self.assertNotIn("page_token", requests[0]["queries"][0])
        self.assertEqual(requests[1]["queries"][0]["page_token"], "page-two")

    def test_query_errors_are_reported_not_silently_clean(self):
        dependencies = [{
            "ecosystem": "npm",
            "name": "left-pad",
            "version": "1.3.0",
            "sources": ["package-lock.json"],
        }]
        with patch("aegisforge.dependencies._post_json", side_effect=OSError("offline")):
            findings, errors = query_osv(dependencies)
        self.assertEqual(findings, [])
        self.assertTrue(any("OSV query failed" in error for error in errors))


if __name__ == "__main__":
    unittest.main()
