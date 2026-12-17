from pathlib import Path
import re
import unittest


PREVIEW = Path(__file__).resolve().parents[1] / "hosted-preview"


class HostedPreviewBoundaryTests(unittest.TestCase):
    def test_preview_assets_exist_and_are_self_hosted(self):
        html = (PREVIEW / "showcase.html").read_text(encoding="utf-8")
        self.assertIn('href="./preview.css"', html)
        self.assertIn('src="./preview.js"', html)
        self.assertTrue((PREVIEW / "preview.css").is_file())
        self.assertTrue((PREVIEW / "preview.js").is_file())

    def test_preview_has_no_file_upload_or_form_controls(self):
        html = (PREVIEW / "showcase.html").read_text(encoding="utf-8").lower()
        self.assertNotRegex(html, r"<input\b")
        self.assertNotRegex(html, r"<form\b")
        self.assertNotIn('type="file"', html)
        self.assertNotIn('enctype="multipart/form-data"', html)

    def test_preview_disallows_network_connections(self):
        html = (PREVIEW / "showcase.html").read_text(encoding="utf-8").lower()
        self.assertRegex(html, r"connect-src\s+'none'")
        self.assertNotIn("http-equiv=\"refresh\"", html)
        script = (PREVIEW / "preview.js").read_text(encoding="utf-8")
        forbidden = (
            r"\bfetch\s*\(",
            r"\bXMLHttpRequest\b",
            r"\bWebSocket\b",
            r"\bEventSource\b",
            r"\bsendBeacon\s*\(",
            r"\bimportScripts\s*\(",
        )
        for pattern in forbidden:
            with self.subTest(pattern=pattern):
                self.assertIsNone(re.search(pattern, script))

    def test_dynamic_report_rendering_uses_text_apis_only(self):
        script = (PREVIEW / "preview.js").read_text(encoding="utf-8")
        self.assertNotIn("insertAdjacentHTML", script)
        self.assertNotIn("document.write", script)
        self.assertIsNone(re.search(r"(?m)^\\s*[A-Za-z_$][\\w$]*(?:\\.[A-Za-z_$][\\w$]*)*\\.innerHTML\\s*=", script))
        self.assertIn("element.textContent = String(text)", script)
        self.assertIn("document.createElement", script)
        self.assertIn("document.createTextNode", script)

    def test_default_hosted_route_is_the_discovery_agent(self):
        html = (PREVIEW / "index.html").read_text(encoding="utf-8")
        self.assertIn('src="./mission.js"', html)
        self.assertIn('href="./mission.css"', html)
        self.assertIn('id="discoverAll"', html)
        self.assertIn('data-lane="ai"', html)
        self.assertIn('data-lane="robotics"', html)
        self.assertIn("You do not need to bring it a project file.", html)
        self.assertNotIn('id="fileInput"', html)
        self.assertTrue((PREVIEW / "mission.js").is_file())
        self.assertTrue((PREVIEW / "mission.css").is_file())

    def test_legacy_local_scanner_remains_separate(self):
        html = (PREVIEW / "scan.html").read_text(encoding="utf-8")
        self.assertIn('src="./scan.js"', html)
        self.assertIn('id="dependencyOnline"', html)
        self.assertIn('id="tool-finance"', html)
        self.assertIn('id="tool-scope"', html)

    def test_fixture_export_identifies_itself_as_non_live_data(self):
        script = (PREVIEW / "preview.js").read_text(encoding="utf-8")
        self.assertIn("live_scan:false", script)
        self.assertIn("Illustrative sample data only", script)


if __name__ == "__main__":
    unittest.main()
