import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENGINE = ROOT / "hosted-preview" / "engine" / "aegisforge"

MODULES = (
    "__init__.py",
    "models.py",
    "rules.py",
    "analyzers.py",
    "dataflow.py",
    "scanner.py",
    "project_map.py",
    "webserver.py",
)


class BrowserScannerAssetTests(unittest.TestCase):
    def test_browser_engine_mirrors_release_scanner_modules(self):
        for name in MODULES:
            with self.subTest(module=name):
                package_source = (ROOT / "aegisforge" / name).read_text(encoding="utf-8")
                browser_source = (ENGINE / name).read_text(encoding="utf-8")
                self.assertEqual(browser_source, package_source)

    def test_browser_engine_modules_parse_as_python(self):
        for name in MODULES:
            with self.subTest(module=name):
                source = (ENGINE / name).read_text(encoding="utf-8")
                ast.parse(source, filename=name)

    def test_browser_page_uses_local_worker_and_no_scan_api(self):
        html = (ROOT / "hosted-preview" / "scan.html").read_text(encoding="utf-8")
        script = (ROOT / "hosted-preview" / "scan.js").read_text(encoding="utf-8")
        worker = (ROOT / "hosted-preview" / "scan-worker.mjs").read_text(encoding="utf-8")
        self.assertIn('src="./scan.js"', html)
        self.assertIn('new Worker("./scan-worker.mjs", { type: "module" })', script)
        self.assertIn("v314.0.8/full/pyodide.mjs", worker)
        self.assertIn("scan_archive_bytes", worker)
        self.assertIn('postMessage({ type: "scan", archive }, [archive])', script)
        self.assertNotIn('fetch("/api/scan"', script)
        self.assertNotIn('fetch("/api/scan"', worker)

    def test_hosted_scanner_warns_about_in_browser_runtime_and_upload_boundary(self):
        html = (ROOT / "hosted-preview" / "scan.html").read_text(encoding="utf-8")
        self.assertIn("Your ZIP file is not uploaded to a server.", html)
        self.assertIn("public CDN", html)
        self.assertIn("8 MB", html)
        self.assertIn("SOURCE NEVER EXECUTED", html)


if __name__ == "__main__":
    unittest.main()
