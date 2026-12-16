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
    "assessments.py",
    "contracts.py",
    "dependencies.py",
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
        self.assertIn('new Worker("./scan-worker.mjs", { type: "module" })', script)
        self.assertNotIn('fetch("/api/scan"', script)
        self.assertNotIn('fetch("/api/scan"', worker)

    def test_hosted_scanner_warns_about_in_browser_runtime_and_upload_boundary(self):
        html = (ROOT / "hosted-preview" / "scan.html").read_text(encoding="utf-8")
        self.assertIn("Your ZIP archive is not uploaded to Render.", html)
        self.assertIn("public CDN", html)
        self.assertIn("8 MB", html)
        self.assertIn("SOURCE NEVER EXECUTED", html)



    def test_browser_archive_includes_offline_dependency_inventory_and_solidity_review(self):
        import io
        import zipfile
        from aegisforge.webserver import scan_archive_bytes

        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("project/main.py", "value = 1\n")
            archive.writestr("requirements.txt", "requests==2.31.0\n")
            archive.writestr(
                "contracts/Vault.sol",
                "contract Vault { function destroy() external { selfdestruct(payable(msg.sender)); } }",
            )
        report = scan_archive_bytes(buffer.getvalue())
        self.assertFalse(report["dependency_audit"]["online"])
        self.assertEqual(report["dependency_audit"]["dependency_count"], 1)
        self.assertEqual(report["dependency_audit"]["dependencies"][0]["name"], "requests")
        self.assertIn("SOL-003", {item["rule_id"] for item in report["findings"]})

    def test_hosted_worker_exposes_browser_only_finance_and_scope_jobs(self):
        worker = (ROOT / "hosted-preview" / "scan-worker.mjs").read_text(encoding="utf-8")
        html = (ROOT / "hosted-preview" / "scan.html").read_text(encoding="utf-8")
        script = (ROOT / "hosted-preview" / "scan.js").read_text(encoding="utf-8")
        self.assertIn('message.type === "finance"', worker)
        self.assertIn('message.type === "scope"', worker)
        self.assertIn('id="tool-finance"', html)
        self.assertIn('id="tool-scope"', html)
        self.assertIn('id="dependencyOnline"', html)
        self.assertIn("https://api.osv.dev/v1/querybatch", script)

if __name__ == "__main__":
    unittest.main()
