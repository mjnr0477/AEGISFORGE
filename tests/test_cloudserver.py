import http.client
import io
import json
import threading
import unittest
import zipfile

from aegisforge.cloudserver import (
    MAX_ENTRY_BYTES,
    create_cloud_server,
    validate_cloud_archive_limits,
)


def make_zip(entries):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, content in entries:
            archive.writestr(name, content)
    return output.getvalue()


class HostedArchiveLimitTests(unittest.TestCase):
    def test_accepts_small_source_archive(self):
        validate_cloud_archive_limits(make_zip([("project/app.py", "eval(user_input)\n")]))

    def test_rejects_archive_entry_over_hosted_file_limit(self):
        archive = make_zip([("project/app.py", "x" * (MAX_ENTRY_BYTES + 1))])
        with self.assertRaisesRegex(ValueError, "hosted limit"):
            validate_cloud_archive_limits(archive)

    def test_rejects_too_many_entries(self):
        archive = make_zip([(f"project/{index}.py", "pass\n") for index in range(1501)])
        with self.assertRaisesRegex(ValueError, "too many entries"):
            validate_cloud_archive_limits(archive)

    def test_rejects_non_zip_input(self):
        with self.assertRaisesRegex(ValueError, "Invalid ZIP"):
            validate_cloud_archive_limits(b"not a ZIP")


class HostedCloudServerTests(unittest.TestCase):
    def setUp(self):
        self.access_key = "test-access-key-" + ("x" * 40)
        self.server = create_cloud_server("127.0.0.1", 0, self.access_key)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]
        self.host = f"127.0.0.1:{self.port}"
        self.origin = f"http://{self.host}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def request(self, method, path, body=None, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        connection.request(method, path, body=body, headers=headers or {"Host": self.host})
        response = connection.getresponse()
        payload = response.read()
        status = response.status
        connection.close()
        return status, response.getheaders(), payload

    def test_requires_long_access_key_for_server_start(self):
        with self.assertRaisesRegex(RuntimeError, "at least 32 characters"):
            create_cloud_server("127.0.0.1", 0, "short")

    def test_health_endpoint_is_available(self):
        status, _, body = self.request("GET", "/healthz", headers={"Host": self.host})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["status"], "ok")

    def test_serves_cloud_workbench(self):
        status, headers, body = self.request("GET", "/", headers={"Host": self.host})
        self.assertEqual(status, 200)
        self.assertIn(b"PRIVATE ACCESS", body)
        self.assertIn(("X-Content-Type-Options", "nosniff"), headers)

    def test_rejects_cross_origin_auth_check(self):
        status, _, body = self.request("POST", "/api/auth/check", headers={
            "Host": self.host,
            "Origin": "https://attacker.example",
            "Authorization": "Bearer " + self.access_key,
        })
        self.assertEqual(status, 403)
        self.assertIn("same-origin", json.loads(body)["error"])

    def test_rejects_missing_access_key(self):
        status, _, body = self.request("POST", "/api/auth/check", headers={
            "Host": self.host,
            "Origin": self.origin,
        })
        self.assertEqual(status, 401)
        self.assertIn("Access key", json.loads(body)["error"])

    def test_accepts_correct_access_key(self):
        status, _, body = self.request("POST", "/api/auth/check", headers={
            "Host": self.host,
            "Origin": self.origin,
            "Authorization": "Bearer " + self.access_key,
        })
        self.assertEqual(status, 204)
        self.assertEqual(body, b"")

    def test_scans_authorized_source_without_executing_it(self):
        marker = "/tmp/aegisforge-cloud-must-not-execute"
        archive = make_zip([("project/app.py", f"open({marker!r}, 'w').write('bad')\neval(user_input)\n")])
        status, _, body = self.request("POST", "/api/scan", body=archive, headers={
            "Host": self.host,
            "Origin": self.origin,
            "Authorization": "Bearer " + self.access_key,
            "Content-Type": "application/zip",
        })
        self.assertEqual(status, 200, body.decode("utf-8", errors="replace"))
        report = json.loads(body)
        self.assertEqual(report["scanned_files"], 1)
        self.assertIn("AF-PY-001", {finding["rule_id"] for finding in report["findings"]})
        self.assertEqual(report["root"], "uploaded-project")

    def test_rejects_oversized_upload_before_reading_body(self):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        connection.putrequest("POST", "/api/scan")
        connection.putheader("Host", self.host)
        connection.putheader("Origin", self.origin)
        connection.putheader("Authorization", "Bearer " + self.access_key)
        connection.putheader("Content-Type", "application/zip")
        connection.putheader("Content-Length", str(8 * 1024 * 1024 + 1))
        connection.endheaders()
        response = connection.getresponse()
        response.read()
        self.assertEqual(response.status, 413)
        connection.close()


if __name__ == "__main__":
    unittest.main()
