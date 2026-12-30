import http.client
import io
import json
import tempfile
import threading
import unittest
import zipfile
from unittest.mock import patch

from aegisforge.cli import main
from aegisforge.webserver import ArchiveValidationError, create_server, scan_archive_bytes

class ArchiveLimitTests(unittest.TestCase):
    def test_rejects_high_compression_ratio_source(self):
        output=io.BytesIO()
        with zipfile.ZipFile(output,"w",zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("app.py","x" * 100_000)
        with self.assertRaisesRegex(ArchiveValidationError,"compression ratio"):
            scan_archive_bytes(output.getvalue())

    def test_rejects_windows_reserved_device_names(self):
        output=io.BytesIO()
        with zipfile.ZipFile(output,"w") as archive:
            archive.writestr("project/CON/app.py","eval(x)\n")
        with self.assertRaisesRegex(ArchiveValidationError,"unsafe archive path"):
            scan_archive_bytes(output.getvalue())

    def test_server_refuses_unapproved_public_or_non_loopback_bindings(self):
        for host in ("192.0.2.10", "localhost", "::"):
            with self.subTest(host=host):
                with self.assertRaisesRegex(ValueError, "loopback|host must"):
                    create_server(host,8765)

    def test_public_bind_requires_long_token_and_allowed_host(self):
        with patch.dict("os.environ", {}, clear=True):
            with self.assertRaisesRegex(ValueError, "ACCESS_TOKEN"):
                create_server("0.0.0.0", 8765)
        with patch.dict("os.environ", {"AEGISFORGE_ACCESS_TOKEN": "short", "RENDER_EXTERNAL_HOSTNAME": "aegisforge.onrender.com"}, clear=True):
            with self.assertRaisesRegex(ValueError, "at least 32 characters"):
                create_server("0.0.0.0", 8765)

    def test_public_bind_can_be_enabled_with_host_and_long_token(self):
        with patch.dict("os.environ", {
            "AEGISFORGE_ACCESS_TOKEN": "a" * 40,
            "RENDER_EXTERNAL_HOSTNAME": "aegisforge.onrender.com",
        }, clear=True):
            server = create_server("0.0.0.0", 0)
            try:
                self.assertTrue(server.is_public)
            finally:
                server.server_close()

    def test_server_validates_port(self):
        with self.assertRaisesRegex(ValueError,"port"):
            create_server("127.0.0.1",-1)


class PublicServerBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.environment = patch.dict("os.environ", {
            "AEGISFORGE_ACCESS_TOKEN": "t" * 40,
            "RENDER_EXTERNAL_HOSTNAME": "aegisforge.onrender.com",
        }, clear=True)
        self.environment.start()
        self.server = create_server("0.0.0.0", 0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]
        self.host = "aegisforge.onrender.com"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.environment.stop()

    def test_public_health_check_accepts_configured_host(self):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        connection.request("GET", "/healthz", headers={"Host": self.host})
        response = connection.getresponse()
        self.assertEqual(response.status, 200)
        self.assertEqual(json.loads(response.read())["status"], "ok")
        connection.close()

    def test_public_api_rejects_missing_bearer_token(self):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        connection.request("POST", "/api/site-audit", body=json.dumps({
            "url": "https://example.com/",
            "authorization": {"confirmed": True, "basis": "owned_asset"},
        }), headers={
            "Host": self.host,
            "Origin": "https://" + self.host,
            "Content-Type": "application/json",
        })
        response = connection.getresponse()
        payload = json.loads(response.read())
        self.assertEqual(response.status, 401)
        self.assertIn("access token", payload["error"].lower())
        connection.close()

class LocalServerBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.server=create_server("127.0.0.1",0)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
        self.port=self.server.server_address[1]
        self.host=f"127.0.0.1:{self.port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_rejects_wrong_content_type(self):
        connection=http.client.HTTPConnection("127.0.0.1",self.port,timeout=3)
        connection.request("POST","/api/scan",body=b"data",headers={
            "Host":self.host,"Origin":f"http://{self.host}","Content-Type":"text/plain"
        })
        response=connection.getresponse()
        self.assertEqual(response.status,415)
        connection.close()

    def test_rejects_post_without_origin(self):
        connection=http.client.HTTPConnection("127.0.0.1",self.port,timeout=3)
        connection.request("POST","/api/scan",body=b"data",headers={
            "Host":self.host,"Content-Type":"application/zip"
        })
        response=connection.getresponse()
        self.assertEqual(response.status,403)
        connection.close()

    def test_rejects_oversized_content_length_before_read(self):
        connection=http.client.HTTPConnection("127.0.0.1",self.port,timeout=3)
        connection.putrequest("POST","/api/scan")
        connection.putheader("Host",self.host)
        connection.putheader("Origin",f"http://{self.host}")
        connection.putheader("Content-Type","application/zip")
        connection.putheader("Content-Length",str(26*1024*1024))
        connection.endheaders()
        response=connection.getresponse()
        self.assertEqual(response.status,413)
        connection.close()

class ServeCommandTests(unittest.TestCase):
    def test_serve_command_dispatches_to_loopback_server(self):
        with patch("aegisforge.cli.serve") as serve:
            status=main(["serve","--host","127.0.0.1","--port","8765"])
        self.assertEqual(status,0)
        serve.assert_called_once_with("127.0.0.1",8765)

if __name__ == "__main__":
    unittest.main()
