import http.client
import json
import threading
import unittest
from unittest.mock import patch

from aegisforge.webserver import create_server, scan_archive_bytes


class AssessmentEndpointTests(unittest.TestCase):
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

    def _post(self,path,body,content_type):
        connection=http.client.HTTPConnection("127.0.0.1",self.port,timeout=3)
        connection.request("POST",path,body=body,headers={
            "Host":self.host,
            "Origin":f"http://{self.host}",
            "Content-Type":content_type,
        })
        response=connection.getresponse()
        status=response.status
        payload=json.loads(response.read())
        connection.close()
        return status,payload

    def test_project_archive_includes_offline_solidity_review(self):
        import io
        import zipfile

        buffer=io.BytesIO()
        with zipfile.ZipFile(buffer,"w",zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("contracts/Vault.sol","contract Vault { function destroy() external { selfdestruct(payable(msg.sender)); } }")
        result=scan_archive_bytes(buffer.getvalue())
        codes={item["rule_id"] for item in result["findings"]}
        self.assertIn("SOL-003",codes)

    def test_archive_includes_dependency_lockfiles_in_offline_inventory(self):
        import io
        import zipfile

        buffer=io.BytesIO()
        with zipfile.ZipFile(buffer,"w",zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("requirements.txt","requests==2.31.0\\nflask>=2.0\\n")
        result=scan_archive_bytes(buffer.getvalue())
        audit=result["dependency_audit"]
        self.assertFalse(audit["online"])
        self.assertEqual(audit["dependency_count"],1)
        self.assertEqual(audit["dependencies"][0]["name"],"requests")
        self.assertEqual(audit["findings"],[])

    def test_archive_passes_explicit_online_dependency_choice(self):
        import io
        import zipfile

        buffer=io.BytesIO()
        with zipfile.ZipFile(buffer,"w",zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("requirements.txt","requests==2.31.0\\n")
        mocked={
            "online":True,"lockfiles_read":1,"lockfiles_found":1,"dependency_count":1,
            "dependencies":[],"findings":[],"errors":[],"limitations":[],
        }
        with patch("aegisforge.webserver.audit_dependencies",return_value=mocked) as audit:
            result=scan_archive_bytes(buffer.getvalue(),online_dependencies=True)
        self.assertTrue(result["dependency_audit"]["online"])
        audit.assert_called_once()
        self.assertTrue(audit.call_args.kwargs["online"])

    def test_financial_audit_endpoint_is_read_only(self):
        csv_data=b"transaction_id,amount,currency,status,fee\nT-1,100,KES,settled,2\nT-1,50,KES,settled,1\n"
        status,payload=self._post("/api/finance-audit",csv_data,"text/csv")
        self.assertEqual(status,200)
        self.assertEqual(payload["rows_analyzed"],2)
        self.assertIn("LEDGER-013",{item["code"] for item in payload["findings"]})

    def test_scan_endpoint_keeps_dependency_lookup_offline_by_default(self):
        import io
        import zipfile

        buffer=io.BytesIO()
        with zipfile.ZipFile(buffer,"w",zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("requirements.txt","requests==2.31.0\\n")
        mocked={
            "online":False,"lockfiles_read":1,"lockfiles_found":1,"dependency_count":1,
            "dependencies":[],"findings":[],"errors":[],"limitations":[],
        }
        with patch("aegisforge.webserver.audit_dependencies",return_value=mocked) as audit:
            status,payload=self._post("/api/scan",buffer.getvalue(),"application/zip")
        self.assertEqual(status,200)
        self.assertFalse(payload["dependency_audit"]["online"])
        audit.assert_called_once()
        self.assertFalse(audit.call_args.kwargs["online"])

    def test_scan_endpoint_uses_network_only_for_explicit_opt_in(self):
        import io
        import zipfile

        buffer=io.BytesIO()
        with zipfile.ZipFile(buffer,"w",zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("requirements.txt","requests==2.31.0\\n")
        mocked={
            "online":True,"lockfiles_read":1,"lockfiles_found":1,"dependency_count":1,
            "dependencies":[],"findings":[],"errors":[],"limitations":[],
        }
        with patch("aegisforge.webserver.audit_dependencies",return_value=mocked) as audit:
            status,payload=self._post("/api/scan?online-dependencies=1",buffer.getvalue(),"application/zip")
        self.assertEqual(status,200)
        self.assertTrue(payload["dependency_audit"]["online"])
        audit.assert_called_once()
        self.assertTrue(audit.call_args.kwargs["online"])

    def test_scope_endpoint_rejects_unapproved_manifest(self):
        manifest={
            "schema_version":1,
            "scope_name":"Not approved",
            "authorization":{"approved":False,"owner":"Owner","basis":"No permission"},
            "assets":[{"id":"bank","type":"banking_system","interfaces":[],"artifacts":[]}],
        }
        status,payload=self._post("/api/assessment-plan",json.dumps(manifest).encode(),"application/json")
        self.assertEqual(status,403)
        self.assertIn("authorization.approved",payload["error"])

    def test_scope_endpoint_returns_target_specific_tests_when_approved(self):
        manifest={
            "schema_version":1,
            "scope_name":"Authorized sandbox",
            "authorization":{"approved":True,"owner":"Lab owner","basis":"Written approval"},
            "assets":[{"id":"ledger","name":"Ledger sandbox","type":"banking_system","interfaces":["read-only export"],"artifacts":[]}],
        }
        status,payload=self._post("/api/assessment-plan",json.dumps(manifest).encode(),"application/json")
        self.assertEqual(status,200)
        self.assertEqual(payload["assets"][0]["type_label"],"Banking or core-ledger system")
        self.assertIn("FIN-01",{item["id"] for item in payload["assets"][0]["tests"]})

    def test_scope_endpoint_rejects_file_artifact_paths(self):
        manifest={
            "schema_version":1,
            "authorization":{"approved":True,"owner":"Lab owner","basis":"Written approval"},
            "assets":[{"id":"api","type":"api","interfaces":[],"artifacts":["secret.txt"]}],
        }
        status,payload=self._post("/api/assessment-plan",json.dumps(manifest).encode(),"application/json")
        self.assertEqual(status,400)
        self.assertIn("metadata only",payload["error"])


if __name__ == "__main__":
    unittest.main()
