import csv
import json
import tempfile
import unittest
from pathlib import Path

from aegisforge.assessments import (
    audit_financial_csv,
    build_assessment_plan,
    load_scope_manifest,
)
from aegisforge.contracts import audit_smart_contracts


class FinancialAuditTests(unittest.TestCase):
    def test_detects_financial_anomalies_without_changing_input(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "transactions.csv"
            rows = [
                ["transaction_id", "reference", "status", "amount", "currency", "fee", "created_at", "processed_at"],
                ["T-1", "R-1", "settled", "100.00", "USD", "4.00", "2026-01-01T10:00:00Z", "2026-01-01T09:00:00Z"],
                ["T-1", "R-2", "completed", "50.00", "USD", "-2.00", "2026-01-02T10:00:00Z", ""],
                ["T-3", "R-3", "success", "20.00", "USD", "21.00", "2026-01-03T10:00:00Z", "2026-01-03T11:00:00Z"],
            ]
            with path.open("w", newline="", encoding="utf-8") as handle:
                csv.writer(handle).writerows(rows)
            before = path.read_bytes()
            result = audit_financial_csv(path)
            codes = {item["code"] for item in result["findings"]}
            self.assertIn("LEDGER-013", codes)
            self.assertIn("LEDGER-007", codes)
            self.assertIn("LEDGER-008", codes)
            self.assertIn("LEDGER-010", codes)
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(result["rows_analyzed"], 3)

    def test_balanced_double_entry_group_is_not_reported_as_unbalanced(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "ledger.csv"
            rows = [
                ["journal_id", "transaction_id", "account", "debit", "credit", "currency"],
                ["J-1", "T-1", "cash", "100.00", "0", "KES"],
                ["J-1", "T-1", "revenue", "0", "100.00", "KES"],
            ]
            with path.open("w", newline="", encoding="utf-8") as handle:
                csv.writer(handle).writerows(rows)
            result = audit_financial_csv(path)
            codes = {item["code"] for item in result["findings"]}
            self.assertNotIn("LEDGER-013", codes)
            self.assertNotIn("LEDGER-016", codes)

    def test_unbalanced_journal_is_flagged(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "ledger.csv"
            path.write_text(
                "journal_id,account,debit,credit,currency\nJ-1,cash,100,0,KES\nJ-1,revenue,0,90,KES\n",
                encoding="utf-8",
            )
            result = audit_financial_csv(path)
            self.assertIn("LEDGER-016", {item["code"] for item in result["findings"]})


class ScopePlannerTests(unittest.TestCase):
    def test_scope_requires_explicit_authorization(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "scope.json"
            path.write_text(json.dumps({
                "schema_version": 1,
                "scope_name": "Unapproved",
                "authorization": {"approved": False, "owner": "Owner", "basis": "No permission"},
                "assets": [{"id": "bank", "type": "banking_system"}],
            }), encoding="utf-8")
            with self.assertRaises(PermissionError):
                load_scope_manifest(path)

    def test_scope_generates_finance_and_robot_test_plans(self):
        manifest = {
            "scope_name": "Authorized lab",
            "authorization": {"approved": True, "owner": "Lab owner", "basis": "Written lab approval"},
            "assets": [
                {"id": "ledger", "name": "Ledger sandbox", "type": "banking_system", "interfaces": ["read-only export"], "artifacts": []},
                {"id": "arm", "name": "Robot test bench", "type": "robot", "interfaces": ["vendor test console"], "artifacts": []},
            ],
        }
        plan = build_assessment_plan(manifest)
        self.assertEqual(len(plan["assets"]), 2)
        self.assertTrue(any(item["id"] == "FIN-01" for item in plan["assets"][0]["tests"]))
        self.assertTrue(any(item["id"] == "ROB-01" for item in plan["assets"][1]["tests"]))
        self.assertTrue(all(test["requires_human_approval"] for asset in plan["assets"] for test in asset["tests"]))

    def test_scope_rejects_artifact_path_escape(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            outside = root.parent / (root.name + "-outside.csv")
            outside.write_text("x\n1\n", encoding="utf-8")
            path = root / "scope.json"
            path.write_text(json.dumps({
                "schema_version": 1,
                "authorization": {"approved": True, "owner": "Owner", "basis": "Written authorization"},
                "assets": [{"id": "api", "type": "api", "artifacts": ["../" + outside.name]}],
            }), encoding="utf-8")
            try:
                with self.assertRaises(ValueError):
                    load_scope_manifest(path)
            finally:
                outside.unlink(missing_ok=True)


class SmartContractAuditTests(unittest.TestCase):
    def test_solidity_source_review_finds_review_leads(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "Vault.sol"
            path.write_text(
                "pragma solidity ^0.8.20;\n"
                "contract Vault {\n"
                "  function ownerCheck() public view returns (bool) { return tx.origin == msg.sender; }\n"
                "  function destroy() external { selfdestruct(payable(msg.sender)); }\n"
                "  function run(address target) external { target.delegatecall(\"\"); }\n"
                "}\n",
                encoding="utf-8",
            )
            result = audit_smart_contracts(path)
            codes = {item["code"] for item in result["findings"]}
            self.assertIn("SOL-001", codes)
            self.assertIn("SOL-002", codes)
            self.assertIn("SOL-003", codes)
            self.assertEqual(result["files_analyzed"], 1)


if __name__ == "__main__":
    unittest.main()


class NewCommandTests(unittest.TestCase):
    def test_scope_init_and_plan_cli(self):
        import contextlib
        import io
        from aegisforge.cli import main

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "scope.json"
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(main(["scope", "init", str(path)]), 0)
            manifest = json.loads(path.read_text(encoding="utf-8"))
            manifest["authorization"]["approved"] = True
            manifest["authorization"]["owner"] = "Lab owner"
            manifest["authorization"]["basis"] = "Written approval for this lab"
            manifest["assets"] = [{"id": "exchange", "name": "Exchange sandbox", "type": "crypto_exchange", "interfaces": ["read-only ledger export"], "artifacts": []}]
            path.write_text(json.dumps(manifest), encoding="utf-8")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(main(["scope", "plan", str(path)]), 0)
            self.assertIn("CRY-01", output.getvalue())

    def test_contract_audit_cli(self):
        import contextlib
        import io
        from aegisforge.cli import main

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "Unsafe.sol"
            path.write_text("contract Unsafe { function kill() external { selfdestruct(payable(msg.sender)); } }", encoding="utf-8")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                result = main(["contract-audit", str(path)])
            self.assertEqual(result, 1)
            self.assertIn("SOL-003", output.getvalue())

