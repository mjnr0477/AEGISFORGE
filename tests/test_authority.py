import hashlib
import json
import os
import stat
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from aegisforge.authority import (
    AuditLogIntegrityError,
    AuthorityError,
    AuthorityKernel,
    CapabilitySpec,
    Grant,
    MAX_AUDIT_LOG_BYTES,
    canonical_request_digest,
)


class AuthorityKernelTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 11, 27, 12, 0, tzinfo=timezone.utc)
        self.clock = lambda: self.now
        self.capabilities = (
            CapabilitySpec("project.inspect", "Read project"),
            CapabilitySpec("project.repair", "Modify project", mutates=True),
        )
        self.grants = (
            Grant("operator", "project.inspect", "project:/repo-a", self.now + timedelta(hours=1)),
            Grant("operator", "project.repair", "project:/repo-a", self.now + timedelta(hours=1)),
        )

    def make_kernel(self, **kwargs):
        return AuthorityKernel(self.capabilities, self.grants, clock=self.clock, **kwargs)

    def repair_digest(self, *, resource="project:/repo-a", payload="approved"):
        return canonical_request_digest(
            operation="tool:test_repair",
            capability="project.repair",
            resource=resource,
            arguments={"payload": payload},
        )

    def test_default_deny_for_unknown_capability(self):
        decision = self.make_kernel().authorize(
            subject="operator", capability="project.delete", resource="project:/repo-a"
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "unknown_capability")

    def test_grant_must_match_subject_capability_and_exact_resource(self):
        kernel = self.make_kernel()
        for subject, capability, resource in (
            ("guest", "project.inspect", "project:/repo-a"),
            ("operator", "project.inspect", "project:/repo-b"),
            ("operator", "project.repair", "project:/repo-b"),
        ):
            decision = kernel.authorize(subject=subject, capability=capability, resource=resource)
            self.assertFalse(decision.allowed)
            self.assertEqual(decision.reason, "no_active_exact_scope_grant")

    def test_read_only_grant_authorizes_without_approval(self):
        decision = self.make_kernel().authorize(
            subject="operator", capability="project.inspect", resource="project:/repo-a"
        )
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.reason, "authorized_active_grant")

    def test_mutation_requires_approval(self):
        decision = self.make_kernel().authorize(
            subject="operator", capability="project.repair", resource="project:/repo-a"
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "approval_required")

    def test_mutation_approval_is_exact_scope_and_single_use(self):
        kernel = self.make_kernel()
        digest = self.repair_digest()
        token = kernel.issue_approval(
            subject="operator", capability="project.repair", resource="project:/repo-a",
            approver="owner", request_digest=digest,
        )
        mismatch = kernel.authorize(
            subject="operator", capability="project.repair", resource="project:/repo-b", approval_token=token
        )
        self.assertFalse(mismatch.allowed)
        self.assertEqual(mismatch.reason, "no_active_exact_scope_grant")
        substituted = kernel.authorize(
            subject="operator", capability="project.repair", resource="project:/repo-a",
            approval_token=token, request_digest=self.repair_digest(payload="different"),
        )
        self.assertFalse(substituted.allowed)
        self.assertEqual(substituted.reason, "approval_request_mismatch")
        missing_binding = kernel.authorize(
            subject="operator", capability="project.repair", resource="project:/repo-a",
            approval_token=token,
        )
        self.assertFalse(missing_binding.allowed)
        self.assertEqual(missing_binding.reason, "request_digest_required")
        allowed = kernel.authorize(
            subject="operator", capability="project.repair", resource="project:/repo-a",
            approval_token=token, request_digest=digest,
        )
        self.assertTrue(allowed.allowed)
        events = [entry["event"] for entry in kernel.audit_entries()]
        self.assertEqual(events[0]["request_digest"], digest)
        self.assertEqual(events[-1]["request_digest"], digest)
        reused = kernel.authorize(
            subject="operator", capability="project.repair", resource="project:/repo-a", approval_token=token
        )
        self.assertFalse(reused.allowed)
        self.assertEqual(reused.reason, "invalid_or_consumed_approval")

    def test_mutating_approval_requires_a_valid_request_digest(self):
        kernel = self.make_kernel()
        with self.assertRaisesRegex(AuthorityError, "SHA-256 digest"):
            kernel.issue_approval(
                subject="operator", capability="project.repair",
                resource="project:/repo-a", approver="owner",
            )

    def test_approval_requires_active_grant_and_mutating_capability(self):
        kernel = self.make_kernel()
        with self.assertRaises(AuthorityError):
            kernel.issue_approval(
                subject="guest", capability="project.repair", resource="project:/repo-a", approver="owner"
            )
        with self.assertRaises(AuthorityError):
            kernel.issue_approval(
                subject="operator", capability="project.inspect", resource="project:/repo-a", approver="owner"
            )

    def test_expired_grants_and_approvals_are_denied(self):
        expired_grant = Grant("operator", "project.inspect", "project:/repo-a", self.now)
        kernel = AuthorityKernel(self.capabilities, (expired_grant,), clock=self.clock)
        denied = kernel.authorize(
            subject="operator", capability="project.inspect", resource="project:/repo-a"
        )
        self.assertFalse(denied.allowed)

        kernel = self.make_kernel()
        token = kernel.issue_approval(
            subject="operator", capability="project.repair", resource="project:/repo-a",
            approver="owner", request_digest=self.repair_digest(), ttl_seconds=1,
        )
        self.now += timedelta(seconds=2)
        expired = kernel.authorize(
            subject="operator", capability="project.repair", resource="project:/repo-a", approval_token=token
        )
        self.assertFalse(expired.allowed)
        self.assertEqual(expired.reason, "approval_expired")

    def test_outstanding_approval_storage_is_bounded_and_expired_tokens_are_pruned(self):
        kernel = self.make_kernel()
        with patch("aegisforge.authority.MAX_OUTSTANDING_APPROVALS", 1):
            first_token = kernel.issue_approval(
                subject="operator", capability="project.repair",
                resource="project:/repo-a", approver="owner",
                request_digest=self.repair_digest(), ttl_seconds=1,
            )
            with self.assertRaisesRegex(AuthorityError, "too many outstanding approvals"):
                kernel.issue_approval(
                    subject="operator", capability="project.repair",
                    resource="project:/repo-a", approver="owner",
                    request_digest=self.repair_digest(),
                )
            self.now += timedelta(seconds=2)
            second_token = kernel.issue_approval(
                subject="operator", capability="project.repair",
                resource="project:/repo-a", approver="owner",
                request_digest=self.repair_digest(),
            )

        self.assertNotIn(first_token, kernel._approvals)
        self.assertIn(second_token, kernel._approvals)
        self.assertEqual(len(kernel._approvals), 1)
        expired_but_pruned = kernel.authorize(
            subject="operator", capability="project.repair",
            resource="project:/repo-a", approval_token=first_token,
        )
        self.assertFalse(expired_but_pruned.allowed)
        self.assertEqual(expired_but_pruned.reason, "invalid_or_consumed_approval")

    def test_execution_lifecycle_requires_allowed_decision_and_one_result(self):
        kernel = self.make_kernel()
        denied = kernel.authorize(
            subject="guest", capability="project.inspect", resource="project:/repo-a"
        )
        with self.assertRaisesRegex(AuthorityError, "allowed authorization decision"):
            kernel.record_execution_started(
                decision=denied,
                execution_id="execution-denied-0001",
                adapter_id="demo-adapter",
                operation="inspect",
            )

        allowed = kernel.authorize(
            subject="operator", capability="project.inspect", resource="project:/repo-a"
        )
        start_sequence = kernel.record_execution_started(
            decision=allowed,
            execution_id="execution-allowed-0001",
            adapter_id="demo-adapter",
            operation="inspect",
        )
        result_sequence = kernel.record_execution_result(
            start_sequence=start_sequence,
            execution_id="execution-allowed-0001",
            outcome="succeeded",
            duration_ms=12,
        )
        with self.assertRaisesRegex(AuthorityError, "already started an execution"):
            kernel.record_execution_started(
                decision=allowed,
                execution_id="execution-allowed-duplicate",
                adapter_id="demo-adapter",
                operation="inspect",
            )
        self.assertGreater(result_sequence, start_sequence)
        events = [entry["event"] for entry in kernel.audit_entries()]
        self.assertEqual(events[-2]["type"], "execution_started")
        self.assertEqual(events[-1]["type"], "execution_result")
        self.assertEqual(events[-1]["outcome"], "succeeded")
        with self.assertRaisesRegex(AuthorityError, "already been recorded"):
            kernel.record_execution_result(
                start_sequence=start_sequence,
                execution_id="execution-allowed-0001",
                outcome="succeeded",
                duration_ms=13,
            )

    def test_pending_executions_lists_unresolved_start_until_timed_out_result(self):
        kernel = self.make_kernel()
        decision = kernel.authorize(
            subject="operator", capability="project.inspect", resource="project:/repo-a"
        )
        start_sequence = kernel.record_execution_started(
            decision=decision,
            execution_id="execution-pending-0001",
            adapter_id="demo-adapter",
            operation="inspect",
        )
        pending = kernel.pending_executions()
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["status"], "outcome_unknown")
        self.assertEqual(pending[0]["start_sequence"], start_sequence)
        self.assertEqual(pending[0]["resource"], "project:/repo-a")

        kernel.record_execution_result(
            start_sequence=start_sequence,
            execution_id="execution-pending-0001",
            outcome="timed_out",
            duration_ms=1500,
            error_type="TimeoutError",
        )
        self.assertEqual(kernel.pending_executions(), [])

    def test_execution_lifecycle_persists_in_hash_chained_ledger(self):
        with tempfile.TemporaryDirectory() as folder:
            audit_path = Path(folder) / "authority.jsonl"
            kernel = self.make_kernel(audit_path=audit_path)
            decision = kernel.authorize(
                subject="operator", capability="project.inspect",
                resource="project:/repo-a",
            )
            start_sequence = kernel.record_execution_started(
                decision=decision,
                execution_id="execution-persist-0001",
                adapter_id="demo-adapter",
                operation="inspect",
            )
            kernel.record_execution_result(
                start_sequence=start_sequence,
                execution_id="execution-persist-0001",
                outcome="succeeded",
                duration_ms=8,
            )
            reloaded = self.make_kernel(audit_path=audit_path)
            events = [entry["event"] for entry in reloaded.audit_entries()]
            self.assertEqual(
                [event["type"] for event in events],
                ["authorization_decision", "execution_started", "execution_result"],
            )
            self.assertEqual(events[-1]["outcome"], "succeeded")

    def test_execution_result_must_match_existing_start_event(self):
        kernel = self.make_kernel()
        allowed = kernel.authorize(
            subject="operator", capability="project.inspect", resource="project:/repo-a"
        )
        start_sequence = kernel.record_execution_started(
            decision=allowed,
            execution_id="execution-match-0001",
            adapter_id="demo-adapter",
            operation="inspect",
        )
        with self.assertRaisesRegex(AuthorityError, "does not match its start event"):
            kernel.record_execution_result(
                start_sequence=start_sequence,
                execution_id="different-execution",
                outcome="succeeded",
                duration_ms=0,
            )
        with self.assertRaises(ValueError):
            kernel.record_execution_result(
                start_sequence=start_sequence,
                execution_id="execution-match-0001",
                outcome="unknown",
                duration_ms=0,
            )

    def test_audit_log_is_hash_chained_and_reloaded(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "audit.jsonl"
            kernel = self.make_kernel(audit_path=path)
            kernel.authorize(subject="operator", capability="project.inspect", resource="project:/repo-a")
            kernel.authorize(subject="guest", capability="project.inspect", resource="project:/repo-a")
            reloaded = self.make_kernel(audit_path=path)
            entries = reloaded.audit_entries()
            self.assertEqual(len(entries), 2)
            self.assertEqual(entries[1]["previous_hash"], entries[0]["hash"])

    def test_audit_log_modification_is_detected_on_reload_and_before_next_decision(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "audit.jsonl"
            kernel = self.make_kernel(audit_path=path)
            kernel.authorize(subject="operator", capability="project.inspect", resource="project:/repo-a")
            text = path.read_text(encoding="utf-8").replace("authorized_active_grant", "forged_active_grant")
            path.write_text(text, encoding="utf-8")
            with self.assertRaises(AuditLogIntegrityError):
                kernel.authorize(subject="operator", capability="project.inspect", resource="project:/repo-a")
            with self.assertRaises(AuditLogIntegrityError):
                self.make_kernel(audit_path=path)

    def test_read_only_queries_reverify_persisted_ledger_after_initialization(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "audit.jsonl"
            kernel = self.make_kernel(audit_path=path)
            decision = kernel.authorize(
                subject="operator",
                capability="project.inspect",
                resource="project:/repo-a",
            )
            kernel.record_execution_started(
                decision=decision,
                execution_id="execution-read-check-0001",
                adapter_id="demo-adapter",
                operation="inspect",
            )

            forged = path.read_text(encoding="utf-8").replace(
                "authorized_active_grant", "forged_active_grant"
            )
            path.write_text(forged, encoding="utf-8")

            with self.assertRaises(AuditLogIntegrityError):
                kernel.audit_entries()
            with self.assertRaises(AuditLogIntegrityError):
                kernel.pending_executions()

    def test_read_only_queries_detect_audit_ledger_disappearing(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "audit.jsonl"
            kernel = self.make_kernel(audit_path=path)
            kernel.authorize(
                subject="operator",
                capability="project.inspect",
                resource="project:/repo-a",
            )
            path.unlink()

            with self.assertRaisesRegex(AuditLogIntegrityError, "audit log disappeared"):
                kernel.audit_entries()
            with self.assertRaisesRegex(AuditLogIntegrityError, "audit log disappeared"):
                kernel.pending_executions()

    def test_audit_read_remains_bounded_when_file_grows_after_metadata_check(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "authority.jsonl"
            with path.open("wb") as handle:
                handle.truncate(MAX_AUDIT_LOG_BYTES + 1)

            # Simulate a concurrent grow after metadata inspection: fstat reports
            # a regular, zero-byte file while the subsequent read sees oversized data.
            metadata = SimpleNamespace(st_mode=stat.S_IFREG, st_size=0)
            with patch("aegisforge.authority.os.fstat", return_value=metadata):
                with self.assertRaisesRegex(AuditLogIntegrityError, "safety limit"):
                    self.make_kernel(audit_path=path)

    def test_oversized_audit_ledger_is_rejected_before_reading(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "audit.jsonl"
            with path.open("wb") as handle:
                handle.truncate(MAX_AUDIT_LOG_BYTES + 1)

            with self.assertRaisesRegex(AuditLogIntegrityError, "safety limit"):
                self.make_kernel(audit_path=path)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "named pipes are unavailable")
    def test_non_regular_audit_path_is_rejected_without_blocking(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "audit.pipe"
            os.mkfifo(path)
            with self.assertRaisesRegex(AuditLogIntegrityError, "regular file"):
                self.make_kernel(audit_path=path)

    def test_audit_log_rejects_hard_links_before_appending(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "authority.jsonl"
            linked = Path(folder) / "linked-data.txt"
            kernel = self.make_kernel(audit_path=path)
            kernel.authorize(
                subject="operator",
                capability="project.inspect",
                resource="project:/repo-a",
            )
            original = path.read_bytes()
            try:
                os.link(path, linked)
            except (OSError, NotImplementedError):
                self.skipTest("hard links are unavailable")

            with self.assertRaisesRegex(AuditLogIntegrityError, "hard link"):
                kernel.authorize(
                    subject="operator",
                    capability="project.inspect",
                    resource="project:/repo-a",
                )
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(linked.read_bytes(), original)

    def test_audit_log_rejects_group_or_world_readable_files(self):
        if not hasattr(os, "chmod"):
            self.skipTest("file permission changes are unavailable")
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "authority.jsonl"
            kernel = self.make_kernel(audit_path=path)
            kernel.authorize(
                subject="operator",
                capability="project.inspect",
                resource="project:/repo-a",
            )
            path.chmod(0o644)
            with self.assertRaisesRegex(AuditLogIntegrityError, "permissions must be private"):
                kernel.authorize(
                    subject="operator",
                    capability="project.inspect",
                    resource="project:/repo-a",
                )

    def test_append_refuses_to_exceed_audit_size_limit(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "audit.jsonl"
            kernel = self.make_kernel(audit_path=path)

            with patch("aegisforge.authority.MAX_AUDIT_LOG_BYTES", 1):
                with self.assertRaisesRegex(AuditLogIntegrityError, "append would exceed"):
                    kernel.authorize(
                        subject="operator",
                        capability="project.inspect",
                        resource="project:/repo-a",
                    )

            self.assertEqual(path.read_bytes(), b"")
            self.assertEqual(kernel.audit_entries(), [])

    def test_audit_entries_are_returned_as_defensive_copies(self):
        kernel = self.make_kernel()
        kernel.authorize(subject="operator", capability="project.inspect", resource="project:/repo-a")
        view = kernel.audit_entries()
        view[0]["event"]["allowed"] = False
        self.assertTrue(kernel.audit_entries()[0]["event"]["allowed"])

    def test_audit_log_truncation_is_detected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "audit.jsonl"
            kernel = self.make_kernel(audit_path=path)
            kernel.authorize(subject="operator", capability="project.inspect", resource="project:/repo-a")
            path.write_text("", encoding="utf-8")
            with self.assertRaises(AuditLogIntegrityError):
                kernel.authorize(subject="operator", capability="project.inspect", resource="project:/repo-a")

    def test_audit_log_rejects_duplicate_json_object_keys_at_any_depth(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "audit.jsonl"
            kernel = self.make_kernel(audit_path=path)
            kernel.authorize(
                subject="operator",
                capability="project.inspect",
                resource="project:/repo-a",
            )
            valid_line = path.read_text(encoding="utf-8")

            # These duplicates preserve the value seen by ordinary json.loads(),
            # so the existing canonical hash still matches. A security ledger
            # must reject the ambiguous representation rather than pick a winner.
            duplicate_fields = (
                ('"sequence":1', '"sequence":1,"sequence":1'),
                ('"subject":"operator"', '"subject":"forged","subject":"operator"'),
            )
            for original, duplicated in duplicate_fields:
                with self.subTest(field=original):
                    path.write_text(
                        valid_line.replace(original, duplicated, 1),
                        encoding="utf-8",
                    )
                    with self.assertRaisesRegex(
                        AuditLogIntegrityError, "duplicate JSON object key"
                    ):
                        self.make_kernel(audit_path=path)

    def test_audit_log_rejects_non_integer_sequences_even_with_valid_hashes(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "authority.jsonl"
            kernel = self.make_kernel(audit_path=path)
            kernel.authorize(
                subject="operator",
                capability="project.inspect",
                resource="project:/repo-a",
            )
            original = json.loads(path.read_text(encoding="utf-8"))

            for invalid_sequence in (True, 1.0):
                with self.subTest(sequence=invalid_sequence):
                    entry = dict(original)
                    entry["sequence"] = invalid_sequence
                    payload = {
                        key: value for key, value in entry.items() if key != "hash"
                    }
                    encoded = json.dumps(
                        payload,
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=False,
                    ).encode("utf-8")
                    entry["hash"] = hashlib.sha256(encoded).hexdigest()
                    path.write_text(
                        json.dumps(
                            entry,
                            sort_keys=True,
                            separators=(",", ":"),
                            ensure_ascii=False,
                        ) + "\\n",
                        encoding="utf-8",
                    )
                    with self.assertRaisesRegex(
                        AuditLogIntegrityError, "sequence or previous hash mismatch"
                    ):
                        self.make_kernel(audit_path=path)

    def test_policy_file_rejects_duplicate_json_object_keys(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "policy.json"
            path.write_text(
                '{"version":1,"grants":[{"subject":"guest","subject":"operator",'
                '"capability":"project.inspect","resource":"project:/repo-a",'
                '"expires_at":"2026-11-28T11:00:00Z"}]}',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(AuthorityError, "duplicate JSON object key"):
                AuthorityKernel.from_policy_file(
                    self.capabilities, path, clock=self.clock
                )

    def test_policy_file_size_is_bounded(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "policy.json"
            path.write_bytes(b"12345")
            with patch("aegisforge.authority.MAX_POLICY_FILE_BYTES", 4):
                with self.assertRaisesRegex(AuthorityError, "exceeds 4-byte"):
                    AuthorityKernel.from_policy_file(
                        self.capabilities, path, clock=self.clock
                    )

    def test_policy_file_rejects_non_regular_files_without_blocking(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("named pipes are unavailable")
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "policy.pipe"
            os.mkfifo(path)
            with self.assertRaisesRegex(AuthorityError, "regular file"):
                AuthorityKernel.from_policy_file(
                    self.capabilities, path, clock=self.clock
                )

    def test_policy_file_limits_grant_count(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "policy.json"
            expires_at = (self.now + timedelta(hours=1)).isoformat()
            grant = {
                "subject": "operator",
                "capability": "project.inspect",
                "resource": "project:/repo-a",
                "expires_at": expires_at,
            }
            path.write_text(
                json.dumps({"version": 1, "grants": [grant, grant]}),
                encoding="utf-8",
            )
            with patch("aegisforge.authority.MAX_POLICY_GRANTS", 1):
                with self.assertRaisesRegex(AuthorityError, "maximum of 1 grants"):
                    AuthorityKernel.from_policy_file(
                        self.capabilities, path, clock=self.clock
                    )

    def test_policy_file_loads_exact_expiring_grants(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "policy.json"
            path.write_text(json.dumps({
                "version": 1,
                "grants": [{
                    "subject": "operator",
                    "capability": "project.inspect",
                    "resource": "project:/repo-a",
                    "expires_at": (self.now + timedelta(hours=1)).isoformat(),
                }],
            }), encoding="utf-8")
            kernel = AuthorityKernel.from_policy_file(self.capabilities, path, clock=self.clock)
            decision = kernel.authorize(
                subject="operator", capability="project.inspect", resource="project:/repo-a"
            )
            self.assertTrue(decision.allowed)

    def test_policy_rejects_unknown_fields_version_and_capabilities(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "policy.json"
            path.write_text('{"version": 2, "grants": [], "allow_all": true}', encoding="utf-8")
            with self.assertRaises(AuthorityError):
                AuthorityKernel.from_policy_file(self.capabilities, path)
            path.write_text('{"version": true, "grants": []}', encoding="utf-8")
            with self.assertRaises(AuthorityError):
                AuthorityKernel.from_policy_file(self.capabilities, path)
            path.write_text(json.dumps({
                "version": 1,
                "grants": [{
                    "subject": "operator",
                    "capability": "project.delete",
                    "resource": "project:/repo-a",
                    "expires_at": (self.now + timedelta(hours=1)).isoformat(),
                }],
            }), encoding="utf-8")
            with self.assertRaises(AuthorityError):
                AuthorityKernel.from_policy_file(self.capabilities, path)

    def test_audit_failure_blocks_authorization(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "audit.jsonl"
            kernel = self.make_kernel(audit_path=path)
            path.mkdir()
            with self.assertRaises(AuditLogIntegrityError):
                kernel.authorize(subject="operator", capability="project.inspect", resource="project:/repo-a")

    def test_input_validation_rejects_control_characters_and_naive_dates(self):
        with self.assertRaises(ValueError):
            Grant("operator\nroot", "project.inspect", "project:/repo-a", self.now)
        with self.assertRaises(ValueError):
            Grant("operator", "project.inspect", "project:/repo-a", datetime(2026, 1, 1))


if __name__ == "__main__":
    unittest.main()
