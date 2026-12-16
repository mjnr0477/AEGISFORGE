import hashlib
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from aegisforge.authority import AuthorityKernel, DEFAULT_CAPABILITIES, Grant
from aegisforge.autonomy import (
    ToolApprovalRequired,
    ToolPermissionError,
    create_local_registry,
)


def make_edit(path: str, original: str) -> dict[str, str]:
    return {
        "path": path,
        "expected_sha256": hashlib.sha256(original.encode("utf-8")).hexdigest(),
        "find": "value = 1",
        "replace": "value = 2",
    }


class ControlledEditAuthorityTests(unittest.TestCase):
    def test_preview_tool_is_read_only_and_apply_requires_one_time_scoped_approval(self):
        with tempfile.TemporaryDirectory() as folder, tempfile.TemporaryDirectory() as other_folder:
            root = Path(folder)
            other = Path(other_folder)
            original = "value = 1\n"
            source = root / "app.py"
            other_source = other / "app.py"
            source.write_text(original, encoding="utf-8")
            other_source.write_text(original, encoding="utf-8")
            edit = [make_edit("app.py", original)]
            resource = f"project:{root.resolve().as_posix()}"
            now = datetime.now(timezone.utc)
            authority = AuthorityKernel(
                DEFAULT_CAPABILITIES,
                [Grant("operator", "project.edit.apply", resource, now + timedelta(minutes=5))],
            )
            registry = create_local_registry()

            preview = registry.call("preview_text_edits", root, edit)
            self.assertEqual(len(preview), 1)
            self.assertIn("+value = 2", preview[0].diff)
            self.assertEqual(source.read_text(encoding="utf-8"), original)

            with self.assertRaises(ToolApprovalRequired):
                registry.call_authorized(
                    "apply_text_edits",
                    root,
                    edit,
                    authority=authority,
                    subject="operator",
                )
            self.assertEqual(source.read_text(encoding="utf-8"), original)

            binding = registry.authorization_request("apply_text_edits", root, edit)
            token = authority.issue_approval(
                subject="operator", approver="owner", **binding,
            )

            with self.assertRaises(ToolPermissionError):
                registry.call_authorized(
                    "apply_text_edits",
                    other,
                    edit,
                    authority=authority,
                    subject="operator",
                    approval_token=token,
                )
            self.assertEqual(other_source.read_text(encoding="utf-8"), original)

            substituted_edit = [{**edit[0], "replace": "value = 3"}]
            with self.assertRaisesRegex(ToolPermissionError, "approval_request_mismatch"):
                registry.call_authorized(
                    "apply_text_edits",
                    root,
                    substituted_edit,
                    authority=authority,
                    subject="operator",
                    approval_token=token,
                )
            self.assertEqual(source.read_text(encoding="utf-8"), original)

            registry.call_authorized(
                "apply_text_edits",
                root,
                edit,
                authority=authority,
                subject="operator",
                approval_token=token,
            )
            self.assertEqual(source.read_text(encoding="utf-8"), "value = 2\n")

            with self.assertRaises(ToolPermissionError):
                registry.call_authorized(
                    "apply_text_edits",
                    root,
                    edit,
                    authority=authority,
                    subject="operator",
                    approval_token=token,
                )
            self.assertEqual(source.read_text(encoding="utf-8"), "value = 2\n")


if __name__ == "__main__":
    unittest.main()
