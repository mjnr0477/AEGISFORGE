import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aegisforge.repairs import apply_repairs, propose_repairs, recover_repairs

class RepairTests(unittest.TestCase):
    def test_preview_is_read_only_and_proposes_deterministic_repairs(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); source=root/"settings.py"
            original="DEBUG = True\nimport requests\nrequests.get(url, verify=False)\n"
            source.write_text(original, encoding="utf-8")
            proposals=propose_repairs(root)
            self.assertEqual(source.read_text(encoding="utf-8"), original)
            self.assertEqual(len(proposals), 1)
            self.assertIn("DEBUG = False", proposals[0].replacement)
            self.assertIn("verify=True", proposals[0].replacement)
            self.assertIn("AF-CFG-001", proposals[0].rule_ids)
            self.assertIn("AF-PY-003", proposals[0].rule_ids)

    def test_apply_creates_backup_and_verifies_fix(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); source=root/"config.env"
            original="DEBUG=true\nKEEP=this\n"
            source.write_text(original, encoding="utf-8")
            backups=apply_repairs(root, propose_repairs(root))
            self.assertEqual(source.read_text(encoding="utf-8"), "DEBUG=false\nKEEP=this\n")
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_text(encoding="utf-8"), original)

    def test_rolls_back_when_targeted_finding_remains(self):
        from aegisforge.models import Finding, ScanResult
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); source=root/"app.py"
            original="import requests\nrequests.get(url, verify=False)\n"
            source.write_text(original, encoding="utf-8")
            proposals=propose_repairs(root)
            remaining=Finding("AF-PY-003","high","TLS verification disabled",
                "An HTTP client disables certificate verification.","app.py",2,1,
                "requests.get(url, verify=False)","Keep verification enabled.","high","CWE-295")
            incomplete=ScanResult(str(root),1,0,[remaining],[])
            with patch("aegisforge.repairs.scan_directory", return_value=incomplete):
                with self.assertRaisesRegex(RuntimeError,"verification failed"):
                    apply_repairs(root,proposals)
            self.assertEqual(source.read_text(encoding="utf-8"),original)
            backups=list((root/".aegisforge"/"backups").rglob("app.py"))
            self.assertTrue(backups)
            self.assertEqual(backups[0].read_text(encoding="utf-8"),original)

    def test_rejects_handcrafted_replacement_not_generated_by_a_supported_rule(self):
        from aegisforge.repairs import RepairProposal
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); source=root/"config.env"
            original="DEBUG=true\n"; source.write_text(original,encoding="utf-8")
            preview=propose_repairs(root)[0]
            forged=RepairProposal(preview.path,preview.rule_ids,preview.original,
                "ATTACKER_CONTROLLED=true\n",preview.diff)
            with self.assertRaisesRegex(RuntimeError,"not a supported deterministic repair"):
                apply_repairs(root,[forged])
            self.assertEqual(source.read_text(encoding="utf-8"),original)

    def test_rejects_noncanonical_repair_path(self):
        from aegisforge.repairs import RepairProposal
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); source=root/"config.env"
            original="DEBUG=true\n"; source.write_text(original,encoding="utf-8")
            preview=propose_repairs(root)[0]
            forged=RepairProposal("./"+preview.path,preview.rule_ids,preview.original,
                preview.replacement,preview.diff)
            with self.assertRaisesRegex(RuntimeError,"canonical relative path"):
                apply_repairs(root,[forged])
            self.assertEqual(source.read_text(encoding="utf-8"),original)

    def test_rolls_back_earlier_files_when_later_source_read_becomes_invalid(self):
        from aegisforge import repairs
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            first=root/"a.env"
            second=root/"b.env"
            original_first="DEBUG=true\n"
            original_second="DEBUG=true\n"
            first.write_text(original_first,encoding="utf-8")
            second.write_text(original_second,encoding="utf-8")
            proposals=propose_repairs(root)
            calls=0
            def fail_on_second_write_check(parent_fd, name, max_bytes=1_000_000):
                nonlocal calls
                calls+=1
                # Two reads validate the original snapshots, two more check a.env
                # immediately before replacement, and the fifth blocks b.env.
                if calls==5:
                    raise ValueError("simulated file grew beyond the read limit")
                return real_read(parent_fd,name,max_bytes)
            real_read=repairs._read_regular_file_at
            with patch("aegisforge.repairs._read_regular_file_at",side_effect=fail_on_second_write_check):
                with self.assertRaisesRegex(ValueError,"grew beyond the read limit"):
                    apply_repairs(root,proposals)
            self.assertEqual(first.read_text(encoding="utf-8"),original_first)
            self.assertEqual(second.read_text(encoding="utf-8"),original_second)

    def test_repair_refuses_directory_swapped_for_symlink_before_apply(self):
        with tempfile.TemporaryDirectory() as temp, tempfile.TemporaryDirectory() as outside:
            root=Path(temp)
            package=root/"package"
            package.mkdir()
            source=package/"config.env"
            source.write_text("DEBUG=true\n",encoding="utf-8")
            outside_source=Path(outside)/"config.env"
            outside_source.write_text("KEEP=outside\n",encoding="utf-8")
            proposals=propose_repairs(root)
            package.rename(root/"package-original")
            try:
                package.symlink_to(Path(outside),target_is_directory=True)
            except (OSError,NotImplementedError):
                self.skipTest("directory symlinks are unavailable on this platform")
            with self.assertRaisesRegex(RuntimeError,"unsafe directory component"):
                apply_repairs(root,proposals)
            self.assertEqual(outside_source.read_text(encoding="utf-8"),"KEEP=outside\n")
            self.assertFalse((root/".aegisforge").exists())

    def test_repair_refuses_symlinked_backup_subdirectory(self):
        with tempfile.TemporaryDirectory() as temp, tempfile.TemporaryDirectory() as outside:
            root=Path(temp)
            package=root/"package"
            package.mkdir()
            source=package/"config.env"
            source.write_text("DEBUG=true\n",encoding="utf-8")
            backup_root=root/"backups"
            backup_root.mkdir()
            (backup_root/"package").symlink_to(Path(outside),target_is_directory=True)
            with self.assertRaisesRegex(RuntimeError,"unsafe directory component"):
                apply_repairs(root,propose_repairs(root),backup_root)
            self.assertEqual(source.read_text(encoding="utf-8"),"DEBUG=true\n")
            self.assertEqual(list(Path(outside).iterdir()),[])

    def test_repair_rejects_custom_backup_root_symlink(self):
        with tempfile.TemporaryDirectory() as temp, tempfile.TemporaryDirectory() as outside:
            root = Path(temp)
            source = root / "config.env"
            source.write_text("DEBUG=true\n", encoding="utf-8")
            backup_link = root / "backup-link"
            try:
                backup_link.symlink_to(Path(outside), target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("directory symlinks are unavailable on this platform")
            with self.assertRaisesRegex(RuntimeError, "backup directory symlink"):
                apply_repairs(root, propose_repairs(root), backup_link)
            self.assertEqual(source.read_text(encoding="utf-8"), "DEBUG=true\n")
            self.assertEqual(list(Path(outside).iterdir()), [])

    def test_atomic_replace_does_not_follow_last_moment_target_symlink(self):
        with tempfile.TemporaryDirectory() as temp, tempfile.TemporaryDirectory() as outside:
            root = Path(temp)
            source = root / "config.env"
            source.write_text("DEBUG=true\n", encoding="utf-8")
            outside_source = Path(outside) / "config.env"
            outside_source.write_text("KEEP=outside\n", encoding="utf-8")
            proposals = propose_repairs(root)
            real_rename = os.rename
            injected = False

            def swap_target_then_rename(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
                nonlocal injected
                if not injected and dst == "config.env":
                    os.unlink(dst, dir_fd=dst_dir_fd)
                    os.symlink(outside_source, dst, dir_fd=dst_dir_fd)
                    injected = True
                return real_rename(
                    src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd
                )

            with patch("aegisforge.repairs._supports_safe_repair_dir_fd", return_value=True):
                with patch("aegisforge.repairs.os.rename", side_effect=swap_target_then_rename):
                    backups = apply_repairs(root, proposals)

            self.assertTrue(injected)
            self.assertEqual(source.read_text(encoding="utf-8"), "DEBUG=false\n")
            self.assertFalse(source.is_symlink())
            self.assertEqual(outside_source.read_text(encoding="utf-8"), "KEEP=outside\n")
            self.assertEqual(len(backups), 1)

    def test_repair_rejects_source_file_swapped_for_symlink(self):
        with tempfile.TemporaryDirectory() as temp, tempfile.TemporaryDirectory() as outside:
            root = Path(temp)
            source = root / "config.env"
            source.write_text("DEBUG=true\n", encoding="utf-8")
            outside_source = Path(outside) / "config.env"
            outside_source.write_text("KEEP=outside\n", encoding="utf-8")
            proposals = propose_repairs(root)
            source.unlink()
            try:
                source.symlink_to(outside_source)
            except (OSError, NotImplementedError):
                self.skipTest("file symlinks are unavailable on this platform")
            with self.assertRaises((OSError, RuntimeError)):
                apply_repairs(root, proposals)
            self.assertEqual(outside_source.read_text(encoding="utf-8"), "KEEP=outside\n")

    def test_rollback_refuses_to_overwrite_concurrent_target_change(self):
        from aegisforge import repairs
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            source=root/"config.env"
            source.write_text("DEBUG=true\n",encoding="utf-8")
            proposals=propose_repairs(root)
            def concurrent_change(_root):
                source.write_text("KEEP=concurrent\n",encoding="utf-8")
                from aegisforge.models import ScanResult
                return ScanResult(str(root),1,0,[],["simulated verification failure"])
            with patch("aegisforge.repairs.scan_directory",side_effect=concurrent_change):
                with self.assertRaisesRegex(RuntimeError,"rollback incomplete"):
                    apply_repairs(root,proposals)
            self.assertEqual(source.read_text(encoding="utf-8"),"KEEP=concurrent\n")

    def test_rejects_stale_proposal(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); source=root/"config.env"
            source.write_text("DEBUG=true\n",encoding="utf-8")
            proposals=propose_repairs(root)
            source.write_text("DEBUG=false\nKEEP=changed\n",encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError,"changed since preview"):
                apply_repairs(root,proposals)
            self.assertEqual(source.read_text(encoding="utf-8"),"DEBUG=false\nKEEP=changed\n")

    def test_refuses_backup_symlink_escape(self):
        with tempfile.TemporaryDirectory() as temp, tempfile.TemporaryDirectory() as outside:
            root=Path(temp); source=root/"config.env"
            source.write_text("DEBUG=true\n",encoding="utf-8")
            proposals=propose_repairs(root)
            (root/".aegisforge").symlink_to(Path(outside),target_is_directory=True)
            with self.assertRaisesRegex(RuntimeError,"backup directory.*symlink"):
                apply_repairs(root,proposals)
            self.assertEqual(source.read_text(encoding="utf-8"),"DEBUG=true\n")
            self.assertEqual(list(Path(outside).iterdir()),[])

    def test_refuses_symlinked_custom_backup_destination(self):
        with tempfile.TemporaryDirectory() as temp, tempfile.TemporaryDirectory() as outside:
            root = Path(temp)
            source = root / "config.env"
            original = "DEBUG=true\\n"
            source.write_text(original, encoding="utf-8")
            proposals = propose_repairs(root)
            backup_dir = root / "custom-backups"
            backup_dir.mkdir()
            outside_file = Path(outside) / "captured.env"
            (backup_dir / "config.env").symlink_to(outside_file)
            with self.assertRaises((OSError, RuntimeError)):
                apply_repairs(root, proposals, backup_dir)
            self.assertEqual(source.read_text(encoding="utf-8"), original)
            self.assertFalse(outside_file.exists())

    def test_refuses_nested_symlink_inside_custom_backup_tree(self):
        with tempfile.TemporaryDirectory() as temp, tempfile.TemporaryDirectory() as outside:
            root = Path(temp)
            nested = root / "nested"
            nested.mkdir()
            source = nested / "config.env"
            original = "DEBUG=true\\n"
            source.write_text(original, encoding="utf-8")
            proposals = propose_repairs(root)
            backup_dir = root / "custom-backups"
            backup_dir.mkdir()
            (backup_dir / "nested").symlink_to(Path(outside), target_is_directory=True)
            with self.assertRaises((OSError, RuntimeError)):
                apply_repairs(root, proposals, backup_dir)
            self.assertEqual(source.read_text(encoding="utf-8"), original)
            self.assertEqual(list(Path(outside).iterdir()), [])


    def test_rejects_absolute_proposal_path(self):
        from aegisforge.repairs import RepairProposal
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); source=root/"config.env"
            original="DEBUG=true\n"; source.write_text(original,encoding="utf-8")
            proposal=RepairProposal(str(source.resolve()),("AF-CFG-001",),original,"DEBUG=false\n","")
            with self.assertRaisesRegex(RuntimeError,"must be relative"):
                apply_repairs(root,[proposal])
            self.assertEqual(source.read_text(encoding="utf-8"),original)

    def test_repair_lock_rejects_hard_link_without_changing_source_permissions(self):
        from aegisforge import repairs
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "source.txt"
            source.write_text("do not change permissions\\n", encoding="utf-8")
            aegis = root / ".aegisforge"
            aegis.mkdir()
            lock_path = aegis / "repair.lock"
            try:
                os.link(source, lock_path)
            except (OSError, NotImplementedError):
                self.skipTest("hard links are unavailable on this platform")
            original_mode = source.stat().st_mode
            root_fd = repairs._open_directory_chain(root)
            try:
                with self.assertRaisesRegex(RuntimeError, "private, single-link"):
                    repairs._acquire_repair_lock(root_fd)
            finally:
                os.close(root_fd)
            self.assertEqual(source.stat().st_mode, original_mode)
            self.assertEqual(source.stat().st_nlink, 2)

    def test_repair_lock_serializes_project_mutations(self):
        from aegisforge import repairs
        if repairs.fcntl is None:
            self.skipTest("flock is unavailable on this platform")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            root_fd = repairs._open_directory_chain(root)
            lock_fd = repairs._acquire_repair_lock(root_fd)
            aegis_fd = repairs._open_relative_directory(root_fd, (".aegisforge",))
            second_fd = None
            try:
                second_fd = os.open(
                    "repair.lock",
                    os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
                    dir_fd=aegis_fd,
                )
                with self.assertRaises(BlockingIOError):
                    repairs.fcntl.flock(
                        second_fd, repairs.fcntl.LOCK_EX | repairs.fcntl.LOCK_NB
                    )
                repairs._release_repair_lock(lock_fd)
                lock_fd = None
                repairs.fcntl.flock(
                    second_fd, repairs.fcntl.LOCK_EX | repairs.fcntl.LOCK_NB
                )
                repairs.fcntl.flock(second_fd, repairs.fcntl.LOCK_UN)
            finally:
                if lock_fd is not None:
                    repairs._release_repair_lock(lock_fd)
                if second_fd is not None:
                    os.close(second_fd)
                os.close(aegis_fd)
                os.close(root_fd)

    def test_successful_repair_removes_transaction_journal(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "config.env"
            source.write_text("DEBUG=true\\n", encoding="utf-8")
            backups = apply_repairs(root, propose_repairs(root))
            transaction_dir = root / ".aegisforge" / "transactions"
            self.assertEqual(list(transaction_dir.glob("*.json")), [])
            self.assertEqual(len(backups), 1)
            self.assertEqual(recover_repairs(root), [])

    def test_recovery_restores_partial_batch_after_rollback_failure(self):
        from aegisforge import repairs
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            first = root / "a.env"
            second = root / "b.env"
            first.write_text("DEBUG=true\\n", encoding="utf-8")
            second.write_text("DEBUG=true\\n", encoding="utf-8")
            proposals = propose_repairs(root)
            real_replace = repairs._atomic_replace_file_at
            calls = 0

            def simulate_process_failure(parent_fd, name, data, source_info, **kwargs):
                nonlocal calls
                calls += 1
                if calls in {2, 3}:
                    raise OSError("simulated interruption during batch")
                return real_replace(parent_fd, name, data, source_info, **kwargs)

            with patch("aegisforge.repairs._atomic_replace_file_at", side_effect=simulate_process_failure):
                with self.assertRaisesRegex(RuntimeError, "rollback incomplete"):
                    apply_repairs(root, proposals)

            self.assertEqual(first.read_text(encoding="utf-8"), "DEBUG=false\\n")
            self.assertEqual(second.read_text(encoding="utf-8"), "DEBUG=true\\n")
            reports = recover_repairs(root)
            self.assertEqual(len(reports), 1)
            self.assertEqual(reports[0]["restored"], ["a.env"])
            self.assertEqual(reports[0]["unchanged"], ["b.env"])
            self.assertEqual(reports[0]["conflicts"], [])
            self.assertEqual(first.read_text(encoding="utf-8"), "DEBUG=true\\n")
            self.assertEqual(second.read_text(encoding="utf-8"), "DEBUG=true\\n")
            self.assertEqual(list((root / ".aegisforge" / "transactions").glob("*.json")), [])

    def test_recovery_leaves_concurrently_changed_file_untouched(self):
        from aegisforge import repairs
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            first = root / "a.env"
            second = root / "b.env"
            first.write_text("DEBUG=true\\n", encoding="utf-8")
            second.write_text("DEBUG=true\\n", encoding="utf-8")
            proposals = propose_repairs(root)
            real_replace = repairs._atomic_replace_file_at
            calls = 0

            def simulate_partial_write(parent_fd, name, data, source_info, **kwargs):
                nonlocal calls
                calls += 1
                if calls in {2, 3}:
                    raise OSError("simulated interruption during batch")
                return real_replace(parent_fd, name, data, source_info, **kwargs)

            with patch("aegisforge.repairs._atomic_replace_file_at", side_effect=simulate_partial_write):
                with self.assertRaisesRegex(RuntimeError, "rollback incomplete"):
                    apply_repairs(root, proposals)

            first.write_text("KEEP=concurrent\\n", encoding="utf-8")
            reports = recover_repairs(root)
            self.assertEqual(len(reports), 1)
            self.assertEqual(reports[0]["restored"], [])
            self.assertEqual(reports[0]["unchanged"], ["b.env"])
            self.assertEqual(reports[0]["conflicts"], ["a.env"])
            self.assertEqual(first.read_text(encoding="utf-8"), "KEEP=concurrent\\n")
            self.assertEqual(second.read_text(encoding="utf-8"), "DEBUG=true\\n")
            self.assertEqual(len(list((root / ".aegisforge" / "transactions").glob("*.json"))), 1)

    def test_custom_backup_directory_can_recover_interrupted_batch(self):
        from aegisforge import repairs
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            root = base / "project"
            root.mkdir()
            custom_backups = base / "user-backups"
            first = root / "a.env"
            second = root / "b.env"
            first.write_text("DEBUG=true\\n", encoding="utf-8")
            second.write_text("DEBUG=true\\n", encoding="utf-8")
            proposals = propose_repairs(root)
            real_replace = repairs._atomic_replace_file_at
            calls = 0

            def simulate_partial_write(parent_fd, name, data, source_info, **kwargs):
                nonlocal calls
                calls += 1
                if calls in {2, 3}:
                    raise OSError("simulated interrupted batch")
                return real_replace(parent_fd, name, data, source_info, **kwargs)

            with patch("aegisforge.repairs._atomic_replace_file_at", side_effect=simulate_partial_write):
                with self.assertRaisesRegex(RuntimeError, "rollback incomplete"):
                    apply_repairs(root, proposals, custom_backups)

            self.assertTrue((root / ".aegisforge" / "recovery").exists())
            reports = recover_repairs(root)
            self.assertEqual(reports[0]["restored"], ["a.env"])
            self.assertEqual(reports[0]["unchanged"], ["b.env"])
            self.assertEqual(first.read_text(encoding="utf-8"), "DEBUG=true\\n")
            self.assertEqual(second.read_text(encoding="utf-8"), "DEBUG=true\\n")
            self.assertTrue((custom_backups / "a.env").is_file())
            self.assertTrue((custom_backups / "b.env").is_file())
            self.assertFalse((root / ".aegisforge" / "recovery").exists())

    def test_failed_journal_cleanup_is_reconciled_as_committed(self):
        from aegisforge import repairs
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "config.env"
            source.write_text("DEBUG=true\\n", encoding="utf-8")
            real_unlink = os.unlink

            def fail_journal_unlink(name, *args, **kwargs):
                if isinstance(name, str) and name.endswith(".json"):
                    raise OSError("simulated journal cleanup failure")
                return real_unlink(name, *args, **kwargs)

            with patch("aegisforge.repairs._supports_safe_repair_dir_fd", return_value=True):
                with patch("aegisforge.repairs.os.unlink", side_effect=fail_journal_unlink):
                    backups = apply_repairs(root, propose_repairs(root))

            self.assertEqual(source.read_text(encoding="utf-8"), "DEBUG=false\\n")
            self.assertEqual(len(backups), 1)
            reports = recover_repairs(root)
            self.assertEqual(reports[0]["status"], "committed")
            self.assertEqual(source.read_text(encoding="utf-8"), "DEBUG=false\\n")
            self.assertEqual(list((root / ".aegisforge" / "transactions").glob("*.json")), [])

    def test_recovery_discards_committed_journal_without_rolling_back(self):
        from hashlib import sha256
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "config.env"
            original = b"DEBUG=true\\n"
            replacement = b"DEBUG=false\\n"
            source.write_bytes(replacement)
            transaction_id = "c" * 32
            transaction_dir = root / ".aegisforge" / "transactions"
            transaction_dir.mkdir(parents=True)
            manifest = {
                "version": 1,
                "transaction_id": transaction_id,
                "phase": "committed",
                "backup_root": f".aegisforge/backups/{transaction_id}",
                "entries": [{
                    "path": "config.env",
                    "original_sha256": sha256(original).hexdigest(),
                    "replacement_sha256": sha256(replacement).hexdigest(),
                }],
            }
            (transaction_dir / f"{transaction_id}.json").write_text(
                json.dumps(manifest), encoding="utf-8"
            )
            reports = recover_repairs(root)
            self.assertEqual(reports[0]["status"], "committed")
            self.assertEqual(source.read_bytes(), replacement)
            self.assertEqual(list(transaction_dir.glob("*.json")), [])

    def test_recovery_rejects_traversal_paths_in_journal(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            transaction_id = "a" * 32
            transaction_dir = root / ".aegisforge" / "transactions"
            transaction_dir.mkdir(parents=True)
            manifest = {
                "version": 1,
                "transaction_id": transaction_id,
                "backup_root": f".aegisforge/backups/{transaction_id}",
                "entries": [{
                    "path": "../outside.env",
                    "original_sha256": "a" * 64,
                    "replacement_sha256": "b" * 64,
                }],
            }
            (transaction_dir / f"{transaction_id}.json").write_text(
                json.dumps(manifest), encoding="utf-8"
            )
            with self.assertRaisesRegex(RuntimeError, "unsafe or duplicate repair transaction path"):
                recover_repairs(root)

    def test_custom_backup_directory_keeps_durable_recovery_backup_private(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "project"
            root.mkdir()
            custom_backups = Path(temp) / "user-backups"
            source = root / "config.env"
            source.write_text("DEBUG=true\\n", encoding="utf-8")
            backups = apply_repairs(root, propose_repairs(root), custom_backups)
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_text(encoding="utf-8"), "DEBUG=true\\n")
            self.assertEqual(list((root / ".aegisforge" / "transactions").glob("*.json")), [])
            self.assertFalse((root / ".aegisforge" / "recovery").exists())

    def test_cli_preview_and_apply(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); source=root/"config.env"
            source.write_text("DEBUG=true\n",encoding="utf-8")
            preview=subprocess.run([sys.executable,"-m","aegisforge","repair",str(root)],capture_output=True,text=True)
            self.assertEqual(preview.returncode,0,preview.stderr)
            self.assertIn("Preview only",preview.stdout)
            self.assertEqual(source.read_text(encoding="utf-8"),"DEBUG=true\n")
            applied=subprocess.run([sys.executable,"-m","aegisforge","repair",str(root),"--apply"],capture_output=True,text=True)
            self.assertEqual(applied.returncode,0,applied.stderr)
            self.assertEqual(source.read_text(encoding="utf-8"),"DEBUG=false\n")
            self.assertIn("Applied and verified",applied.stdout)
            recovered=subprocess.run(
                [sys.executable,"-m","aegisforge","repair",str(root),"--recover"],
                capture_output=True,text=True,
            )
            self.assertEqual(recovered.returncode,0,recovered.stderr)
            self.assertIn("No interrupted repair transactions",recovered.stdout)


    def test_recovery_dry_run_previews_restore_without_mutating_files_or_journal(self):
        from aegisforge import repairs
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            first = root / "a.env"
            second = root / "b.env"
            first.write_text("DEBUG=true\n", encoding="utf-8")
            second.write_text("DEBUG=true\n", encoding="utf-8")
            proposals = propose_repairs(root)
            real_replace = repairs._atomic_replace_file_at
            calls = 0

            def simulate_interruption(parent_fd, name, data, source_info, **kwargs):
                nonlocal calls
                calls += 1
                if calls in {2, 3}:
                    raise OSError("simulated interrupted batch")
                return real_replace(parent_fd, name, data, source_info, **kwargs)

            with patch(
                "aegisforge.repairs._atomic_replace_file_at",
                side_effect=simulate_interruption,
            ):
                with self.assertRaisesRegex(RuntimeError, "rollback incomplete"):
                    apply_repairs(root, proposals)

            transaction_dir = root / ".aegisforge" / "transactions"
            journals_before = sorted(path.read_bytes() for path in transaction_dir.glob("*.json"))
            first_before = first.read_bytes()
            second_before = second.read_bytes()

            reports = repairs.inspect_repair_recovery(root)

            self.assertEqual(len(reports), 1)
            self.assertEqual(reports[0]["status"], "pending")
            self.assertEqual(reports[0]["would_restore"], ["a.env"])
            self.assertEqual(reports[0]["unchanged"], ["b.env"])
            self.assertEqual(reports[0]["conflicts"], [])
            self.assertEqual(first.read_bytes(), first_before)
            self.assertEqual(second.read_bytes(), second_before)
            self.assertEqual(
                sorted(path.read_bytes() for path in transaction_dir.glob("*.json")),
                journals_before,
            )
            cli_preview = subprocess.run(
                [
                    sys.executable, "-m", "aegisforge", "repair", str(root),
                    "--recover", "--dry-run",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(cli_preview.returncode, 0, cli_preview.stderr)
            self.assertIn("Would restore: 1", cli_preview.stdout)
            self.assertIn("Dry run only", cli_preview.stdout)
            self.assertEqual(first.read_bytes(), first_before)

    def test_recovery_dry_run_detects_corrupt_backup_without_restoring(self):
        from aegisforge import repairs
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "a.env"
            second = root / "b.env"
            source.write_text("DEBUG=true\n", encoding="utf-8")
            second.write_text("DEBUG=true\n", encoding="utf-8")
            proposals = propose_repairs(root)
            real_replace = repairs._atomic_replace_file_at
            calls = 0

            def simulate_interruption(parent_fd, name, data, source_info, **kwargs):
                nonlocal calls
                calls += 1
                if calls in {2, 3}:
                    raise OSError("simulated interrupted repair")
                return real_replace(parent_fd, name, data, source_info, **kwargs)

            with patch(
                "aegisforge.repairs._atomic_replace_file_at",
                side_effect=simulate_interruption,
            ):
                with self.assertRaisesRegex(RuntimeError, "rollback incomplete"):
                    apply_repairs(root, proposals)

            backup = next((root / ".aegisforge" / "backups").rglob("a.env"))
            backup.write_text("CORRUPTED\n", encoding="utf-8")
            reports = repairs.inspect_repair_recovery(root)
            self.assertEqual(reports[0]["would_restore"], [])
            self.assertEqual(reports[0]["conflicts"], ["a.env"])
            self.assertIn("backup digest", reports[0]["conflict_reasons"]["a.env"])
            self.assertEqual(source.read_text(encoding="utf-8"), "DEBUG=false\n")
            self.assertEqual(second.read_text(encoding="utf-8"), "DEBUG=true\n")


    def test_recovery_rejects_duplicate_json_object_keys(self):
        from aegisforge import repairs
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            transaction_id = "d" * 32
            transaction_dir = root / ".aegisforge" / "transactions"
            transaction_dir.mkdir(parents=True)
            raw = (
                '{"version":1,"transaction_id":"' + transaction_id + '",'
                '"phase":"pending","phase":"committed",'
                '"backup_root":".aegisforge/backups/' + transaction_id + '",'
                '"entries":[{"path":"config.env","original_sha256":"' + "a" * 64
                + '","replacement_sha256":"' + "b" * 64 + '"}]}'
            )
            (transaction_dir / f"{transaction_id}.json").write_text(
                raw, encoding="utf-8"
            )

            with self.assertRaisesRegex(
                RuntimeError, "invalid repair transaction journal"
            ):
                recover_repairs(root)

            journal = transaction_dir / f"{transaction_id}.json"
            self.assertTrue(journal.is_file())
            self.assertEqual(journal.read_text(encoding="utf-8"), raw)

            root_fd = repairs._open_directory_chain(root)
            transactions_fd = repairs._open_relative_directory(
                root_fd, (".aegisforge", "transactions")
            )
            try:
                self.assertFalse(
                    repairs._journal_is_committed(
                        transactions_fd, f"{transaction_id}.json"
                    )
                )
            finally:
                os.close(transactions_fd)
                os.close(root_fd)

if __name__ == "__main__":
    unittest.main()
