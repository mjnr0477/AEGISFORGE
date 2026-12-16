import io
import socket
import threading
import unittest
import zipfile
from unittest.mock import patch

from aegisforge.webserver import ArchiveValidationError, _validate_zip_info, create_server, scan_archive_bytes

def make_zip(entries):
    output=io.BytesIO()
    with zipfile.ZipFile(output,"w",zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries:
            archive.writestr(name,content)
    return output.getvalue()

class ArchivePathHardeningTests(unittest.TestCase):
    def test_rejects_colon_in_non_first_path_component(self):
        archive=make_zip([("project/app.py:alternate","eval(x)\n")])
        with self.assertRaisesRegex(ValueError,"unsafe archive path"):
            scan_archive_bytes(archive)

    def test_rejects_windows_invalid_and_control_characters(self):
        for name in ("project/bad?.py", "project/bad|.py", "project/bad\x01.py"):
            with self.subTest(name=name):
                archive=make_zip([(name,"print(1)\n")])
                with self.assertRaisesRegex(ValueError,"unsafe archive path"):
                    scan_archive_bytes(archive)

    def test_rejects_windows_reserved_device_name_variants(self):
        for name in (
            "project/CONIN$.txt",
            "project/CONOUT$.log",
            "project/COM¹.py",
            "project/COM².py",
            "project/COM³.py",
            "project/LPT¹.py",
            "project/NUL .txt",
        ):
            with self.subTest(name=name):
                with self.assertRaisesRegex(ArchiveValidationError, "unsafe archive path"):
                    scan_archive_bytes(make_zip([(name, "print(1)\\n")]))

    def test_rejects_paths_over_windows_utf16_component_limit(self):
        name = "project/" + ("😀" * 128) + ".py"
        with self.assertRaisesRegex(ArchiveValidationError, "unsafe archive path"):
            scan_archive_bytes(make_zip([(name, "print(1)\\n")]))

    def test_rejects_paths_over_windows_utf16_total_limit(self):
        name = "/".join(["😀" * 75, "😀" * 75, "😀" * 75, "x.py"])
        self.assertLess(len(name), 240)
        with self.assertRaisesRegex(ArchiveValidationError, "unsafe archive path"):
            scan_archive_bytes(make_zip([(name, "print(1)\\n")]))

    def test_rejects_unsupported_compression_method(self):
        info = zipfile.ZipInfo("project/app.py")
        info.compress_type = 99
        with self.assertRaisesRegex(ArchiveValidationError, "unsupported ZIP compression"):
            _validate_zip_info(info)

    def test_wraps_decompressor_failures_as_archive_validation_errors(self):
        archive = make_zip([("project/app.py", "print(1)\\n")])
        with patch("zipfile.ZipFile.open", side_effect=NotImplementedError("bad compression")):
            with self.assertRaisesRegex(ArchiveValidationError, "could not read ZIP entry"):
                scan_archive_bytes(archive)

    def test_rejects_case_aliases_in_implicit_parent_directories(self):
        archive=make_zip([
            ("Project/one.py","print(1)\n"),
            ("project/two.py","print(2)\n"),
        ])
        with self.assertRaisesRegex(ValueError,"case-insensitive archive path collision"):
            scan_archive_bytes(archive)

    def test_rejects_unicode_normalization_aliases(self):
        composed = "Caf\u00e9"
        decomposed = "Cafe\u0301"
        archive=make_zip([
            (composed + "/one.py","print(1)\n"),
            (decomposed + "/two.py","print(2)\n"),
        ])
        with self.assertRaisesRegex(ValueError,"case-insensitive archive path collision"):
            scan_archive_bytes(archive)

    def test_rejects_file_used_as_parent_directory(self):
        archive=make_zip([
            ("project","not a directory"),
            ("project/app.py","eval(x)\n"),
        ])
        with self.assertRaisesRegex(ValueError,"archive file is used as a directory"):
            scan_archive_bytes(archive)

    def test_rejects_file_conflicting_with_implicit_directory(self):
        archive=make_zip([
            ("project/app.py","eval(x)\n"),
            ("project","not a directory"),
        ])
        with self.assertRaisesRegex(ValueError,"archive file conflicts with a directory"):
            scan_archive_bytes(archive)

    def test_skips_dependency_folders_case_insensitively(self):
        archive=make_zip([("Project/Node_Modules/injected.py","eval(user_input)\n")])
        result=scan_archive_bytes(archive)
        self.assertEqual(result["scanned_files"],0)
        self.assertEqual(result["findings"],[])

class IPv6LoopbackTests(unittest.TestCase):
    def test_server_can_bind_only_to_ipv6_loopback_when_available(self):
        if not socket.has_ipv6:
            self.skipTest("IPv6 is not available")
        try:
            server=create_server("::1",0)
        except OSError as exc:
            self.skipTest(f"IPv6 loopback binding unavailable: {exc}")
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        try:
            thread.start()
            self.assertEqual(server.server_address[0],"::1")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

if __name__ == "__main__":
    unittest.main()
