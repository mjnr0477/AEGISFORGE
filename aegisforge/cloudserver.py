"""Authenticated, read-only hosted scanner for bounded ZIP uploads.

This service never executes uploaded source, applies repairs, or stores project files.
Temporary extraction is performed by webserver.scan_archive_bytes and cleaned up
when the request completes. The public local workbench remains loopback-only.
"""
from __future__ import annotations

import hmac
import json
import os
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from io import BytesIO
from typing import Any
from urllib.parse import urlsplit

from .scanner import MAX_FILE_BYTES
from .webserver import ArchiveValidationError, scan_archive_bytes

MAX_ARCHIVE_BYTES = 8 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 1_500
MAX_ENTRY_BYTES = MAX_FILE_BYTES
MAX_TOTAL_UNCOMPRESSED_BYTES = 24 * 1024 * 1024
MAX_COMPRESSION_RATIO = 200
ASSETS = {
    "/": ("web/cloud.html", "text/html; charset=utf-8"),
    "/index.html": ("web/cloud.html", "text/html; charset=utf-8"),
    "/app.css": ("web/app.css", "text/css; charset=utf-8"),
    "/cloud.css": ("web/cloud.css", "text/css; charset=utf-8"),
    "/cloud.js": ("web/cloud.js", "text/javascript; charset=utf-8"),
}


def validate_cloud_archive_limits(archive_bytes: bytes) -> None:
    """Apply smaller hosted-service resource limits before the full safe scanner."""
    if not isinstance(archive_bytes, bytes) or not archive_bytes:
        raise ArchiveValidationError("Archive is empty.")
    if len(archive_bytes) > MAX_ARCHIVE_BYTES:
        raise ArchiveValidationError("Archive exceeds the hosted 8 MB upload limit.")
    try:
        with zipfile.ZipFile(BytesIO(archive_bytes), "r") as archive:
            infos = archive.infolist()
            if len(infos) > MAX_ARCHIVE_ENTRIES:
                raise ArchiveValidationError(
                    f"Archive has too many entries (maximum {MAX_ARCHIVE_ENTRIES})."
                )
            total = 0
            for info in infos:
                if info.file_size < 0 or info.compress_size < 0:
                    raise ArchiveValidationError("Archive contains an invalid entry size.")
                if info.is_dir():
                    continue
                if info.file_size > MAX_ENTRY_BYTES:
                    raise ArchiveValidationError(
                        f"An archive entry exceeds the {MAX_ENTRY_BYTES}-byte hosted limit."
                    )
                total += info.file_size
                if total > MAX_TOTAL_UNCOMPRESSED_BYTES:
                    raise ArchiveValidationError(
                        "Archive expands beyond the hosted 24 MB processing limit."
                    )
                if info.file_size and (
                    info.compress_size == 0
                    or info.file_size > info.compress_size * MAX_COMPRESSION_RATIO
                ):
                    raise ArchiveValidationError(
                        "Archive contains an entry with an excessive compression ratio."
                    )
    except ArchiveValidationError:
        raise
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        raise ArchiveValidationError("Invalid ZIP archive.") from exc


class AegisForgeCloudServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 16

    def __init__(self, address: tuple[str, int], handler: type[BaseHTTPRequestHandler], access_key: str):
        super().__init__(address, handler)
        self.access_key = access_key
        self.scan_gate = threading.BoundedSemaphore(1)


class AegisForgeCloudHandler(BaseHTTPRequestHandler):
    server_version = "AegisForgeCloud/0.1"
    sys_version = ""

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(20)

    def log_message(self, format: str, *args: object) -> None:
        # Uploaded paths, source, access headers and report contents must not enter logs.
        return

    def _send_bytes(self, status: int, body: bytes = b"", content_type: str = "application/json; charset=utf-8") -> None:
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self'; "
                "connect-src 'self'; img-src 'self' data:; object-src 'none'; "
                "base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
            )
            self.end_headers()
            if body:
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            return

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        self._send_bytes(status, json.dumps(payload, ensure_ascii=False).encode("utf-8"))

    def _same_origin(self) -> bool:
        origin = self.headers.get("Origin")
        host = self.headers.get("Host", "").strip().lower()
        if not origin or not host:
            return False
        parsed = urlsplit(origin)
        local_http = parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1", "::1"}
        secure_https = parsed.scheme == "https"
        return (
            (secure_https or local_http)
            and parsed.netloc.lower() == host
            and not parsed.username
            and not parsed.password
            and parsed.path in ("", "/")
            and not parsed.query
            and not parsed.fragment
        )

    def _authorized(self) -> bool:
        header = self.headers.get("Authorization", "")
        prefix = "Bearer "
        if not header.startswith(prefix):
            return False
        supplied = header[len(prefix):]
        return bool(supplied) and hmac.compare_digest(supplied, self.server.access_key)

    def _read_length(self) -> int | None:
        if self.headers.get("Transfer-Encoding"):
            return None
        raw = self.headers.get("Content-Length", "")
        try:
            length = int(raw)
        except (TypeError, ValueError):
            return None
        return length

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        if path == "/healthz":
            self._send_json(200, {"status": "ok", "service": "aegisforge-cloud"})
            return
        asset = ASSETS.get(path)
        if asset is None:
            self._send_json(404, {"error": "Not found."})
            return
        resource, content_type = asset
        try:
            body = files("aegisforge").joinpath(*resource.split("/")).read_bytes()
        except (OSError, ModuleNotFoundError):
            self._send_json(500, {"error": "Workbench asset is unavailable."})
            return
        self._send_bytes(200, body, content_type)

    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        if path not in {"/api/auth/check", "/api/scan"}:
            self._send_json(404, {"error": "Not found."})
            return
        if not self._same_origin():
            self._send_json(403, {"error": "A same-origin HTTPS request is required."})
            return
        if not self._authorized():
            self._send_json(401, {"error": "Access key is missing or incorrect. Unlock the workbench and try again."})
            return

        if path == "/api/auth/check":
            length = self._read_length()
            if length not in (0, None):
                self._send_json(400, {"error": "Unexpected request body."})
                return
            self._send_bytes(204)
            return

        if self.headers.get_content_type() != "application/zip":
            self._send_json(415, {"error": "Send a ZIP archive using application/zip."})
            return
        length = self._read_length()
        if length is None:
            self._send_json(400, {"error": "A valid Content-Length is required; chunked uploads are not supported."})
            return
        if length <= 0:
            self._send_json(400, {"error": "Archive is empty."})
            return
        if length > MAX_ARCHIVE_BYTES:
            self._send_json(413, {"error": "Archive exceeds the hosted 8 MB upload limit."})
            return
        if not self.server.scan_gate.acquire(blocking=False):
            self.send_header("Retry-After", "10")
            self._send_json(429, {"error": "Another scan is currently running. Please retry shortly."})
            return
        try:
            try:
                body = self.rfile.read(length)
            except (TimeoutError, OSError):
                self._send_json(408, {"error": "Upload timed out."})
                return
            if len(body) != length:
                self._send_json(400, {"error": "Upload ended before the declared content length."})
                return
            try:
                validate_cloud_archive_limits(body)
                result = scan_archive_bytes(body)
            except ArchiveValidationError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            except (OSError, ValueError, RuntimeError, RecursionError) as exc:
                self._send_json(422, {"error": f"Static scan could not be completed: {exc}"})
                return
            self._send_json(200, result)
        finally:
            self.server.scan_gate.release()


def create_cloud_server(
    host: str = "0.0.0.0",
    port: int = 8000,
    access_key: str | None = None,
) -> AegisForgeCloudServer:
    """Create the hosted read-only service; require a high-entropy access key."""
    key = access_key if access_key is not None else os.environ.get("AEGISFORGE_ACCESS_KEY", "")
    if len(key) < 32:
        raise RuntimeError("AEGISFORGE_ACCESS_KEY must contain at least 32 characters.")
    if host not in {"0.0.0.0", "127.0.0.1", "::1"}:
        raise ValueError("Cloud server host must be 0.0.0.0 or a loopback address.")
    if type(port) is not int or not 0 <= port <= 65535:
        raise ValueError("Port must be an integer from 0 to 65535.")
    return AegisForgeCloudServer((host, port), AegisForgeCloudHandler, key)


def main() -> None:
    try:
        port = int(os.environ.get("PORT", "8000"))
    except ValueError as exc:
        raise RuntimeError("PORT must be an integer.") from exc
    server = create_cloud_server("0.0.0.0", port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
