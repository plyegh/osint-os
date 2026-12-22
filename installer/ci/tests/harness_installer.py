"""Shared helpers for the install-tool / osint-update harness (role 9).

The scripts under test honour OSINT_OS_TEST_ROOT only when they do NOT run as root, so these
tests are skipped for root (CI runs them as the unprivileged runner user). A local https server
with a throwaway self-signed certificate stands in for GitHub; nothing leaves 127.0.0.1.
"""
from __future__ import annotations

import http.server
import os
import pathlib
import shutil
import ssl
import subprocess  # nosec B404 - runs the scripts under test with fixed argv
import threading

import pytest

REPO = pathlib.Path(__file__).resolve().parents[3]
LIBEXEC = REPO / "os" / "overlay" / "includes.chroot" / "usr" / "lib" / "osint-os"
INSTALL_TOOL = LIBEXEC / "install-tool"
OSINT_UPDATE = LIBEXEC / "osint-update"

needs_nonroot = pytest.mark.skipif(
    os.geteuid() == 0, reason="test mode of the root helpers is refused for root; run as a normal user"
)


class _Handler(http.server.BaseHTTPRequestHandler):
    routes: dict[str, bytes] = {}

    def do_GET(self):  # noqa: N802 - http.server API
        body = self.routes.get(self.path.split("?", 1)[0])
        if body is None:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class HttpsServer:
    def __init__(self, tmp: pathlib.Path):
        if shutil.which("openssl") is None:
            pytest.skip("openssl CLI needed for the throwaway test certificate")
        self.cert, self.key = tmp / "cert.pem", tmp / "key.pem"
        subprocess.run(  # nosec B603 B607 - fixed argv
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
             "-keyout", str(self.key), "-out", str(self.cert)],
            check=True, capture_output=True)
        handler = type("H", (_Handler,), {"routes": {}})
        self.routes = handler.routes
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.cert, self.key)
        self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.base = f"https://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()



def base_env(root: pathlib.Path, cacert: pathlib.Path | None = None, **extra: str) -> dict[str, str]:
    """Minimal environment: no proxies (127.0.0.1 is reached directly), test mode on."""
    env = {"PATH": "/usr/bin:/bin", "HOME": str(root), "LANG": "C",
           "OSINT_OS_TEST_ROOT": str(root), "OSINT_OS_TEST_MODE": "1"}
    if cacert is not None:
        env["OSINT_OS_TEST_CACERT"] = str(cacert)
    env.update(extra)
    return env


def run(script: pathlib.Path, args: list[str], env: dict[str, str], timeout: int = 180):
    return subprocess.run(["/bin/bash", str(script), *args], env=env, capture_output=True,  # nosec B603
                          text=True, timeout=timeout, check=False)
