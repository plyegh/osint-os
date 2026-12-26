"""Security plumbing of the Studio backend (see SECURITY.md).

* ``Auth``      — long-lived bearer token (from the shell, via an inherited pipe fd), one-time
                  bootstrap codes and the single browser session (HttpOnly cookie).
* ``GuardMiddleware`` — pure ASGI middleware applied to *every* request/response:
                  Host / Origin / Sec-Fetch-Site checks (DNS rebinding + cross-site guard),
                  request body size limit, security headers (CSP …) on every response.

Pure ASGI (not BaseHTTPMiddleware) so streaming responses (SSE) are not buffered and the
headers are also present on error responses produced by Starlette itself.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

COOKIE_NAME = "osint_studio_session"
CSRF_HEADER = "x-osint-studio"          # value "1"; required for cookie-authenticated mutations
TOKEN_MIN_BYTES = 32                    # 256 bit
CODE_TTL = 60.0                         # one-time bootstrap code lifetime (s)
MAX_FAILED_EXCHANGES = 5               # failed code exchanges allowed per window ...
FAILED_WINDOW = 10.0                   # ... of this many seconds (then: wait, no permanent latch)

CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
       "connect-src 'self'; font-src 'self'; object-src 'none'; frame-src 'self'; "
       "worker-src 'none'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'")
# A finished report shown in Studio is untrusted content: no script, no request, no form, an origin of its
# own. Its styles are in the file itself. Only Studio may frame it.
FRAME_CSP = ("default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; "
             "form-action 'none'; frame-ancestors 'self'; sandbox")
SECURITY_HEADERS: list[tuple[bytes, bytes]] = [
    (b"content-security-policy", CSP.encode()),
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
    (b"cache-control", b"no-store"),
    (b"x-frame-options", b"DENY"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), usb=(), serial=(), "
                            b"payment=(), display-capture=()"),
]
_FRAME = {b"content-security-policy": FRAME_CSP.encode(), b"x-frame-options": b"SAMEORIGIN"}
FRAME_HEADERS = [(k, _FRAME.get(k, v)) for k, v in SECURITY_HEADERS]
_STRIPPED = {h for h, _ in SECURITY_HEADERS} | {b"server", b"access-control-allow-origin",
                                                  b"access-control-allow-credentials"}


def read_token_fd(fd: int, *, max_bytes: int = 4096) -> str:
    """Read the session token (hex, >= 256 bit) from an inherited pipe and close the fd."""
    chunks: list[bytes] = []
    try:
        total = 0
        while total <= max_bytes:
            b = os.read(fd, max_bytes)
            if not b:
                break
            chunks.append(b)
            total += len(b)
            if b"\n" in b:
                break
    finally:
        os.close(fd)
    token = b"".join(chunks).split(b"\n", 1)[0].strip().decode("ascii", errors="strict")
    validate_token(token)
    return token


def validate_token(token: str) -> None:
    if len(token) < TOKEN_MIN_BYTES * 2 or len(token) > 1024:
        raise ValueError("token too short (need >= 256 bit, hex)")
    try:
        bytes.fromhex(token)
    except ValueError as e:
        raise ValueError("token must be hex") from e


def _digest(value: str) -> bytes:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).digest()


class Auth:
    """Credentials. Only digests are kept; comparisons are constant-time."""

    def __init__(self, token: str) -> None:
        validate_token(token)
        self._token = _digest(token)
        self._lock = threading.Lock()
        self._codes: dict[bytes, float] = {}        # digest -> expiry
        self._session: bytes | None = None
        self._failed: list[float] = []      # monotonic times of recent failed exchanges

    # bearer -------------------------------------------------------------------
    def check_bearer(self, header: str | None) -> bool:
        if not header or not header.startswith("Bearer "):
            return False
        return hmac.compare_digest(_digest(header[7:].strip()), self._token)

    # bootstrap ----------------------------------------------------------------
    def new_code(self) -> str:
        code = secrets.token_urlsafe(32)
        now = time.monotonic()
        with self._lock:
            self._codes = {k: v for k, v in self._codes.items() if v > now}
            if len(self._codes) >= 8:
                raise PermissionError("too many outstanding bootstrap codes")
            self._codes[_digest(code)] = now + CODE_TTL
        return code

    def exchange(self, code: str) -> str | None:
        """Consume a one-time code; returns a fresh session value (old session revoked)."""
        now = time.monotonic()
        d = _digest(code or "")
        with self._lock:
            # Sliding window, not a permanent latch (review L-1): any local process can send bad
            # codes, so a latch would be a DoS of the bootstrap. 256-bit codes make guessing moot.
            self._failed = [t for t in self._failed if now - t < FAILED_WINDOW]
            if len(self._failed) >= MAX_FAILED_EXCHANGES:
                return None
            match = None
            for k, exp in list(self._codes.items()):
                if hmac.compare_digest(k, d):
                    match = (k, exp)
            if match is None or match[1] <= now:
                self._failed.append(now)
                if match is not None:
                    self._codes.pop(match[0], None)
                return None
            self._codes.pop(match[0], None)
            session = secrets.token_urlsafe(32)
            self._session = _digest(session)
            return session

    def check_cookie(self, value: str | None) -> bool:
        with self._lock:
            sess = self._session
        if not value or sess is None:
            return False
        return hmac.compare_digest(_digest(value), sess)


def parse_cookie(header: str | None, name: str) -> str | None:
    if not header:
        return None
    for part in header.split(";"):
        k, sep, v = part.strip().partition("=")
        if sep and k == name:
            return v
    return None


class GuardMiddleware:
    """Host/Origin/Sec-Fetch checks, body limit, security headers — for every request."""

    def __init__(self, app: ASGIApp, *, allowed_host: Callable[[], str | None],
                 max_body: int = 1 << 20, upload_path: re.Pattern[str] | None = None,
                 max_upload: int = 0, frame_path: re.Pattern[str] | None = None) -> None:
        self.frame_path = frame_path            # a full match gets FRAME_HEADERS
        self.app = app
        self.upload_path = upload_path          # POST to a full match may be up to max_upload
        self.max_upload = max_upload
        self.allowed_host = allowed_host
        self.max_body = max_body

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            if scope["type"] == "websocket":     # never used; refuse
                await send({"type": "websocket.close", "code": 1008})
                return
            await self.app(scope, receive, send)
            return
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
        host = self.allowed_host()
        problem = self._check(headers, host)
        framed = self.frame_path is not None and self.frame_path.fullmatch(scope["path"])

        async def send_wrapped(message: Message) -> None:
            if message["type"] == "http.response.start":
                hdrs = [(k, v) for k, v in message.get("headers", []) if k.lower() not in _STRIPPED]
                hdrs.extend(FRAME_HEADERS if framed else SECURITY_HEADERS)
                message["headers"] = hdrs
            await send(message)

        if problem:
            await _plain(send_wrapped, problem[0], problem[1])
            return
        limit = self.max_body
        if self.upload_path is not None and scope["method"] == "POST" and self.upload_path.fullmatch(
                scope["path"]):
            limit = self.max_upload
        cl = headers.get("content-length")
        if cl is not None:
            if not cl.isdigit() or len(cl) > 15 or int(cl) > limit:
                await _plain(send_wrapped, 413, "request body too large")
                return
        if headers.get("transfer-encoding", "").lower() == "chunked" and scope["method"] in (
                "POST", "PUT", "PATCH", "DELETE"):
            await _plain(send_wrapped, 411, "length required")
            return
        received = 0

        async def receive_limited() -> Message:
            nonlocal received
            msg = await receive()
            if msg["type"] == "http.request":
                received += len(msg.get("body", b""))
                if received > limit:
                    raise _BodyTooLarge()
            return msg

        try:
            await self.app(scope, receive_limited, send_wrapped)
        except _BodyTooLarge:
            await _plain(send_wrapped, 413, "request body too large")

    @staticmethod
    def _check(headers: dict[str, str], host: str | None) -> tuple[int, str] | None:
        if host is None:
            return 503, "not ready"
        if headers.get("host") != host:
            return 421, "misdirected request (bad Host header)"
        origin = headers.get("origin")
        if origin is not None and origin != f"http://{host}":
            return 403, "cross-origin request refused"
        site = headers.get("sec-fetch-site")
        if site is not None and site not in ("same-origin", "none"):
            return 403, "cross-site request refused"
        return None


class _BodyTooLarge(Exception):
    pass


async def _plain(send: Send, status: int, text: str) -> None:
    body = json.dumps({"detail": text}).encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"),
                            (b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body})
