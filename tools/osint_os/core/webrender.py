"""A web page after its JavaScript ran: WebKitGTK of the system in a sandbox without a network.

    osint-gatewayd / Studio  --unix socket-->  bubblewrap: webkit_page.py, broadwayd, WebKit's processes
          EgressProxy  <-- CONNECT host:443 ----- 127.0.0.1:<port> in the sandbox's own network namespace

WebKit is told to use a proxy on the loopback of the sandbox; webkit_page.py passes the bytes on to the unix
socket. ``EgressProxy`` on our side resolves the name, lets only public addresses and ports 80/443 through
(the same checks as for every module), goes through Tor when the engine does, and counts bytes and
connections. TLS is checked by WebKit. The sandbox sees no file, no display, no session bus and no other
process of the user, and is thrown away after one page. WebKit's own sandbox stays off: it needs nested user
namespaces, which ours forbids.

What this cannot do: see inside TLS. A script of the page may send requests of its own (also POST) to any
public host, as in every browser. It knows nothing but the page: no cookies, no credentials, no case data.
A press gives it at most a choice among its own buttons: the page is never shown the name that was asked for.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import re
import shutil
import socket
import struct
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass, field, replace
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpcore
import httpx

from ..config import Config
from .egress import EgressPolicy, check_connect_addr
from .errors import SandboxUnavailable
from .module import EgressDenied, HttpResponse, ModuleError
from .netguard import GuardedBackend, Resolver, system_resolve
from .sandbox import SandboxLimits, ToolLimits, _workdir, bwrap_path, find_binary, run_sandboxed
from .webkit_page import MAX_BUTTONS, NAME, STOPPED, clean_name, shown_name

log = logging.getLogger(__name__)
PROGRAM = "webkit_page.py"
TIMEOUT = 50.0                  # the whole page, start of WebKit included (about 3 s)
TIMEOUT_LOOK = 75.0             # with a picture of it, or after pressing or scrolling; a second try included
SPARE = 7.0                     # so long before the end the helper prints what it has, 4.0 without a picture
AGAIN = 25.0                    # a second try, without images, needs so much time
MAX_LINE = 65_536               # bytes: the short part of the answer of the helper,
MAX_HTML = 5_000_000            # the page
MAX_PNG = 16_000_000            # and its picture: 1280 x 4000 pixels of three bytes, and a little
PICTURE = (1280, 4000)
MAX_IN, MAX_OUT = 40_000_000, 2_000_000         # bytes from and to the internet for one page
MAX_CONNECTIONS, AT_ONCE = 200, 24
MAX_HEAD = 16_384
_LIMITS = ToolLimits(data=3 << 30, file_size=64 << 20, processes=400, tmpfs=128 << 20)
# A hostile page with images: what they take when unpacked counts here, and one page gets less than ever.
_LIMITS_PICTURE = replace(_LIMITS, data=2 << 30)
_TYPELIB = "girepository-1.0/WebKit2-4.1.typelib"
_NOT_THERE = re.compile(r"(?:Import|ModuleNotFound)Error: |ValueError: Namespace ")     # WebKit never began
_DROP = ("proxy-", "connection:", "keep-alive:", "upgrade:", "cookie:", "authorization:")


@dataclass(slots=True)
class Look:
    """What to do besides reading: ``press`` the buttons of these names, ``scroll`` to the end so many times,
    take a ``picture`` of the top of the page (only then its images are loaded). The answers are in the other
    fields."""
    scroll: int = 0
    picture: bool = False
    press: tuple[str, ...] = ()
    pressed: list[dict[str, Any]] = field(default_factory=list)     # name, ok, why?, address? (not opened)
    buttons: list[str] = field(default_factory=list)                # what can be pressed at the end
    scrolled: int = 0
    end: bool = False           # the page did not grow any more
    png: bytes = b""
    error: str = ""             # why there is no picture


def unavailable(config: Config) -> str:
    """Why pages cannot be rendered here, "" when they can."""
    if bwrap_path() is None:
        return "bubblewrap is not installed"
    if not any(Path("/usr/lib").glob(f"*/{_TYPELIB}")) or not Path("/usr/bin/python3").exists():
        return "WebKitGTK is not installed"
    if find_binary("broadwayd") is None:
        return "broadwayd (package libgtk-3-bin) is not installed"
    if config.via_tor and not config.proxy:
        return "Tor mode without a Tor proxy"
    if config.proxy and _socks(config) is None:
        return "the engine's proxy is not a SOCKS proxy"
    return ""


def _socks(config: Config) -> tuple[str, int] | None:
    u = urlsplit(config.proxy)
    if u.scheme not in ("socks5", "socks5h") or not u.hostname or u.username:
        return None
    return u.hostname, u.port or 1080


def host_of(url: str | httpx.URL) -> str:
    """The host in one spelling, "" for what is no address."""
    try:
        return httpx.URL(url).raw_host.decode("ascii").lower().rstrip(".")
    except (httpx.InvalidURL, ValueError, TypeError):
        return ""


async def _exactly(stream: httpcore.AsyncNetworkStream, n: int) -> bytes:
    out = b""
    while len(out) < n:
        if not (got := await stream.read(n - len(out), 30.0)):
            raise OSError("the SOCKS proxy closed the connection")
        out += got
    return out


async def socks_connect(stream: httpcore.AsyncNetworkStream, host: str, port: int) -> None:
    """RFC 1928 with the name, not an address: Tor resolves it."""
    name = host.encode("ascii")
    await stream.write(b"\x05\x01\x00", 10.0)
    if await _exactly(stream, 2) != b"\x05\x00":
        raise OSError("the SOCKS proxy wants a password")
    await stream.write(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + port.to_bytes(2, "big"), 10.0)
    head = await _exactly(stream, 4)
    if head[1]:
        raise OSError("the SOCKS proxy did not connect")
    size = {1: 4, 4: 16}.get(head[3]) or (await _exactly(stream, 1))[0]
    await _exactly(stream, size + 2)


class EgressProxy:
    """A small HTTP proxy on a unix socket, for one page. ``refused``: the first refusal, for the message."""

    def __init__(self, config: Config, policy: EgressPolicy, *, resolve: Resolver = system_resolve,
                 backend: httpcore.AsyncNetworkBackend | None = None) -> None:
        self.config, self.policy = config, policy
        self._backend = backend or GuardedBackend(check_connect_addr, resolve=resolve)
        self._at_once = asyncio.Semaphore(AT_ONCE)
        self._tasks: set[asyncio.Task[None]] = set()
        self.connections = self.bytes_in = self.bytes_out = 0
        self.refused = ""
        self.hosts: set[str] = set()        # those that a connection was made to

    @contextlib.asynccontextmanager
    async def serve(self, path: str) -> AsyncIterator[None]:
        sock = socket.socket(socket.AF_UNIX)
        try:
            sock.bind(path)
            os.chmod(path, 0o600)
            server = await asyncio.start_unix_server(self._client, sock=sock, limit=MAX_HEAD)
        except BaseException:
            sock.close()
            raise
        try:
            yield
        finally:
            server.close()
            for t in list(self._tasks):
                t.cancel()
            await asyncio.gather(*self._tasks, return_exceptions=True)

    async def _client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if (me := asyncio.current_task()) is not None:
            self._tasks.add(me)
            me.add_done_callback(self._tasks.discard)
        try:
            async with self._at_once:
                await self._request(reader, writer)
        except EgressDenied as e:
            self.refused = self.refused or str(e)
        except (OSError, ValueError, EOFError, TimeoutError, ModuleError, asyncio.LimitOverrunError,
                httpcore.NetworkError, httpcore.TimeoutException) as e:
            log.debug("%s", e)
        finally:            # no answer of ours: it would be taken for the page of the site
            writer.close()

    async def _request(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections += 1
        if self.connections > MAX_CONNECTIONS:
            raise EgressDenied("the page opens too many connections")
        async with asyncio.timeout(15):
            head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1")
        first, *lines = head[:-4].split("\r\n")
        method, target, _version = first.split(" ")
        if method == "CONNECT":
            u, forward = self.policy.check_url(f"https://{target}"), b""
            port = u.port or 443
        elif method in ("GET", "HEAD") and target.startswith("http://"):       # GET only, where we can see it
            u = self.policy.check_url(target)
            port = u.port or 80
            kept = [x for x in lines if not x.lower().startswith(_DROP)]
            path = u.raw_path.decode("ascii")
            forward = "\r\n".join([f"{method} {path} HTTP/1.1", *kept, "Connection: close", "",
                                   ""]).encode("latin-1")
        else:
            raise EgressDenied("only GET requests are passed on")
        stream = await self._connect(u, port)
        self.hosts.add(host_of(u))
        try:
            if forward:
                self.bytes_out += len(forward)
                await stream.write(forward, 30.0)
            else:
                writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            # a plain request has no body: nothing else that comes from the page is passed on
            up = asyncio.ensure_future(self._up(reader, stream) if not forward else reader.read(1))
            down = asyncio.ensure_future(self._down(stream, writer))
            try:
                await asyncio.wait({up, down}, return_when=asyncio.FIRST_COMPLETED)
            finally:
                for t in (up, down):
                    t.cancel()
                await asyncio.gather(up, down, return_exceptions=True)
        finally:
            await stream.aclose()

    async def _connect(self, u: httpx.URL, port: int) -> httpcore.AsyncNetworkStream:
        host = u.raw_host.decode("ascii")
        if not self.config.proxy:
            if self.config.via_tor:
                raise EgressDenied("Tor mode without a Tor proxy")
            return await self._backend.connect_tcp(host.strip("[]"), port, 10.0)
        socks = _socks(self.config)
        if socks is None:
            raise EgressDenied("the engine's proxy is not a SOCKS proxy")
        await self.policy.check_resolved(host, port)        # does nothing for Tor, which resolves the name
        stream = await httpcore.AnyIOBackend().connect_tcp(*socks, 10.0)
        try:
            await socks_connect(stream, host.strip("[]"), port)
        except BaseException:
            await stream.aclose()
            raise
        return stream

    async def _up(self, reader: asyncio.StreamReader, stream: httpcore.AsyncNetworkStream) -> None:
        while data := await reader.read(65536):
            self.bytes_out += len(data)
            if self.bytes_out > MAX_OUT:
                self.refused = self.refused or "the page sends too much"
                return
            await stream.write(data, 30.0)

    async def _down(self, stream: httpcore.AsyncNetworkStream, writer: asyncio.StreamWriter) -> None:
        while data := await stream.read(65536, 40.0):
            self.bytes_in += len(data)
            if self.bytes_in > MAX_IN:
                self.refused = self.refused or "the page is too big"
                return
            writer.write(data)
            await writer.drain()


async def render(config: Config, url: str, policy: EgressPolicy, look: Look | None = None) -> HttpResponse:
    """Open ``url`` and return its document as it is after the scripts ran, as if a server had sent it."""
    look = look or Look()
    if why := unavailable(config):
        raise ModuleError(f"render is not available here: {why}", code="not_installed")
    policy.check_url(url)
    ends = time.monotonic() + (TIMEOUT_LOOK if look.scroll or look.picture or look.press else TIMEOUT)
    try:
        return await _once(config, url, policy, look, ends)
    except ModuleError as e:
        if not look.picture or STOPPED not in str(e) or ends - time.monotonic() < AGAIN:
            raise
        look.picture, look.error = False, "the images of this page need too much memory"
        return await _once(config, url, policy, look, ends)     # the text at least, without images


async def _once(config: Config, url: str, policy: EgressPolicy, look: Look, ends: float) -> HttpResponse:
    program = resources.files(__package__).joinpath(PROGRAM).read_bytes()
    left = ends - time.monotonic()
    seconds = left - (SPARE if look.scroll or look.picture or look.press else 4.0)
    tmp = _workdir()
    try:
        sock = f"{tmp}/net.sock"
        proxy = EgressProxy(config, policy)
        async with proxy.serve(sock):
            res = await run_sandboxed(
                ["python3", "-I", PROGRAM, url, config.user_agent, str(MAX_HTML), f"{seconds:.1f}",
                 str(int(look.scroll)), str(int(look.picture)), json.dumps(list(look.press))],
                allowed_bins=("python3",), network=False, timeout=left, workdir_files={PROGRAM: program},
                sock=sock, tool=_LIMITS_PICTURE if look.picture else _LIMITS,
                limits=SandboxLimits(max_stdout=MAX_LINE + 9 + MAX_HTML + (MAX_PNG if look.picture else 0),
                                     max_stderr=20_000, extra_ro_binds=("/etc/fonts",)))
    except SandboxUnavailable as e:
        raise ModuleError(str(e), code="not_installed") from e
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if not res.stdout:
        log.warning("the page helper ended with %s: %s", res.returncode,
                    res.stderr[-2000:].decode("utf-8", "replace"))
    if res.timed_out and not res.stdout:
        raise ModuleError("the page was not ready in time", code="timeout")
    return _answer(res.stdout, proxy, look)


def png_size(data: bytes) -> tuple[int, int] | None:
    """(width, height) from the head of a PNG."""
    if data[:8] != b"\x89PNG\r\n\x1a\n" or data[12:16] != b"IHDR" or len(data) < 24:
        return None
    w, h = struct.unpack(">II", data[16:24])
    return w, h


def _frame(out: bytes) -> tuple[dict[str, Any], bytes, bool, bytes]:
    """(the short part, the HTML, whether some of it is missing, the picture) of what ``webkit_page.frame``
    printed. A hostile page may have taken that program over: ``ValueError`` for every other form."""
    end = out.find(b"\n", 0, MAX_LINE)
    try:
        got = json.loads(out[:end]) if end > 0 else None
    except RecursionError:
        got = None
    if not isinstance(got, dict) or not all(isinstance(got.get(k), str) for k in ("url", "error")) \
            or type(got.get("status")) is not int or not 0 <= got["status"] <= 999:
        raise ValueError("no answer in the agreed form")
    at = end + 5                        # behind the length of the HTML
    size = int.from_bytes(out[end + 1:at], "big")
    page = out[at:at + min(size, MAX_HTML)]
    if len(out) < at or len(page) < min(size, MAX_HTML):
        raise ValueError("the page is incomplete")
    at += size + 4
    most = int.from_bytes(out[at - 4:at], "big")
    png = out[at:at + most] if most <= MAX_PNG else b""
    return got, page, got.get("cut") is True or size > MAX_HTML, png if len(png) == most else b""


def _picture(got: dict[str, Any], png: bytes, look: Look) -> None:
    """The picture comes from a program a hostile page may have taken over: only its head is read here."""
    size = png_size(png)
    if size and 0 < size[0] <= PICTURE[0] and 0 < size[1] <= PICTURE[1]:
        look.png = png
    else:
        look.error = str(got.get("picture_error") or got["error"] or "WebKit gave none")[:200]


def _pressed(got: dict[str, Any], look: Look) -> None:
    """``pressed`` and ``buttons`` as the helper says; the names are the page's own words."""
    rows, names = got.get("pressed"), got.get("buttons")
    rows = [x for x in rows if isinstance(x, dict)] if isinstance(rows, list) else []
    look.pressed = []
    for i, name in enumerate(look.press):
        said = rows[i] if i < len(rows) else {"why": "there was no time left for it"}
        row = {"name": shown_name([name]), "ok": said.get("ok") is True}
        for key, most in (("why", 200), ("address", 2000)):
            if isinstance(said.get(key), str) and (text := clean_name(said[key])[:most]):
                row[key] = text
        look.pressed.append(row)
    names = names[:MAX_BUTTONS] if isinstance(names, list) else []
    look.buttons = list(dict.fromkeys(clean_name(x)[:NAME] for x in names if isinstance(x, str) and x))


def _answer(stdout: bytes, proxy: EgressProxy, look: Look) -> HttpResponse:
    try:
        got, html, cut, png = _frame(stdout)
    except ValueError as e:
        raise ModuleError("the page could not be rendered: WebKit stopped") from e
    final, status, error = got["url"], got["status"], got["error"]
    if not html and proxy.refused:
        raise EgressDenied(f"web.page: {proxy.refused}")
    if not html or not final.startswith(("http://", "https://")):
        # "offline" is about the site: only when the browser asked for it and nobody answered
        code = "timeout" if not error else "offline" if proxy.connections and not proxy.hosts else \
            "not_installed" if not proxy.connections and _NOT_THERE.match(error) else "error"
        raise ModuleError(f"the page could not be rendered: {error[:300] or 'it was not ready in time'}",
                          code=code)
    if host_of(final) not in proxy.hosts:       # it can say what it likes, but not whose page this is
        raise ModuleError("the page could not be rendered: the browser named an address that it never "
                          "connected to")
    if look.scroll:
        done = got.get("scrolled")
        look.scrolled = min(max(done, 0), look.scroll) if isinstance(done, int) else 0
        look.end = got.get("end") is True
    _pressed(got, look)
    if look.picture:
        _picture(got, png, look)
    # WebKit makes a document of everything it shows, also of plain text
    return HttpResponse(status=status, url=final, headers={"content-type": "text/html; charset=utf-8"},
                        content=html, truncated=cut)
