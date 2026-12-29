"""The way out of the page renderer. WebKitGTK itself is tested in the VM (docs/contracts/ai-gateway.md)."""
from __future__ import annotations

import ast
import asyncio
import base64
import dataclasses
import json
import socket
import struct
import threading
from pathlib import Path

import httpcore
import pytest

from osint_os.core import webkit_page, webrender
from osint_os.core.egress import EgressPolicy
from osint_os.core.module import BinResult, EgressDenied, ModuleError
from osint_os.core.sandbox import SandboxLimits, build_bwrap_argv

POLICY = EgressPolicy("web.page", frozenset({"*"}))


@pytest.fixture
def direct(cfg):
    return dataclasses.replace(cfg, proxy="", proxy_kind="", net_mode="direct", tor_strict=False)


class Echo(httpcore.AsyncMockStream):
    def __init__(self) -> None:
        super().__init__([])
        self.sent = b""
        self.closed = asyncio.Event()

    async def read(self, max_bytes, timeout=None):
        await asyncio.sleep(0.01)
        out, self.sent = self.sent[:max_bytes], self.sent[max_bytes:]
        return out or (await self.closed.wait() and b"" or b"")

    async def write(self, buffer, timeout=None):
        self.sent += buffer


class Backend(httpcore.AsyncNetworkBackend):
    def __init__(self) -> None:
        self.to: list[tuple[str, int]] = []

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        self.to.append((host, port))
        return Echo()


async def _talk(proxy: webrender.EgressProxy, path: Path, data: bytes, want: int = 4096) -> bytes:
    async with proxy.serve(str(path)):
        reader, writer = await asyncio.open_unix_connection(str(path))
        writer.write(data)
        await writer.drain()
        try:
            return await asyncio.wait_for(reader.read(want), 5)
        except ConnectionResetError:
            return b""
        finally:
            writer.close()


async def test_connect_and_plain_get(direct, tmp_path) -> None:
    proxy = webrender.EgressProxy(direct, POLICY, backend=(b := Backend()))
    got = await _talk(proxy, tmp_path / "s", b"CONNECT example.org:443 HTTP/1.1\r\nHost: x\r\n\r\n")
    assert got.startswith(b"HTTP/1.1 200") and b.to == [("example.org", 443)]
    proxy = webrender.EgressProxy(direct, POLICY, backend=(b := Backend()))
    got = await _talk(proxy, tmp_path / "t", b"GET http://example.org/a?b HTTP/1.1\r\nHost: example.org\r\n"
                      b"Cookie: a=b\r\nProxy-Connection: Keep-Alive\r\nAccept: x\r\n\r\n")
    assert got == b"GET /a?b HTTP/1.1\r\nHost: example.org\r\nAccept: x\r\nConnection: close\r\n\r\n"
    assert b.to == [("example.org", 80)] and proxy.refused == ""


@pytest.mark.parametrize("request_line", [
    "CONNECT 127.0.0.1:443", "CONNECT 10.0.0.1:443", "CONNECT [::1]:443", "CONNECT localhost:443",
    "CONNECT router.lan:443", "CONNECT example.org:22", "GET http://169.254.169.254/latest",
    "GET http://example.org:8080/", "POST http://example.org/", "GET ftp://example.org/", "GET /etc/passwd"])
async def test_refused(direct, tmp_path, request_line) -> None:
    proxy = webrender.EgressProxy(direct, POLICY, backend=(b := Backend()))
    assert await _talk(proxy, tmp_path / "s", f"{request_line} HTTP/1.1\r\n\r\n".encode()) == b""
    assert b.to == [] and proxy.refused


async def test_name_that_leads_inside_is_refused(direct, tmp_path) -> None:
    async def resolve(host: str, port: int) -> list[str]:
        return ["93.184.215.14", "192.168.1.1"]
    proxy = webrender.EgressProxy(direct, POLICY, resolve=resolve)
    assert await _talk(proxy, tmp_path / "s", b"CONNECT rebind.example.org:443 HTTP/1.1\r\n\r\n") == b""
    assert "non-public" in proxy.refused


async def test_limits(direct, tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(webrender, "MAX_OUT", 1000)
    proxy = webrender.EgressProxy(direct, POLICY, backend=Backend())
    async with proxy.serve(str(tmp_path / "s")):
        reader, writer = await asyncio.open_unix_connection(str(tmp_path / "s"))
        writer.write(b"CONNECT example.org:443 HTTP/1.1\r\n\r\n")
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"x" * 1001)
        assert await asyncio.wait_for(reader.read(), 5) == b""
        writer.close()
    assert "too much" in proxy.refused
    monkeypatch.setattr(webrender, "MAX_CONNECTIONS", 0)
    proxy = webrender.EgressProxy(direct, POLICY, backend=(b := Backend()))
    assert await _talk(proxy, tmp_path / "t", b"CONNECT example.org:443 HTTP/1.1\r\n\r\n") == b""
    assert b.to == []


async def test_tor_gets_the_name_and_nothing_goes_beside_it(direct, tmp_path, monkeypatch) -> None:
    async def no_dns(*a, **k):
        raise AssertionError("a name was looked up here")
    seen = []

    async def socks(reader, writer):
        assert await reader.readexactly(3) == b"\x05\x01\x00"
        writer.write(b"\x05\x00")
        head = await reader.readexactly(5)
        seen.append((head[:4], await reader.readexactly(head[4] + 2)))
        writer.write(b"\x05\x00\x00\x01" + bytes(6))
        writer.write(await reader.readexactly(5))
        await writer.drain()
    server = await asyncio.start_server(socks, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    tor = dataclasses.replace(direct, proxy=f"socks5h://127.0.0.1:{port}", proxy_kind="tor", net_mode="tor")
    proxy = webrender.EgressProxy(tor, dataclasses.replace(POLICY, proxied=True), resolve=no_dns)
    got = await _talk(proxy, tmp_path / "s", b"CONNECT example.org:443 HTTP/1.1\r\n\r\nhello")
    assert got.startswith(b"HTTP/1.1 200") and seen == [(b"\x05\x01\x00\x03", b"example.org\x01\xbb")]
    server.close()
    # Tor mode without its proxy: no direct connection
    proxy = webrender.EgressProxy(dataclasses.replace(tor, proxy=""), POLICY, backend=(b := Backend()))
    assert await _talk(proxy, tmp_path / "t", b"CONNECT example.org:443 HTTP/1.1\r\n\r\n") == b""
    assert b.to == []


async def test_not_available(direct, monkeypatch) -> None:
    monkeypatch.setattr(webrender, "bwrap_path", lambda: None)
    assert "bubblewrap" in webrender.unavailable(direct)
    with pytest.raises(ModuleError, match="not available here") as e:
        await webrender.render(direct, "https://example.org/", POLICY)
    assert e.value.code == "not_installed"


def test_answer_of_the_helper() -> None:
    ok = webkit_page.result("<p>" + "x" * 10, "https://example.org/", 200, "", 5)
    r = webrender._answer(json.dumps(ok).encode(), False, "", "https://example.org/")
    assert r.content == b"<p>xx" and r.truncated and r.status == 200
    none = json.dumps(webkit_page.result("", "", 0, "no such host", 5)).encode()
    with pytest.raises(ModuleError, match="no such host"):
        webrender._answer(none, False, "", "u")
    with pytest.raises(EgressDenied, match="non-public"):
        webrender._answer(none, False, "non-public address", "u")
    for out in (b"", b"[]", b"{}"):
        with pytest.raises(ModuleError, match="WebKit stopped"):
            webrender._answer(out, False, "", "u")
    with pytest.raises(ModuleError) as e:
        webrender._answer(b"", True, "", "u")
    assert e.value.code == "timeout"


def test_sandbox_of_the_helper() -> None:
    argv = build_bwrap_argv("bwrap", "/usr/bin/python3", ["-I", "p.py"], workdir="/tmp/w", network=False,
                            limits=SandboxLimits(), files=("p.py",), disable_userns=True,
                            tool=webrender._LIMITS, sock="/tmp/w2/net.sock")
    assert "--share-net" not in argv and "--disable-userns" in argv and "--clearenv" in argv
    i = argv.index("/tmp/w2/net.sock")
    assert argv[i - 1:i + 2] == ["--ro-bind", "/tmp/w2/net.sock", "/work/net.sock"]
    assert not any(a.startswith("--as=") for a in argv) and f"--data={3 << 30}" in argv


def test_helper_is_stdlib_only_and_waits() -> None:
    tree = ast.parse(Path(webkit_page.__file__).read_text())
    names = {(n.module if isinstance(n, ast.ImportFrom) else n.names[0].name).split(".")[0]
             for n in ast.walk(tree) if isinstance(n, ast.Import | ast.ImportFrom)}
    assert "osint_os" not in names
    assert not webkit_page.settled(100, None, 0) and not webkit_page.settled(10.5, 9, 10)
    assert webkit_page.settled(11, 9, 10) and webkit_page.settled(17, 9, 17)


def test_helper_passes_bytes_to_the_socket(tmp_path) -> None:
    path = str(tmp_path / "s")
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(path)
        server.listen()

        def echo() -> None:
            c, _ = server.accept()
            with c:
                c.sendall(c.recv(100).upper())
        threading.Thread(target=echo, daemon=True).start()
        with socket.create_connection(("127.0.0.1", webkit_page.forward(path)), 5) as c:
            c.sendall(b"abc")
            assert c.recv(100) == b"ABC"


# ------------------------------------------------------------------ scrolling and pictures (1.3.0)
def test_steps_after_the_page_is_there() -> None:
    w = webkit_page
    assert w.steps(0, False) == ["html"] and w.steps(2, False) == ["end", "end", "html"]
    assert w.steps(1, True) == ["end", "html", 1600, 2400, 0, "picture"]
    todo = w.steps(6, True)
    assert w.next_step(todo, 5, True) == "end" and len(todo) == 10
    assert w.next_step(todo, 6, False) == "html"                    # it did not grow: no more scrolling
    assert w.next_step(todo, w.LAST_PICTURE + 1, True) == 0 and todo == ["picture"]     # to the top
    assert w.next_step(w.steps(6, False), w.LAST_SCROLL + 1, True) == "html"
    assert w.next_step([], 0, True) is None
    # done: a second without a request and none open, or after STEP
    assert not w.step_over(10.5, 10, 0, 0) and w.step_over(11, 10, 0, 0)
    assert not w.step_over(11, 10, 10.5, 0)
    assert not w.step_over(12, 10, 10, 1) and w.step_over(10 + w.STEP, 10, 14.9, 3)


def test_the_time_of_all_steps_fits() -> None:
    w = webkit_page
    steps = w.LAST_PICTURE + 3 * w.STEP         # the last position, the top, one begun before
    assert w.LAST < w.LAST_SCROLL < w.LAST_PICTURE and steps <= webrender.TIMEOUT_LOOK
    assert w.LAST + w.ANSWER < webrender.TIMEOUT and (w.WIDTH, w.TALLEST) == webrender.PICTURE


def _png(width: int, height: int, more: int = 0) -> str:
    head = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR" + struct.pack(">II", width, height)
    return base64.b64encode(head + bytes(more)).decode()


@pytest.mark.parametrize(("got", "good"), [
    ({"picture": _png(1280, 4000)}, True), ({"picture": _png(1281, 10)}, False),
    ({"picture": _png(10, 4001)}, False),
    ({"picture": _png(0, 5)}, False), ({"picture": _png(5, 5, webrender.MAX_PNG)}, False),
    ({"picture": "%%"}, False),
    ({"picture": base64.b64encode(b"GIF89a" + bytes(40)).decode()}, False), ({}, False),
    ({"picture": [1]}, False),
    ({"picture_error": "x" * 999}, False)])
def test_picture_from_the_helper_is_checked(got, good) -> None:
    look = webrender.Look(scroll=2, picture=True)
    page = webkit_page.result("<p>x", "https://example.org/", 200, "", 50) | {"scrolled": 99, "end": 1} | got
    assert webrender._answer(json.dumps(page).encode(), False, "", "u", look).content == b"<p>x"
    assert bool(look.png) is good and bool(look.error) is not good and len(look.error) <= 200
    assert look.scrolled == 2 and look.end is False


async def test_images_only_for_a_picture_and_without_them_after_a_crash(direct, monkeypatch) -> None:
    runs = []

    async def run(argv, **kw):
        runs.append((argv[-2:], kw["timeout"], kw["tool"].data))
        crash = argv[-1] == "1"
        html = "" if crash else "<p>x"
        out = webkit_page.result(html, "https://example.org/", 200, webkit_page.STOPPED, 50)
        return BinResult(0, json.dumps(out).encode(), b"")
    monkeypatch.setattr(webrender, "unavailable", lambda _c: "")
    monkeypatch.setattr(webrender, "run_sandboxed", run)
    look = webrender.Look(scroll=3, picture=True)
    assert (await webrender.render(direct, "https://example.org/", POLICY, look)).content == b"<p>x"
    assert not look.png and "memory" in look.error
    await webrender.render(direct, "https://example.org/", POLICY)
    assert runs == [(["3", "1"], 75.0, 2 << 30), (["3", "0"], 75.0, 3 << 30), (["0", "0"], 50.0, 3 << 30)]
    assert "auto-load-images" in webkit_page.OFF
