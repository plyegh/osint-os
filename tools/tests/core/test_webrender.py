"""The way out of the page renderer. WebKitGTK itself is tested in the VM (docs/contracts/ai-gateway.md)."""
from __future__ import annotations

import ast
import asyncio
import contextlib
import dataclasses
import socket
import struct
import subprocess
import sys
import threading
import time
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
    assert proxy.hosts == {"example.org"}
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
    assert b.to == [] and proxy.refused and not proxy.hosts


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


class Reached:
    """Stands for the proxy after a visit."""
    connections = 1

    def __init__(self, refused: str = "", *hosts: str) -> None:
        self.refused, self.hosts = refused, set(hosts or ("example.org",))


def printed(html: str = "<p>x", url: str = "https://example.org/", status: int = 200, error: str = "",
            limit: int = 50, **more) -> bytes:
    return webkit_page.frame({"html": html, "url": url, "status": status, "error": error, **more}, limit)


def test_answer_of_the_helper() -> None:
    look = webrender.Look()
    r = webrender._answer(printed("<p>" + "x" * 10, limit=5), Reached(), look)
    assert r.content == b"<p>xx" and r.truncated and r.status == 200
    none = printed("", "", 0, "no such host")
    with pytest.raises(ModuleError, match="no such host"):
        webrender._answer(none, Reached(), look)
    with pytest.raises(EgressDenied, match="non-public"):
        webrender._answer(none, Reached("non-public address"), look)
    with pytest.raises(ModuleError) as e:       # the time was over before there was anything
        webrender._answer(printed("", "", 0), Reached(), look)
    assert e.value.code == "timeout"
    with pytest.raises(ModuleError, match="too long"):
        webrender._answer(printed(url="https://example.org/#" + "x" * 5000), Reached(), look)


GOOD = b'{"url": "https://example.org/", "status": 200, "error": ""}\n'


@pytest.mark.parametrize("out", [
    b"", b"\n", b"[]\n", b"{}\n", b"x" * 100, GOOD, GOOD[:-1], GOOD + b"\0\0", GOOD + b"\0\0\0\x05<p>x",
    GOOD + b"\xff\xff\xff\xff<p>x", b"[" * 60_000 + b"\n", b"\xff\xfe\n",
    b'{"url": "https://example.org/", "error": "", "status": 200, "x": "' + b"x" * 70_000
    + b'"}\n\0\0\0\x01x',
    *(GOOD.replace(b"200", v) + b"\0\0\0\x01x" for v in (
        b"Infinity", b"NaN", b"1e999", b'"200"', b"-1", b"1" * 5000, b"true", b"null", b"[1]")),
    GOOD.replace(b'"error": ""', b'"error": 5') + b"\0\0\0\x01x"])
def test_every_other_form_of_the_answer_is_refused(out) -> None:
    with pytest.raises(ModuleError, match="WebKit stopped"):
        webrender._answer(out, Reached(), webrender.Look(picture=True))


def test_the_limits_hold_on_our_side(monkeypatch) -> None:
    monkeypatch.setattr(webrender, "MAX_HTML", 5)
    look = webrender.Look(picture=True)
    r = webrender._answer(printed("<p>" + "x" * 20, picture=_png(5, 5)), Reached(), look)
    assert r.content == b"<p>xx" and r.truncated and look.png       # it is where the page really ends
    monkeypatch.setattr(webrender, "MAX_PNG", 10)
    look = webrender.Look(picture=True)
    assert webrender._answer(printed(picture=_png(5, 5)), Reached(), look).content and not look.png
    look = webrender.Look(picture=True)
    assert webrender._answer(printed(picture=_png(5, 5))[:-3], Reached(), look).content and not look.png
    look = webrender.Look()                                         # nobody asked for one
    assert webrender._answer(printed(picture=_png(5, 5)), Reached(), look).content and not look.png


@pytest.mark.parametrize("final", ["https://bank.example/", "https://example.org.evil.example/", "https://[::1/",
                                   "https://user@bank.example/", "https:///", "http://\x00/"])
def test_an_address_where_nobody_was_is_refused(final) -> None:
    with pytest.raises(ModuleError, match="never connected|could not be rendered"):
        webrender._answer(printed(url=final), Reached(), webrender.Look())


def test_the_same_host_in_another_spelling() -> None:
    look = webrender.Look()
    for final, host in (("https://EXAMPLE.org./x", "example.org"), ("http://example.org:80/", "example.org"),
                        ("https://xn--3e0b707e.example/", webrender.host_of("https://\ud55c\uad6d.example/")),
                        ("https://[2606:4700::1]/", webrender.host_of("https://[2606:4700::1]:443"))):
        assert webrender._answer(printed(url=final), Reached("", host), look).url == final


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
    # the HTML first: something to print if the rest goes wrong
    assert w.steps(0, False) == ["html"] and w.steps(2, False) == ["html", "end", "end", "html"]
    assert w.steps(1, True) == ["html", "end", "html", 1600, 2400, 0, "picture"]
    _, last_scroll, last_picture = w.last_steps(68)
    todo = w.steps(6, True)[1:]
    assert w.next_step(todo, 5, True, 68) == "end" and len(todo) == 10
    assert w.next_step(todo, 6, False, 68) == "html"                # it did not grow: no more scrolling
    assert w.next_step(todo, last_picture + 1, True, 68) == 0 and todo == ["picture"]   # to the top
    assert w.next_step(w.steps(6, False)[1:], last_scroll + 1, True, 68) == "html"
    assert w.next_step([], 0, True, 68) is None
    # done: a second without a request and none open, or after STEP
    assert not w.step_over(10.5, 10, 0, 0) and w.step_over(11, 10, 0, 0)
    assert not w.step_over(11, 10, 10.5, 0)
    assert not w.step_over(12, 10, 10, 1) and w.step_over(10 + w.STEP, 10, 14.9, 3)


def test_the_time_of_all_steps_fits() -> None:
    w, r = webkit_page, webrender
    for seconds in (r.TIMEOUT_LOOK - r.SPARE, r.AGAIN - r.SPARE, r.TIMEOUT - 4):
        last, last_scroll, last_picture = w.last_steps(seconds)
        assert 0 < last <= w.LAST and last + w.ANSWER <= seconds    # the text of a page that never gets quiet
        assert last_scroll + w.STEP < last_picture                      # the text after scrolling
        assert last_picture + 2 * w.STEP < seconds  # the last look further down, the top, the picture
    assert r.TIMEOUT_LOOK - r.SPARE == 68 and (w.WIDTH, w.TALLEST) == r.PICTURE


def test_the_helper_prints_what_it_has_when_the_time_is_over(tmp_path) -> None:
    code = ("import sys, time; sys.path.insert(0, sys.argv.pop(1)); import webkit_page as w\n"
            "def slow(url, product, seconds, scroll, picture, press, known):\n"
            "    known.update(url=url, html='<p>there', status=200); time.sleep(30)\n"
            "w.open_page = slow; w.main(sys.argv[1:])")
    began = time.monotonic()
    out = subprocess.run([sys.executable, "-I", "-c", code, str(Path(webkit_page.__file__).parent),
                          "https://example.org/", "x", "50", "0.3", "0", "1", "[]"],
                         capture_output=True, timeout=20)
    look = webrender.Look(picture=True)
    assert webrender._answer(out.stdout, Reached(), look).content == b"<p>there" and out.returncode == 0
    assert time.monotonic() - began < 10 and look.error and not look.png


def _png(width: int, height: int, more: int = 0) -> bytes:
    head = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR" + struct.pack(">II", width, height)
    return head + bytes(more)


@pytest.mark.parametrize(("got", "good"), [
    ({"picture": _png(1280, 4000)}, True), ({"picture": _png(1281, 10)}, False),
    ({"picture": _png(10, 4001)}, False),
    ({"picture": _png(0, 5)}, False), ({"picture": _png(5, 5, webrender.MAX_PNG)}, False),
    ({"picture": b"GIF89a" + bytes(40)}, False), ({}, False),
    ({"picture_error": "x" * 999}, False)])
def test_picture_from_the_helper_is_checked(got, good) -> None:
    look = webrender.Look(scroll=2, picture=True)
    out = printed(scrolled=99, end=1, **got)
    assert webrender._answer(out, Reached(), look).content == b"<p>x"
    assert bool(look.png) is good and bool(look.error) is not good and len(look.error) <= 200
    assert look.scrolled == 2 and look.end is False


@pytest.fixture
def helper(monkeypatch):
    """Runs of a helper that WebKit stops when there are images; ``took``: seconds each run takes."""
    runs, now, took = [], [1000.0], [10.0]

    async def run(argv, **kw):
        runs.append((argv[-4:-1], kw["timeout"], kw["tool"].data, kw["limits"].max_stdout > 16_000_000))
        now[0] += took[0]
        crash = argv[-2] == "1"
        return BinResult(0, printed("" if crash else "<p>x", error=webkit_page.STOPPED), b"")

    @contextlib.asynccontextmanager
    async def serve(self, path):
        self.hosts.add("example.org")
        yield
    monkeypatch.setattr(webrender.EgressProxy, "serve", serve)
    monkeypatch.setattr(webrender, "unavailable", lambda _c: "")
    monkeypatch.setattr(webrender, "run_sandboxed", run)
    monkeypatch.setattr(webrender.time, "monotonic", lambda: now[0])
    return runs, took


async def test_images_only_for_a_picture_and_without_them_after_a_crash(direct, helper) -> None:
    runs, _ = helper
    look = webrender.Look(scroll=3, picture=True)
    assert (await webrender.render(direct, "https://example.org/", POLICY, look)).content == b"<p>x"
    assert not look.png and "memory" in look.error
    await webrender.render(direct, "https://example.org/", POLICY)
    # the second try has what is left of the 75 seconds
    assert runs == [(["68.0", "3", "1"], 75.0, 2 << 30, True), (["58.0", "3", "0"], 65.0, 3 << 30, False),
                    (["46.0", "0", "0"], 50.0, 3 << 30, False)]
    assert "auto-load-images" in webkit_page.OFF


async def test_no_second_try_when_the_time_is_short(direct, helper) -> None:
    runs, took = helper
    took[0] = 51.0
    with pytest.raises(ModuleError, match="stopped WebKit"):
        await webrender.render(direct, "https://example.org/", POLICY, webrender.Look(picture=True))
    assert len(runs) == 1


# ------------------------------------------------------------------ pressing buttons (1.4.0)
@pytest.mark.parametrize("name", """Log in|LOG-IN|Lo\u200bg in|\uff2c\uff4f\uff47\uff49\uff4e|Sign up
Sign in with Google|Join now|Subscribe|Accept|Accept all cookies|I agree|OK
Got it|Yes, I am 18|Continue|Continue with Facebook|Allow all|Send|Submit
Post|Reply|Like|\u2665 12|Follow|Report|Delete|Download|Buy now|Add to cart
Pay|Donate|Share|Vote|Close and report|Save|로그인|회원가입|동의|모두 동의
네, 동의합니다|확인|예|보내기|결제하기|구매하기|좋아요 12|공감 5|추천 3
팔로우|구독|신고|삭제|다운로드|댓글 쓰기|댓글 달기|글쓰기|공유하기|문의하기
등록|투표하기|저장|비밀번호 찾기
Helpful|Helpful (12)|Was this helpful?|Rate 5 stars|5 stars|Star|Star 1.2k|Clap|\U0001f44f
도움돼요|도움이 됐어요|좋아|비추 3|찜 12|슬퍼요|화나요|Order now|Book now|Hire
Start free trial|Upgrade|Sign me up|Request a quote|Add friend|Friend request|Close account|Deactivate
Cancel subscription|Mark as spam|Contact seller|Resend code|Write a review|Enable notifications|신고 글
Yes|Love 3|Like 5 more|View and post""".replace("\n", "|").split("|"))
def test_what_acts_on_others_is_never_pressed(name) -> None:
    w = webkit_page
    assert w.forbidden([name])
    # each of its names counts, and so does what a button with only a number is called in the code
    assert w.forbidden(["Show more", name]) and w.buttons([[["Show more", name], "", False, ""]]) == []
    assert w.button([[[name], "", False, ""]], name)[2] == "a button of this kind is never pressed"


@pytest.mark.parametrize("name", """더 보기|더보기|Show more|Next post|Posts|Replies|View all 12 comments
Followers|Show post|More like this|댓글 더보기|댓글 12|추천순|추천 게시물
저장소|구독자 보기|주문 내역|About|Page 2|동의어|사진 (12)|Reject all
Decline|Reject all cookies|Only necessary cookies|Necessary cookies only
Continue without accepting|모두 거부|거부|필수만 허용|필수 쿠키만
동의하지 않음|도움말|추천 글|신고 내역|Most helpful|Contact information
Stars and planets""".replace("\n", "|").split("|"))
def test_what_only_shows_more_is_pressed(name) -> None:
    assert not webkit_page.forbidden([name]) and webkit_page.buttons([[[name], "btn", False, "x"]]) == [name]


@pytest.mark.parametrize("code", """btn like-button|icon Heart|fnDelete(3)|log-in|c-helpful-button|kudos clap
javascript:fn_download('a')|u_likeit_list_btn|btnLikes|voting-up|reaction-button|LIKE_BTN|btn_recomm
likebtn""".replace("\n", "|").split("|"))
def test_what_the_code_says_counts(code) -> None:
    assert webkit_page.forbidden(["12"], f"page {code}") and webkit_page.forbidden(["Show more"], code)


def test_a_number_is_pressed_only_as_a_page_or_a_tab() -> None:
    w = webkit_page
    for code, around in (("page-link", ""), ("goPage(2)", ""), ("x tab", ""), ("", "nav pagination"),
                         ("btn", "li  tablist")):
        assert not w.forbidden(["12", "", ""], code, around) and w.forbidden(["+1"], code, around)
    assert w.forbidden(["12"]) and w.forbidden(["12"], "btn", "page-body") and w.forbidden([""])
    assert w.forbidden(["12"], "", "pagination vote-box")
    for name in ("\u25b2", "\u25b2 12", "+1", "\U0001f525 3", "\u2606", "\u2715", "..."):
        assert w.forbidden([name]) and w.forbidden([name], "page tab"), name


def test_what_it_stands_in_counts_unless_it_only_shows_more() -> None:
    w = webkit_page
    for name in ("더 보기", "리뷰 더보기", "Show more", "Next", "Show all 12 reviews", "View more comments"):
        assert not w.forbidden([name], "btn", "vote-list reactions"), name
    assert w.forbidden(["Up a bit"], "btn", "x vote-widget") and w.forbidden(["Nice"], "", "helpful")
    assert not w.forbidden(["Nice"], "", "review-list download-page share-row")
    assert not w.forbidden(["Nice"], "role tab", "vote-list")


def test_names_to_choose_from() -> None:
    w = webkit_page
    long = "가" * 100
    found = [[["더 보기", "", "", "", ""], "", False, ""], [["더 보기"], "", False, ""],
             [["\u2715", "Close menu"], "", False, ""], [["\ue001", "", "", "Next"], "", False, ""],
             [["To the notes"], "", True, ""], [["", ""], "", False, ""],
             [["\u202eab\u200b\nc"], "", False, ""], [[long], "", False, ""], [["x" * 300], "", False, ""],
             *([[f"n{i}"], "", False, ""] for i in range(50))]
    got = w.buttons(found)
    assert got[:5] == ["더 보기", "Close menu", "Next", "ab c", "가" * 57 + "..."]
    assert len(got) == 30
    # what was named is found again; spaces, capitals and which of its names do not matter
    for name, place in (("더보기", 0), ("NEXT", 3), ("close menu", 2), ("\u2715", 2), (got[4], 7),
                        ("to the notes", 4)):
        assert w.button(found, name)[0] == place
    assert w.button(found, "nothing")[2] == "no visible button has this name" and w.button("x", "a")[0] == -1
    assert w.button([[["12"], "like", False, ""], [["12"], "page", False, ""]], "12")[0] == 1


def test_a_press_stays_on_the_host() -> None:
    w, page = webkit_page, "https://example.org/a"
    assert not w.leaves("https://example.org/b?c", page)
    assert not w.leaves("https://example.org/", "http://example.org/")
    for url in ("https://www.example.org/", "http://example.org/", "https://example.org:444/", "https://[::1/",
                "https://example.org@evil.example/", "https://example.org.evil.example/"):
        assert w.leaves(url, page), url


def test_presses_come_first_and_end_in_time() -> None:
    w = webkit_page
    todo = w.steps(1, True, ["a", "b"])
    assert todo == ["html", ("press", "a"), ("press", "b"), "html", "end", "html", 1600, 2400, 0, "picture"]
    _, last_scroll, _ = w.last_steps(68)
    assert w.next_step(todo[1:], last_scroll + 1, True, 68) == "html"
    assert last_scroll + w.LOAD + 2 * w.STEP <= 68          # the page behind the last press is still read


def test_the_script_checks_again_when_it_presses() -> None:
    w = webkit_page
    script = w.press_script(3, "https://example.org/a", [["Next", "%s"], "", False, ""])
    assert "found[3]" in script and "rows[3]" in script and '[["Next", "%s"], "", false, ""]' in script
    # the address, the place and the names before anything, then again before each event and the click
    moved, changed, loop, again, click = (script.index(x) for x in (
        'location.href !== "https://example.org/a"', "rows[3]", "for (const [kind", "now() !== was",
        "e.click()"))
    assert moved < changed < loop < again < click and script.count("e.click()") == 1
    assert "Element.prototype.checkVisibility.call" in script and "to.checkVisibility" not in script
    for what in ("form", "[type=submit i]", "[contenteditable]", "[form]", "input", "label", "[download]"):
        assert what in w.FOUND


def test_pressed_and_buttons_from_the_helper_are_checked() -> None:
    look = webrender.Look(press=("더 보기", "b", "c"))
    names = ["더 보기", 5, "x" * 500, "더 보기", "a\u200b\x1b[1m", *map(str, range(40))]
    address = "https://e.example/" + "x" * 9999
    rows = [{"name": "lie", "ok": True, "why": "", "address": address},
            {"ok": "yes", "why": ["x"], "more": 1}]
    out = printed(limit=50, buttons=names, pressed=rows)
    webrender._answer(out, Reached(), look)
    assert look.pressed == [{"name": "더 보기", "ok": True, "address": address[:2000]},
                            {"name": "b", "ok": False},
                            {"name": "c", "ok": False, "why": "there was no time left for it"}]
    assert look.buttons[:3] == ["더 보기", "x" * 60, "a [1m"] and len(look.buttons) <= 30
    for bad in ({"pressed": 5, "buttons": {"a": 1}}, {"pressed": [5], "buttons": None}):
        webrender._answer(printed(**bad), Reached(), look)
        assert look.buttons == [] and not any(x["ok"] for x in look.pressed)
    # the longest answer that the helper gives fits into the line
    row = {"name": "\U0001f600" * 60, "ok": True, "why": "x" * 80, "address": "x" * 1500}
    most = {"url": "x" * 4000, "error": "\U0001f600" * 300, "html": "", "scrolled": 6,
            "buttons": ["\U0001f600" * 60] * 30, "pressed": [row] * 4}
    assert len(webkit_page.frame(most, 5)) < 65_536


@pytest.mark.parametrize(("error", "connections", "reached", "code"), [
    ("ImportError: cannot import name '_gi'", 0, False, "not_installed"),
    ("ValueError: Namespace WebKit2 not available", 0, False, "not_installed"),
    ("RuntimeError: no display", 0, False, "error"), ("the connection was closed", 3, False, "offline"),
    ("the certificate is not valid", 3, True, "error"), ("", 3, True, "timeout")])
def test_only_a_site_that_does_not_answer_is_offline(error, connections, reached, code) -> None:
    proxy = Reached()
    proxy.connections, proxy.hosts = connections, proxy.hosts if reached else set()
    with pytest.raises(ModuleError) as e:
        webrender._answer(printed("", "", 0, error), proxy, webrender.Look())
    assert e.value.code == code
