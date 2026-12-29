"""Reading a page: text, links and whether the site lets us in."""
from __future__ import annotations

import time

import pytest

from osint_os.core import webpage
from osint_os.core.module import ModuleError
from osint_os.core.webpage import MAX_LINKS, WebPage, access, read_page, view
from osint_os.modules import REGISTRY

URL = "https://kim.example.org/a/"


def read(html: str, kind: str = "text/html"):
    return read_page(html.encode(), kind, URL)


def how(html: str, status: int = 200, final: str = URL, headers=None) -> str:
    return access(status, URL, final, headers or {}, html.encode(), read(html))


def test_text_order_and_link_numbers() -> None:
    p = read("""<title> A  b </title><header>top <a href=/>home</a></header><h2>Main</h2><style>x{}</style>
        <p>one<br>two <a href='../b#c'><b>bee</b></a></p><ul><li>x<li>y</ul><img alt="a cat" src=x>
        <a href="javascript:alert(1)">js</a><a href="#top">up</a><a href="/">again</a>
        <a href=/t title="by title"></a>""")
    assert p.title == "A b" and "x{}" not in p.text
    main, aside = p.text.split("(menu, header and footer of the page)")
    assert "# Main" in main and "one\ntwo bee [2]" in main and "- x" in main and "[image: a cat]" in main
    assert "top home [1]" in aside and "again [1]" in main
    assert [(x.n, x.text, x.url) for x in p.links.values()] == [
        (1, "home", "https://kim.example.org/"), (2, "bee", "https://kim.example.org/b"),
        (3, "by title", "https://kim.example.org/t")]


def test_korean_page_and_strange_charsets() -> None:
    html = "<meta charset=euc-kr><p>부산 사람"
    assert read_page(html.encode("cp949"), "text/html", URL).text == "부산 사람"
    assert read_page(html.encode("cp949"), "text/html; charset=EUC-KR", URL).text == "부산 사람"
    assert read_page(b"<p>+AGE-", "text/html; charset=utf-7", URL).text == "+AGE-"


def test_identity_numbers_are_masked_before_the_text_is_cut() -> None:
    page = read("<p>" + "x" * 95 + " 900101-1234568 end")
    got = view({"page": page, "url": URL, "status": 200, "access": "ok", "rendered": False, "evidence": "e",
                "type": "text/html"}, size=103)
    assert "1234568" not in page.text and "123" not in got["text"] and got["next_offset"] == 103


def test_hostile_markup_ends() -> None:
    p = read("<a href=/x>" * 50_000)
    assert len(p.links) == 1
    p = read("".join(f"<a href=/{i}>" for i in range(5000)))
    assert len(p.links) == MAX_LINKS and p.cut
    assert read("<svg><p>gone").text == "" and read("<svg/><p>there").text == "there"
    assert read("<base href='http://[bad'><a href='http://[x'>y</a>").links == {}


def test_other_kinds() -> None:
    p = read('{"site": "https://a.example.org/x"}', "application/json")
    assert list(p.links) == ["https://a.example.org/x"]
    assert not read_page(b"%PDF", "application/pdf", URL).readable


@pytest.mark.parametrize(("html", "status", "extra", "want"), [
    ("<p>hello", 200, {}, "ok"),
    ("<p>a short page with a contact form<script src=https://hcaptcha.com/1.js></script>", 200, {}, "ok"),
    ("<title>Just a moment...</title>", 403, {}, "captcha"),
    ("<p>Please verify you are human", 200, {}, "captcha"),
    ("x", 200, {"headers": {"cf-mitigated": "challenge"}}, "captcha"),
    ("<form><input type=password></form>", 200, {}, "login"),
    ("<p>" + "text " * 500 + "<input type=password>", 200, {}, "ok"),
    ("<p>" + "text " * 500, 200, {"final": "https://kim.example.org/accounts/login/?next=/a/"}, "login"),
    ("<p>" + "text " * 500, 200, {"final": "https://accounts.example.org/x"}, "login"),
    ("x", 401, {}, "login"), ("x", 999, {}, "blocked"), ("x", 429, {}, "blocked"), ("x", 451, {}, "blocked"),
    ("x", 404, {}, "not_found"), ("x", 500, {}, "error")])
def test_access(html, status, extra, want) -> None:
    assert how(html, status, **extra) == want


def test_no_module_may_contact_every_host() -> None:
    assert WebPage.name not in REGISTRY
    assert [n for n, m in REGISTRY.items() if "*" in m.hosts] == []


def test_many_open_elements_cost_little() -> None:
    begin = time.monotonic()
    for one in ("<svg>", "<nav>"):
        read(one * 60_000 + "</x>" * 60_000 + "</p>" * 60_000)
    assert time.monotonic() - begin < 8
    page = read("<p>a<svg><style/>x</svg>b<nav><nav>c</nav>d")
    assert page.text.startswith("ab") and "x" not in page.text


async def test_a_page_is_read_in_a_process_that_can_be_stopped(monkeypatch) -> None:
    page = await webpage.read_apart("<title>한글</title><a href='/x'>y</a>".encode(), "text/html", URL)
    assert page == read("<title>한글</title><a href='/x'>y</a>") and page.links
    monkeypatch.setattr(webpage, "READ_SECONDS", 0.01)
    with pytest.raises(ModuleError):
        await webpage.read_apart(b"<p>", "text/html", URL)


def test_addresses_for_mail_are_found_in_the_text_too() -> None:
    from osint_os.core.webpage import read_page
    html = ("<p>외주 문의: kim.studio@mail.example. 또는 <a href='mailto:kim@b.example'>메일</a>. "
            "@kim, a@b, x@@y.z</p>")
    page = read_page(html.encode(), "text/html; charset=utf-8", "https://a.example/")
    assert page.emails == ["kim@b.example", "kim.studio@mail.example"]
    began = time.monotonic()
    read_page(("<p>" + "a." * 200_000 + "a@" * 50_000 + "</p>").encode(), "text/html", "https://a.example/")
    assert time.monotonic() - began < 5
