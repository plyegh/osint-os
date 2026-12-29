"""Reading a page: text, links and whether the site lets us in."""
from __future__ import annotations

import time

import pytest

from osint_os.core import webpage
from osint_os.core.module import ModuleError
from osint_os.core.webpage import MAX_LINKS, WebPage, _only_frame, access, read_page, view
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


def owner(html: str, url: str = "https://shop.example/") -> tuple[list[str], list[str]]:
    p = read_page(html.encode(), "text/html; charset=utf-8", url)
    return p.contacts, p.businesses


def test_only_the_contacts_of_the_page_itself_count() -> None:
    one = "<p>문의: help@shop.example</p>"
    assert owner(one)[0] == ["help@shop.example"]
    assert owner("<h1>x</h1><footer><a href='mailto:Help@Shop.example?subject=a'>mail</a></footer>")[0] == [
        "help@shop.example"]
    assert owner("<p>" + " ".join(f"a{i}@shop.example" for i in range(4)))[0] == []         # a list of people
    # what visitors wrote, by the element, by the heading, by the address of the page
    for theirs in ("<div class='comment-list'><div>x</div>me@x.example</div>",
                   "<h2>후기 (3)</h2><p>me@x.example</p>",
                   "<ul id=reviews><li>me@x.example<li>you@x.example</ul>", "<h3>Comments</h3>me@x.example"):
        page = read_page((one + theirs).encode(), "text/html; charset=utf-8", "https://shop.example/")
        assert page.contacts == ["help@shop.example"] and "me@x.example" in page.emails, theirs
    assert owner("<div class=comments><p>a</p></div>" + one)[0] == ["help@shop.example"]
    for url in ("https://x.example/board/5521", "https://forum.x.example/a", "https://cafe.naver.com/a/1",
                "https://x.example/bbs/board.php?bo_table=free", "https://x.example/company/staff",
                "https://web.archive.org/web/20251103100540/https://x.example/qna/3"):
        assert owner(one, url)[0] == [], url
    assert owner(one, "https://web.archive.org/web/20251103100540/https://x.example/contact")[0] != []
    assert owner("<title>교직원 소개</title>" + one)[0] == [] == owner("<h1>Our team</h1>" + one)[0]
    assert owner("<p>홍길동 기자 hong@news.example</p>" + one)[0] == ["help@shop.example"]


@pytest.mark.parametrize(("html", "want"), [
    ("<footer>사업자등록번호 124-81-00998</footer>", ["124-81-00998"]),
    ("<table><tr><th>사업자 번호<td>1248100998</table>", ["124-81-00998"]),
    ("<p>사업자등록번호 : 124 81 00998 [확인]", ["124-81-00998"]),
    ("<p>사업자등록번호 124-81-00997", []), ("<p>사업자등록번호 000-00-00000", []),
    ("<p>124-81-00998", []), ("<p>사업자 계좌번호 124-81-00998", []),
    ("<p>사업자 전화 124-81-00998", []),
    ("<p>사업자등록번호 124-81-009981", []), ("<h2>댓글</h2><p>사업자등록번호 124-81-00998", [])])
def test_business_numbers(html, want) -> None:
    assert owner(html)[1] == want


def test_finding_the_owner_s_contacts_is_fast() -> None:
    began = time.monotonic()
    owner("<div class=comments>" * 40_000 + "사업자 " * 60_000 + "a@b.example " * 20_000)
    owner("<p>" + "사업자" * 100_000 + "\n댓글" * 50_000)
    assert time.monotonic() - began < 8


VISITOR_PLACES = (
    "<section id='bo_vc'>{}</section>", "<div class='cmt_list'>{}</div>",
    "<div class='view_cmt'>{}</div>", "<div class='postComments'>{}</div>",
    "<div class='u_cbox_area'>{}</div>", "<ul class='reple_list'>{}</ul>",
    "<p class='comment'>{}</p>", "<shreddit-comment>{}</shreddit-comment>",
    "<h2>2 thoughts on “Post”</h2>{}", "<h2>One thought on Post</h2>{}")


@pytest.mark.parametrize("place", VISITOR_PLACES)
def test_more_places_where_visitors_write(place) -> None:
    html = "<p>shop@a.example</p>" + place.format("me@b.example")
    assert read_page(html.encode(), "text/html", "https://a.example/x").contacts == ["shop@a.example"]


def test_what_only_looks_like_comments() -> None:
    html = ("<h1>My thoughts on tea</h1><div class='replenish'>a@a.example</div><p class='comment'>x"
            "<p>b@a.example<div>c@a.example</div>")
    assert read_page(html.encode(), "text/html", "https://a.example/x").contacts == [
        "a@a.example", "b@a.example", "c@a.example"]


def test_links_on_a_copy_of_the_archive() -> None:
    url = "https://web.archive.org/web/20160101000000/https://a.example/shop/"
    html = (b"<div id=wm-ipp><a href='https://archive.org/donate'>D</a><a href='/web/2016*/x'>all</a></div>"
            b"<base href='/en/'><a href=about>1</a><a href='/web/20160101000000/https://b.example/z'>2</a>"
            b"<a href='mailto:x@a.example'>m</a>")
    page = read_page(html, "text/html", url)
    assert list(page.links) == ["https://a.example/en/about", "https://b.example/z"]
    got = view({"page": page, "url": url, "status": 200, "access": "ok", "rendered": False, "evidence": "",
                "type": "text/html"})
    assert [x["url"] for x in got["links"]["same_site"]] == ["https://a.example/en/about"]
    assert "https://web.archive.org/web/20160101000000/" in got["links_note"]
    frame = b"<iframe src='/web/20160101000000if_/https://a.example/in'></iframe>"
    shell = read_page(frame, "text/html", url)
    assert _only_frame(shell, url) == "https://web.archive.org/web/20160101000000/https://a.example/in"


def test_srcset_takes_no_time() -> None:
    import time
    began = time.monotonic()
    for part in ("a" * 2_000_000, "a," * 500_000, "a 1" * 300_000, "1x," * 300_000, "a 1x, " * 200_000,
                 "data:image/png;base64," + "A" * 2_000_000 + " 1x"):
        read_page(f'<p>x<img src=/a.jpg srcset="{part}">'.encode(), "text/html", "https://a.example/")
    assert time.monotonic() - began < 5


@pytest.mark.parametrize(("srcset", "want"), [
    ("/s.jpg 400w, /l.jpg 1600w", "l.jpg"), ("/s.jpg 1x,/l.jpg 2.5x", "l.jpg"),
    ("/s.jpg, /l.jpg 2x", "l.jpg"),
    ("data:image/gif;base64,R0lGOD 9000w, /l.jpg 100w", "l.jpg"), ("/a,b.jpg 1x , /l.jpg 2x", "l.jpg"),
    ("data:image/gif;base64,R0lGOD 1x", "src.jpg"), ("/l.jpg 2x, 3x", "l.jpg"), ("/x.jpg", "src.jpg")])
def test_the_largest_of_a_srcset(srcset: str, want: str) -> None:
    page = read_page(f'<img src=/src.jpg srcset="{srcset}">'.encode(), "text/html", "https://a.example/")
    assert [x.url for x in page.images] == [f"https://a.example/{want}"]
