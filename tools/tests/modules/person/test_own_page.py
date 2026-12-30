"""user name -> GitHub account -> github.io -> the profiles linked there, offline."""

from __future__ import annotations

import json
import time

import httpx
import pytest
from conftest import FakeContext, resp, run_module

from osint_os.config import load_config
from osint_os.core import net, ratelimit
from osint_os.core.egress import EgressPolicy
from osint_os.core.entities import Entity
from osint_os.core.module import EgressDenied, ModuleError
from osint_os.modules.person._profiles import github, pick, profile_of, read_html, read_text
from osint_os.modules.person._text import html_text, markdown_text
from osint_os.modules.person.github import GitHubProfile
from osint_os.modules.person.keybase import Keybase
from osint_os.modules.person.own_page import GitHubSite, PageLinksModule, _open

ME, SITE, ACC = Entity("username", "gildong"), "https://gildong.github.io/", "https://github.com/gildong"
HTML = {"content-type": "text/html; charset=utf-8"}
PAGE = """<!doctype html><html><head><title>Gildong's  blog</title>
<meta name="description" content="010-1234-5678">
<link rel="stylesheet" href="https://x.com/styles">
<link rel="me" href="https://infosec.exchange/@Gildong"></head>
<body>Born 1 May 1990, call 010-1234-5678, with my friend Chulsoo
<a href="https://github.com/Gildong">GitHub</a> <a href="https://github.com/theme-author">theme</a>
<a href="https://www.linkedin.com/in/gildong-hong-1a2b/">in</a> <a href="//instagram.com/gil.dong_">ig</a>
<a href="https://instagram.com/gil.dong_/?hl=ko">again</a> <a href="https://twitter.com/intent/tweet?url=x">share</a>
<a href="/post/1">post</a> <a href="/about/#me">about</a> <a href="/about">about</a>
<a href="tel:+821012345678">t</a>
<a href="mailto:Gildong@corp.co.kr?subject=hi">mail</a> <a href="mailto:?body=x">share</a>
<a href="javascript:alert(1)">x</a> <a href="http://[bad">x</a> <a rel="me" href="https://wa.me/821012345678">wa</a>
<script>var a = '<a href="https://x.com/in_a_script">'</script><!-- <a href="https://x.com/in_a_comment"> -->
</body></html>"""


def certainty(r, src: str, dst: str) -> str | None:
    [found] = [x for x in r.relations if (x.src, x.dst) == (src, dst)][-1:]
    return found.attrs.get("certainty")


async def site(page, about=None, entity=ME, module=GitHubSite, url=SITE, **kw):
    ctx = FakeContext(module, **kw)
    ctx.http.add(url, page)
    if about is not None:
        ctx.http.add(url + "about/", about)
    return ctx, await run_module(module, ctx, entity)


# ---------------------------------------------------------------- which link is a profile
@pytest.mark.parametrize(("url", "site", "name", "address"), [
    ("https://kr.linkedin.com/in/%ED%99%8D%EA%B8%B8%EB%8F%99/en?x=1", "LinkedIn", "홍길동",
     "https://linkedin.com/in/%ED%99%8D%EA%B8%B8%EB%8F%99"),
    ("http://www.github.com/Foo?tab=repositories", "GitHub", "foo", "https://github.com/foo"),
    ("https://mobile.twitter.com/Foo_", "X/Twitter", "foo_", "https://x.com/foo_"),
    ("https://facebook.com/profile.php?v=1&id=100012345678", "Facebook", "100012345678",
     "https://www.facebook.com/100012345678"),
    ("https://youtube.com/channel/UCaB/about", "YouTube", "channel/UCaB", "https://www.youtube.com/channel/UCaB"),
    ("https://velog.io/@foo", "velog", "foo", "https://velog.io/@foo/posts"),
    ("https://m.blog.naver.com/foo", "Naver Blog", "foo", "https://blog.naver.com/foo"),
    ("https://solved.ac/foo/", "solved.ac", "foo", "https://solved.ac/profile/foo"),
    ("https://foo.tistory.com", "Tistory", "foo", "https://foo.tistory.com/"),
])
def test_profile(url, site, name, address):
    p = profile_of(url)
    assert p and (p.site, p.name, p.url) == (site, name, address)
    assert profile_of(p.url) == p                       # the address of a profile is a profile


@pytest.mark.parametrize("url", [
    "https://github.com/foo/bar", "https://github.com/features", "https://github.com/", "https://gitlab.com/-/x",
    "https://www.linkedin.com/company/foo", "https://www.instagram.com/p/abc", "https://facebook.com/sharer.php?u=x",
    "https://facebook.com/profile.php?id=x", "https://x.com/foo/status/1", "https://twitter.com/username",
    "https://t.me/+821012345678", "https://t.me/share/url?url=x", "https://velog.io/@foo/an-article",
    "https://blog.naver.com/PostView.naver?blogId=foo", "https://youtube.com/watch?v=1", "https://www.tistory.com/",
    "https://foo.github.io/project/", "https://github.com.evil.org/foo", "https://github.com@evil.org/foo",
    "https://github.com/foo%0abar", "https://mastodon.social/@foo", "https://[bad", "", "x"])
def test_no_profile(url):
    assert profile_of(url) is None


def test_fediverse_only_with_rel_me():
    p = profile_of("https://infosec.exchange/@Foo", me=True)
    assert p and (p.site, p.name) == ("infosec.exchange", "foo")
    p = profile_of("https://m.cmx.im/@Foo", me=True)        # no mobile version of cmx.im
    assert p and (p.site, p.url) == ("m.cmx.im", "https://m.cmx.im/@Foo")


def test_lists_of_people_are_left_out():
    links = {f"https://x.com/friend{i}": "" for i in range(4)} | {"https://github.com/other": ""}
    assert pick(links, github("gil")) == ({}, 5)
    assert pick(links | {"https://x.com/gil": ""}, github("gil")) == ({"https://x.com/gil": ""}, 5)
    other = {"https://x.com/other_name": "rel=me"}
    assert pick(links | other, github("gil")) == (other, 5)
    assert len(pick({k: "" for k in list(links)[:3]}, None)[0]) == 3


def test_html_edges():
    p = read_html(b'<base href="https://other.org/x/"><a href="a">1</a><a href="b" href="c">2</a>'
                  b'<title>t</title><svg><title>icon</title></svg><a href="d\n">', "https://a.org/")
    assert list(p.links) == [f"https://other.org/x/{c}" for c in "abd"] and p.title == "t"
    p = read_html("<title>홍길동</title>".encode("cp949"), "https://a.org/", "text/html; charset=EUC-KR")
    assert p.title == "홍길동"
    assert read_html(b"\xff\xfe<a href=", "https://a.org/").links == {}
    many = read_html(b"".join(b'<a href="/%d">' % i for i in range(5001)), "https://a.org/")
    assert many.cut and len(many.links) == 5000
    for hostile in (b"<a ", b"<", b"<!--", b"<![", b"&#x"):
        assert read_html(hostile * 200_000, "https://a.org/").links == {}


def test_readme_links():
    p = read_text(b"[![x](http://mazassumnida.wtf/api?boj=foo)](https://solved.ac/foo/) "
                  b"**https://x.com/foo_**, "
                  b'<a href="https://velog.io/@foo">v</a> [m](mailto:foo@corp.co.kr)', "https://github.com/foo")
    assert list(pick(p.links, None)[0]) == ["https://solved.ac/profile/foo", "https://x.com/foo_",
                                            "https://velog.io/@foo/posts"]
    assert p.emails == ["foo@corp.co.kr"]


# ---------------------------------------------------------------- person.github_site
async def test_site_with_a_link_back():
    about = '<html><a href="https://velog.io/@gil">velog</a><a href="mailto:gildong@corp.co.kr">'
    ctx, r = await site(resp(PAGE, headers=HTML), resp(about, headers=HTML))
    assert [c[1] for c in ctx.http.calls] == [SITE, SITE + "about/"] and len(r.evidence) == 2
    assert r.values("account") == {ACC, "https://infosec.exchange/@Gildong", "https://www.instagram.com/gil.dong_/",
                                   "https://linkedin.com/in/gildong-hong-1a2b", "https://velog.io/@gil/posts"}
    assert r.values("url") == {SITE} and r.values("email") == {"gildong@corp.co.kr"}
    assert r.values("username") == {"gildong", "gil.dong_", "gil"}
    page = r.get("url", SITE)
    assert page.attrs["title"] == "Gildong's blog" and page.attrs["other_profiles"] == 1        # the theme
    assert ("username:gildong", f"account:{ACC}") in r.rels("has_account")
    assert certainty(r, f"account:{ACC}", f"url:{SITE}") == "both_ways"
    assert certainty(r, f"url:{SITE}", "account:https://www.instagram.com/gil.dong_/") == "one_way"
    assert r.get("account", "https://velog.io/@gil/posts").attrs["evidence"] == r.evidence[1].sha256
    said = json.dumps([x.to_dict() for x in (*r.entities, *r.relations)], ensure_ascii=False)
    assert not any(x in said for x in ("1234", "1990", "Chulsoo", "theme-author", "in_a_", "javascript"))


async def test_site_without_a_link_back():
    _ctx, r = await site(resp('<html><a href="https://x.com/gildong">x</a>', headers=HTML))
    assert certainty(r, f"account:{ACC}", f"url:{SITE}") == "one_way" and not r.logs


async def test_site_absent_empty_scripted_or_broken():
    _ctx, r = await site(resp("no", status=404))
    assert not r.entities and [x.code for x in r.logs] == ["no_result"]
    _ctx, r = await site(resp("<html><p>hello", headers=HTML))
    assert r.values("url") == {SITE} and [x.code for x in r.logs] == ["no_result"]
    _ctx, r = await site(resp("<html><div id=root></div><script src=a.js></script>", headers=HTML))
    assert [(x.level, x.code) for x in r.logs] == [("warning", "partial")]
    _ctx, r = await site(resp("<html>" + " " * 1_000_001, headers=HTML))
    assert "partial" in [x.code for x in r.logs]
    for answer, code in ((resp("", headers=HTML), "bad_input"), (resp("%PDF"), "bad_input"),
                         (resp("no", status=403), "blocked"), (resp("no", status=429), "rate_limited")):
        with pytest.raises(ModuleError) as err:
            await site(answer)
        assert err.value.code == code


async def test_about_page_that_fails_keeps_the_rest():
    for about in (ModuleError("no answer", code="timeout"), resp("x", final_url="https://elsewhere.org/")):
        _ctx, r = await site(resp(PAGE, headers=HTML), about)
        assert "https://linkedin.com/in/gildong-hong-1a2b" in r.values("account") and len(r.evidence) == 1
    assert not r.logs


async def test_redirect_inside_the_page():
    ctx = FakeContext(GitHubSite)
    ctx.http.add(SITE, resp('<html><meta http-equiv=Refresh content="0; url=/ko/">', headers=HTML))
    ctx.http.add(SITE + "ko/", resp('<html><meta http-equiv=refresh content="0;URL=\'https://gil.dong.kr/\'">',
                                    headers=HTML))
    r = await run_module(GitHubSite, ctx, ME)
    assert r.values("url") == {SITE, "https://gil.dong.kr/"}


async def test_a_name_that_is_a_word_of_the_site():
    _ctx, r = await site(resp("<html>", headers=HTML), entity=Entity("username", "example"),
                         url="https://example.github.io/")
    assert "https://github.com/example" in r.values("account")


# ---------------------------------------------------------------- a domain of its own, with the real client
class Stream(httpx.AsyncByteStream):
    async def __aiter__(self):
        yield b""


class Peer:
    def get_extra_info(self, name):
        return ("93.184.215.14", 443)


@pytest.mark.parametrize(("answers", "found"), [
    ({"https": "https://www.gildong.kr/"}, "https://www.gildong.kr/"),
    ({"https": "http://gildong.kr/", "http": "http://gildong.kr/"}, "http://gildong.kr/"),
    ({"https": "https://127.0.0.1/"}, None),
    ({"https": "http://gildong.kr/", "http": "http://localhost/"}, None)])
async def test_custom_domain(answers, found, monkeypatch, tmp_path):
    """The real client refuses the redirect; its words must go on naming the host (core/egress.py)."""
    asked = []

    def answer(req: httpx.Request) -> httpx.Response:
        asked.append(str(req.url))
        return httpx.Response(301, headers={"location": answers[req.url.scheme]}, stream=Stream(),
                              extensions={"network_stream": Peer()})

    async def nothing(*a):
        return None

    monkeypatch.setattr(EgressPolicy, "check_resolved", nothing)
    monkeypatch.setattr(ratelimit.HostRateLimiter, "acquire", nothing)
    shared = net.SharedNet(load_config([]), transport=httpx.MockTransport(answer))
    ctx = FakeContext(GitHubSite)
    ctx.http = net.PolicyHttpClient(shared, EgressPolicy.for_module(GitHubSite, ME), 1.0)
    try:
        if found is None:
            with pytest.raises(EgressDenied, match="SSRF"):
                await _open(ctx, SITE)
            return
        r = await run_module(GitHubSite, ctx, ME)
    finally:
        await shared.aclose()
    assert all("gildong.github.io" in u for u in asked) and len(asked) == len(answers)
    assert r.get("url", found).attrs == {"redirected_from": SITE, "named_by_account": ACC}
    assert certainty(r, f"account:{ACC}", f"url:{found}") == "one_way"
    assert [(x.code, x.about) for x in r.logs] == [("partial", ("mentions", "links_to"))]


# ---------------------------------------------------------------- person.page_links
async def test_page_links_sees_the_link_back():
    url = "https://gildong.kr/"
    page = Entity("url", url, attrs={"named_by_account": ACC})
    _ctx, r = await site(resp(PAGE, headers=HTML), resp("", status=404), page, PageLinksModule, url,
                         target_host="gildong.kr")
    assert certainty(r, f"account:{ACC}", f"url:{url}") == "both_ways"
    assert certainty(r, f"url:{url}", f"account:{ACC}") == "both_ways"
    dom = Entity("domain", "gildong.kr")
    _ctx, r = await site(resp(PAGE, headers=HTML), resp("", status=404), dom, PageLinksModule, url,
                         target_host="gildong.kr")
    assert (dom.id, f"url:{url}") in r.rels("links_to")
    assert {ACC, "https://github.com/theme-author"} <= r.values("account")      # nobody said whose page it is


async def test_page_links_goes_to_no_platform():
    for url in ("https://www.linkedin.com/in/foo", "https://linktr.ee/foo", "https://github.com/a/b"):
        ctx = FakeContext(PageLinksModule, target_host=httpx.URL(url).host)
        r = await run_module(PageLinksModule, ctx, Entity("url", url))
        assert not ctx.http.calls and not r.entities and [x.code for x in r.logs] == ["other_site"]


# ---------------------------------------------------------------- person.github
USER = {"login": "gildong", "type": "User", "name": "Hong Gildong", "blog": "gildong.github.io",
        "twitter_username": "gil_dong"}
API = "https://api.github.com/users/gildong"
README = "https://api.github.com/repos/gildong/gildong/readme"


async def profile(social, readme, user=USER, repos=None, **kw):
    ctx = FakeContext(GitHubProfile)
    ctx.http.add(API, resp(user, **kw))
    ctx.http.add(API + "/social_accounts", social)
    ctx.http.add(API + "/repos", repos or resp([]), params={"sort": "pushed", "per_page": "100"})
    ctx.http.add(README, readme)
    return ctx, await run_module(GitHubProfile, ctx, ME)


async def test_github_social_accounts_and_readme():
    social = [{"provider": "twitter", "url": "https://twitter.com/gil_dong"},
              {"provider": "linkedin", "url": "https://www.linkedin.com/in/gildong-hong"},
              {"provider": "mastodon", "url": "https://mastodon.social/@Gildong"},
              {"provider": "generic", "url": "https://gildong.kr"},
              {"provider": "generic", "url": "javascript:1"},
              {"provider": "generic", "url": "https://wa.me/821012345678"}, "junk", {"provider": "x"},
              {"provider": "generic", "url": "https://[bad"}]
    readme = "[site](https://gildong.github.io) https://solved.ac/gildong https://python.org "
    readme += "https://github.com/friend"
    ctx, r = await profile(resp(social), resp(readme))
    assert len(ctx.http.calls) == 4 and len(r.evidence) == 4 and not r.logs
    assert r.values("account") == {
        ACC, "https://x.com/gil_dong", "https://linkedin.com/in/gildong-hong", "https://mastodon.social/@Gildong",
        "https://solved.ac/profile/gildong"}
    assert r.values("url") == {SITE, "https://gildong.kr/"}
    assert r.get("url", "https://gildong.kr/").attrs["named_by_account"] == ACC
    assert certainty(r, f"account:{ACC}", "url:https://gildong.kr/") == "one_way"
    # said by person.github_site, whichever of the two ends last
    assert all("certainty" not in x.attrs for x in r.relations if x.dst == f"url:{SITE}")


async def test_github_extras_that_fail_keep_the_profile():
    for social, readme, calls in ((resp("no", status=500), resp("", status=404), 4),
                                  (resp({"a": 1}), resp(""), 4),
                                  (resp([]), ModuleError("no answer", code="timeout"), 4),
                                  (resp("no", status=429), resp(""), 2)):
        ctx, r = await profile(social, readme)
        assert ACC in r.values("account") and len(ctx.http.calls) == calls
        assert [(x.code, x.about) for x in r.logs] == [
            ("partial", ("mentions", "links_to", "repos", "languages", "readme"))]
    ctx, r = await profile(resp([]), resp(""), headers={"X-RateLimit-Remaining": "1"})
    assert len(ctx.http.calls) == 1 and [x.code for x in r.logs] == ["partial"]


async def test_github_readme_of_an_organization_or_of_somebody_else():
    ctx, r = await profile(resp([]), resp(""), user={**USER, "type": "Organization"})
    assert len(ctx.http.calls) == 3 and not r.logs
    moved = resp("https://x.com/new_owner", final_url="https://api.github.com/repositories/1/readme")
    _ctx, r = await profile(resp([]), moved)
    assert "https://x.com/new_owner" not in r.values("account") and len(r.evidence) == 3


# ---------------------------------------------------------------- repositories and README text
def repo(name, **kw):
    return {"name": name, "fork": False, "stargazers_count": 1, "pushed_at": "2026-05-01T10:00:00Z", **kw}


async def test_github_repositories():
    repos = [repo("a-fork", fork=True, homepage="https://upstream.org", language="C"),
             repo("tool", description="A " + "x" * 300, homepage="gildong.kr/tool", language="Python",
                  stargazers_count=7),
             repo("site", homepage="https://velog.io/@gil", language="Python"),
             repo("go", language="Go", homepage=""),
             repo("bad", homepage="javascript:alert(1)", stargazers_count="9", pushed_at="soon",
                  description=["x"]),
             repo("long", homepage="https://e.org/" + "x" * 3000, description="\ud800 half"),
             repo("same", homepage="gildong.kr/tool"), repo("hidden", private=True),
             "junk", {}, {"name": None}]
    ctx, r = await profile(resp([]), resp("", status=404), repos=resp(repos))
    got = r.get("account", ACC).attrs
    assert [x["name"] for x in got["repos"]] == ["tool", "site", "go", "bad", "long", "same", "a-fork"]
    assert got["repos"][0] == {"name": "tool", "description": "A " + "x" * 197 + "…",
                               "homepage": "gildong.kr/tool", "language": "Python",
                               "stars": 7, "pushed": "2026-05-01T10:00:00Z"}
    assert got["repos"][3] == {"name": "bad", "homepage": "javascript:alert(1)"}
    assert got["repos"][4]["description"] == "? half" and "homepage" not in got["repos"][4]
    assert got["repos"][-1]["fork"] is True and got["languages"] == ["Python", "Go"]
    assert r.values("url") == {SITE, "https://gildong.kr/tool"}
    assert "https://velog.io/@gil/posts" in r.values("account")
    [lead] = [x for x in r.relations if x.dst == "url:https://gildong.kr/tool"]
    assert lead.attrs == {"via": "github-repo", "certainty": "one_way", "repo": "tool"} and not r.logs
    assert ctx.http.calls[2][1] == API + "/repos?per_page=100&sort=pushed"


async def test_github_repository_limits():
    many = [repo(f"r{i}", language=f"L{i}", homepage=f"https://h{i}.org/") for i in range(100)]
    _ctx, r = await profile(resp([]), resp(""), repos=resp(many), user={**USER, "public_repos": 250})
    got = r.get("account", ACC).attrs
    assert len(got["repos"]) == 15 and len(got["languages"]) == 5 and len(r.values("url")) == 16
    assert [x.code for x in r.logs] == ["partial"] and "of 250" in r.logs[0].message


async def test_github_limit_in_the_middle_keeps_what_was_read():
    social = resp([{"url": "https://gildong.kr"}])
    full = resp({}, status=403, headers={"X-RateLimit-Remaining": "0"})
    ctx, r = await profile(social, resp("text"), repos=full)
    assert len(ctx.http.calls) == 3 and "https://gildong.kr/" in r.values("url")
    [said] = r.logs
    assert said.code == "partial" and "the repositories, the README" in said.message
    assert "rate limited" in said.message
    for broken in (resp({"a": 1}), resp("no", status=500), resp("<html>")):
        _ctx, r = await profile(social, resp("text"), repos=broken)
        assert r.get("account", ACC).attrs["readme"] == "text" and [x.code for x in r.logs] == ["partial"]


async def test_github_readme_text():
    readme = ('<h1 align="center">Hi &amp; hello</h1>\n<!-- secret --><script>x()</script>\n## About\n\n\n\n'
              "[![Python](https://img.shields.io/x)](https://python.org) I **build** "
              "[tools](https://t.org/a) "
              '<https://auto.org/b>\n<img src="x" alt="cat">\n')
    _ctx, r = await profile(resp([]), resp(readme + "z" * 5000))
    text = r.get("account", ACC).attrs["readme"]
    assert text.startswith("Hi & hello\n\nAbout\n\nPython (https://python.org) I build "
                           "tools (https://t.org/a) https://auto.org/b\ncat\nzzz")
    assert len(text) == 1500 and text.endswith("…")


@pytest.mark.parametrize("hostile", [
    "<a ", "<", "<!--", "<![", "&#x", "[", "[a](", "![", "[[a](b)](", "**", "# ", "<x@", "<https://",
    " ", "\n",
    "<p>", "\r"])
def test_hostile_markup_is_quick(hostile):
    start = time.monotonic()
    assert len(markdown_text(hostile.encode() * 100_000, 1500)) <= 1500
    assert len(html_text(hostile * 100_000, 300)[0]) <= 300
    assert time.monotonic() - start < 2


# ---------------------------------------------------------------- person.keybase
KB = "https://keybase.io/_/api/1.0/user/lookup.json"


async def keybase(answer, name="gildong"):
    ctx = FakeContext(Keybase)
    ctx.http.add(KB, answer, params={"usernames": name})
    return await run_module(Keybase, ctx, Entity("username", name))


async def test_keybase():
    groups = {"github": [{"proof_type": "github", "nametag": "gildong", "state": 1,
                          "service_url": "https://github.com/gildong", "proof_url": "https://gist.github.com/x"}],
              "twitter": [{"proof_type": "twitter", "nametag": "old", "state": 100,
                           "service_url": "https://twitter.com/old"}],
              "hackernews": [{"proof_type": "hackernews", "nametag": "gil",
                              "service_url": "https://news.ycombinator.com/user?id=gil"}, "junk"],
              "gildong.kr": [{"proof_type": "dns", "nametag": "gildong.kr", "state": 1}], "bad": 3}
    r = await keybase(resp({"them": [{"basics": {"username": "Gildong"}, "profile": {"full_name": "Hong"},
                                      "proofs_summary": {"by_presentation_group": groups}}]}))
    src = "account:https://keybase.io/gildong"
    assert certainty(r, src, f"account:{ACC}") == certainty(r, src, "domain:gildong.kr") == "both_ways"
    assert certainty(r, src, "account:https://x.com/old") == "one_way"
    assert "https://news.ycombinator.com/user?id=gil" in r.values("account")


async def test_keybase_absent_or_strange():
    for them in ([None], []):
        r = await keybase(resp({"them": them}))
        assert not r.entities and [x.code for x in r.logs] == ["no_result"]
    for body in ({}, {"them": 1}, {"them": [{"basics": {"username": "other"}}]}, {"them": ["x"]}, []):
        with pytest.raises(ModuleError):
            await keybase(resp(body))
