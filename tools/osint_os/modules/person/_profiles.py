"""Links that a person put on a page of their own: which of them are profiles, and whose.

Offline. A link is only a statement of the page it stands on: "the owner of this page names that account".
The other direction (the account names the page too) is what makes it sure, see ``links_back``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import unquote, urljoin, urlsplit

from ...core.entities import InvalidEntity, normalize
from ._common import clip

MAX_LINKS = 60
_NAME = r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}"
_KO = r"[^/\s?#]{1,100}"
#: host (without www./m./mobile.) -> (site, pattern of the path; group 1 is the user name)
_SITES: dict[str, tuple[str, str]] = {
    "github.com": ("GitHub", rf"/({_NAME})"),
    "gitlab.com": ("GitLab", rf"/({_NAME})"),
    "codeberg.org": ("Codeberg", rf"/({_NAME})"),
    "linkedin.com": ("LinkedIn", rf"/(?:in|pub)/({_KO})(?:/[a-z]{{2}}(?:-[a-z]{{2}})?)?"),
    "instagram.com": ("Instagram", r"/([A-Za-z0-9._]{1,30})"),
    "threads.net": ("Threads", r"/@([A-Za-z0-9._]{1,30})"),
    "threads.com": ("Threads", r"/@([A-Za-z0-9._]{1,30})"),
    "facebook.com": ("Facebook", r"/([A-Za-z0-9.]{5,50})"),
    "x.com": ("X/Twitter", r"/([A-Za-z0-9_]{1,15})"),
    "twitter.com": ("X/Twitter", r"/([A-Za-z0-9_]{1,15})"),
    "youtube.com": ("YouTube", rf"/(?:@|c/|user/|channel/)({_KO})"),
    "tiktok.com": ("TikTok", r"/@([A-Za-z0-9._]{2,24})"),
    "bsky.app": ("Bluesky", r"/profile/([A-Za-z0-9.-]{3,253})"),
    "medium.com": ("Medium", r"/@([A-Za-z0-9._-]{1,60})"),
    "dev.to": ("DEV", rf"/({_NAME})"),
    "stackoverflow.com": ("Stack Overflow", r"/users/(\d{1,10}(?:/[^/\s?#]{1,80})?)"),
    "reddit.com": ("Reddit", r"/(?:u|user)/([A-Za-z0-9_-]{3,20})"),
    "t.me": ("Telegram", r"/([A-Za-z][A-Za-z0-9_]{4,31})"),
    "keybase.io": ("Keybase", r"/([A-Za-z0-9_]{2,16})"),
    "kaggle.com": ("Kaggle", rf"/({_NAME})"),
    "huggingface.co": ("Hugging Face", rf"/({_NAME})"),
    "hub.docker.com": ("Docker Hub", rf"/u/({_NAME})"),
    "npmjs.com": ("npm", r"/~([A-Za-z0-9._-]{1,64})"),
    "pypi.org": ("PyPI", rf"/user/({_NAME})"),
    "orcid.org": ("ORCID", r"/(\d{4}-\d{4}-\d{4}-\d{3}[\dX])"),
    "tryhackme.com": ("TryHackMe", rf"/p/({_NAME})"),
    "app.hackthebox.com": ("Hack The Box", r"/(?:users|profile)/(\d{1,10})"),
    "hackerone.com": ("HackerOne", rf"/({_NAME})"),
    "linktr.ee": ("Linktree", rf"/({_NAME})"),
    "velog.io": ("velog", rf"/@({_NAME})(?:/posts)?"),
    "blog.naver.com": ("Naver Blog", r"/([A-Za-z0-9_-]{2,30})"),
    "brunch.co.kr": ("brunch", rf"/@({_NAME})"),
    "solved.ac": ("solved.ac", rf"/(?:profile|en/profile)/({_NAME})"),
    "acmicpc.net": ("BOJ", rf"/user/({_NAME})"),
    "dreamhack.io": ("Dreamhack", r"/users/(\d{1,10})"),
}
_COMPILED = {host: (site, re.compile(path + r"/?")) for host, (site, path) in _SITES.items()}
_HOSTED = {"tistory.com": "Tistory", "github.io": "GitHub Pages", "gitlab.io": "GitLab Pages",
           "notion.site": "Notion", "substack.com": "Substack", "tumblr.com": "Tumblr"}
#: first parts of a path that are pages of the site itself, not a person
_NOT_A_NAME = frozenset(
    "about account accounts apps articles blog collections contact developers dialog discord docs explore "
    "events features feed groups hashtag help home i intent jobs join legal login marketplace me models new "
    "notifications orgs p pages plugins pricing privacy reel reels search security settings share sharer "
    "sharer.php signup sponsors stories tag tags terms topics tr trending tv watch".split())


def profile_of(url: str) -> tuple[str, str] | None:
    """(site, user name) when the address is the profile page of an account, else None."""
    try:
        u = urlsplit(url)
        host = (u.hostname or "").lower()
    except ValueError:
        return None
    host = re.sub(r"^(?:www|m|mobile|kr|en)\.", "", host)
    known = _COMPILED.get(host)
    if known is None and host.endswith(".linkedin.com"):
        known = _COMPILED["linkedin.com"]
    if known:
        m = known[1].fullmatch(unquote(u.path))
        if m and m.group(1).lower() not in _NOT_A_NAME:
            return known[0], m.group(1)
        return None
    name, _, parent = host.partition(".")
    if parent in _HOSTED and name != "www" and u.path in ("", "/"):
        return _HOSTED[parent], name
    return None


@dataclass(slots=True)
class PageLinks:
    title: str = ""
    description: str = ""
    links: dict[str, bool] = field(default_factory=dict)    # normalised URL -> marked rel="me"
    emails: list[str] = field(default_factory=list)
    cut: bool = False


class _Html(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hrefs: dict[str, bool] = {}
        self.base = ""
        self.meta: dict[str, str] = {}
        self._title: list[str] | None = None
        self.title = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: v or "" for k, v in attrs}
        if tag in ("a", "area", "link") and a.get("href") and len(self.hrefs) < 5000:
            me = "me" in a.get("rel", "").lower().split()
            if tag != "link" or me:             # other <link>s are style sheets, icons and feeds
                href = a["href"].strip()[:2000]
                self.hrefs[href] = self.hrefs.get(href, False) or me
        elif tag == "base" and not self.base:
            self.base = a.get("href", "")[:2000]
        elif tag == "meta" and (a.get("name") or a.get("property", "")).lower() in ("description", "og:description"):
            self.meta.setdefault("description", clip(" ".join(a.get("content", "").split()), 500))
        elif tag == "title" and not self.title:
            self._title = []

    def handle_data(self, data: str) -> None:
        if self._title is not None and sum(map(len, self._title)) < 2000:
            self._title.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "title" and self._title is not None:
            self.title, self._title = clip(" ".join("".join(self._title).split()), 300), None


def _collect(out: PageLinks, hrefs: dict[str, bool], base: str) -> None:
    for href, me in hrefs.items():
        if href.lower().startswith("mailto:"):
            address = unquote(href[7:].partition("?")[0]).strip()
            if address and address not in out.emails and len(out.emails) < 20:
                out.emails.append(address)
            continue
        try:
            full = urljoin(base, href)
            if not full.startswith(("http://", "https://")):
                continue
            url = normalize("url", full.partition("#")[0])
        except (InvalidEntity, ValueError):
            continue
        if len(out.links) >= 1000 and url not in out.links:
            out.cut = True
            return
        out.links[url] = out.links.get(url, False) or me


def read_html(content: bytes, url: str) -> PageLinks:
    p = _Html()
    try:
        p.feed(content.decode("utf-8", errors="replace"))
        p.close()
    except (AssertionError, ValueError, RecursionError):    # malformed markup: what was read so far counts
        pass
    out = PageLinks(title=p.title, description=p.meta.get("description", ""))
    try:
        base = urljoin(url, p.base) if p.base else url
    except ValueError:
        base = url
    _collect(out, p.hrefs, base)
    return out


_TEXT_URL = re.compile(r"https?://[^\s<>\"'`)\]}|\\]{4,2000}")


def read_text(content: bytes, url: str) -> PageLinks:
    """Markdown or plain text, such as the README of a profile."""
    text = content.decode("utf-8", errors="replace")
    out = PageLinks()
    _collect(out, {m.group().rstrip(".,;:!?*_"): False for m in _TEXT_URL.finditer(text[:500_000])}, url)
    return out


def links_back(links: PageLinks, site: str, name: str) -> bool:
    """The page names this account too: both sides say it, so they belong together."""
    want = (site, name.lower())
    return any((p := profile_of(u)) and (p[0], p[1].lower()) == want for u in links.links)
