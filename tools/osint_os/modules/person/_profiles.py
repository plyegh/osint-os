"""Links that a person put on a page or profile of their own: which of them are profiles, and whose.

Offline. A link is only a statement of the page it stands on: "the owner of this page names that account"
(``certainty`` of the relation: ``one_way``). When the account names the page too, both sides say it:
``both_ways``. Pages also link to other people (friends, authors of the theme): see ``pick``.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import quote, unquote, urljoin, urlsplit

from ...core.entities import Entity, Finding, normalize
from ._accounts import account
from ._common import clip, mk, rel

SAME_SITE = 3           # so many accounts at one site can be one person's; more of them are a list of people
_NAME = r"([A-Za-z0-9][A-Za-z0-9._-]{0,63})"
_WORDS = r"([\w.-]{1,100})"             # also Korean and other letters
_X, _META = r"/([A-Za-z0-9_]{1,15})", r"([A-Za-z0-9._]{1,30})"
_LINKEDIN = ("LinkedIn", rf"/in/{_WORDS}(?:/[a-z]{{2}}(?:[_-][A-Za-z]{{2}})?)?", "https://linkedin.com/in/{}")
#: host (without www. or m.) -> (site, pattern of the path with the user name, address of the profile). The
#: addresses are those of person.github, person.bluesky and maigret, so that one profile is one entity.
_SITES: dict[str, tuple[str, str, str]] = {
    "github.com": ("GitHub", r"/([A-Za-z0-9][A-Za-z0-9-]{0,38})", "https://github.com/{}"),
    "gitlab.com": ("GitLab", f"/{_NAME}", "https://gitlab.com/{}"),
    "codeberg.org": ("Codeberg", f"/{_NAME}", "https://codeberg.org/{}"),
    "linkedin.com": _LINKEDIN,
    "instagram.com": ("Instagram", f"/{_META}", "https://www.instagram.com/{}/"),
    "threads.net": ("Threads", f"/@{_META}", "https://www.threads.com/@{}"),
    "threads.com": ("Threads", f"/@{_META}", "https://www.threads.com/@{}"),
    "facebook.com": ("Facebook", r"/([A-Za-z0-9.]{5,50})", "https://www.facebook.com/{}"),
    "x.com": ("X/Twitter", _X, "https://x.com/{}"),
    "twitter.com": ("X/Twitter", _X, "https://x.com/{}"),
    "youtube.com": ("YouTube", r"/((?:@|c/|user/|channel/)[\w.-]{1,100})(?:/(?:about|featured|videos))?",
                    "https://www.youtube.com/{}"),
    "tiktok.com": ("TikTok", r"/@([A-Za-z0-9._]{2,24})", "https://www.tiktok.com/@{}"),
    "twitch.tv": ("Twitch", r"/([A-Za-z0-9_]{4,25})", "https://www.twitch.tv/{}"),
    "bsky.app": ("Bluesky", r"/profile/([A-Za-z0-9.-]{3,253})", "https://bsky.app/profile/{}"),
    "medium.com": ("Medium", r"/@([A-Za-z0-9._-]{1,60})", "https://medium.com/@{}"),
    "dev.to": ("DEV Community", r"/([A-Za-z0-9_]{1,30})", "https://dev.to/{}"),
    "stackoverflow.com": ("Stack Overflow", r"/users/(\d{1,10})(?:/[^/]{1,80})?",
                          "https://stackoverflow.com/users/{}"),
    "reddit.com": ("Reddit", r"/(?:u|user)/([A-Za-z0-9_-]{3,20})", "https://www.reddit.com/user/{}"),
    "t.me": ("Telegram", r"/([A-Za-z][A-Za-z0-9_]{3,31})", "https://t.me/{}"),
    "keybase.io": ("Keybase", r"/([A-Za-z0-9_]{2,16})", "https://keybase.io/{}"),
    "kaggle.com": ("Kaggle", f"/{_NAME}", "https://www.kaggle.com/{}"),
    "huggingface.co": ("Hugging Face", f"/{_NAME}", "https://huggingface.co/{}"),
    "hub.docker.com": ("Docker Hub", f"/u/{_NAME}", "https://hub.docker.com/u/{}/"),
    "npmjs.com": ("npm", r"/~([A-Za-z0-9._-]{1,64})", "https://www.npmjs.com/~{}"),
    "pypi.org": ("PyPI", f"/user/{_NAME}", "https://pypi.org/user/{}"),
    "orcid.org": ("ORCID", r"/(\d{4}-\d{4}-\d{4}-\d{3}[\dX])", "https://orcid.org/{}"),
    "tryhackme.com": ("TryHackMe", f"/p/{_NAME}", "https://tryhackme.com/p/{}"),
    "app.hackthebox.com": ("Hack The Box", r"/(?:users|profile)/(\d{1,10})",
                           "https://app.hackthebox.com/users/{}"),
    "hackerone.com": ("HackerOne", f"/{_NAME}", "https://hackerone.com/{}"),
    "linktr.ee": ("Linktree", f"/{_NAME}", "https://linktr.ee/{}"),
    "velog.io": ("velog", f"/@{_NAME}(?:/(?:posts|series|about))?", "https://velog.io/@{}/posts"),
    "blog.naver.com": ("Naver Blog", r"/([A-Za-z0-9_-]{2,30})", "https://blog.naver.com/{}"),
    "brunch.co.kr": ("brunch", f"/@{_NAME}", "https://brunch.co.kr/@{}"),
    "solved.ac": ("solved.ac", r"/(?:(?:en/|ko/)?profile/)?([A-Za-z0-9_]{3,20})", "https://solved.ac/profile/{}"),
    "acmicpc.net": ("BOJ", r"/user/([A-Za-z0-9_]{3,20})", "https://www.acmicpc.net/user/{}"),
    "dreamhack.io": ("Dreamhack", r"/users/(\d{1,10})(?:/[a-z]+)?", "https://dreamhack.io/users/{}"),
}
_COMPILED = {host: (site, re.compile(path + "/?"), url) for host, (site, path, url) in _SITES.items()}
#: sites of a person's own below the name of a platform: pages that can be read, not profiles
_HOSTED = {"tistory.com": "Tistory", "github.io": "GitHub Pages", "gitlab.io": "GitLab Pages",
           "notion.site": "Notion", "substack.com": "Substack", "tumblr.com": "Tumblr"}
_NOT_A_HOST = frozenset("www api assets help notice on open support".split())
#: numbers and names that are no user name to look for elsewhere
_NO_USERNAME = frozenset(("LinkedIn", "YouTube", "Facebook", "Stack Overflow", "ORCID", "Hack The Box",
                          "Dreamhack"))
#: first parts of a path that are pages of the site itself, and the examples of page templates
_NOT_A_NAME = frozenset((
    "about account accounts addlist api apps arena articles benchmarks blog bookmarks business careers "
    "chat class code codespaces collections communities company competitions compose contact contest "
    "contribute dashboard datasets developer developers dialog directory discord discover discussions "
    "docs downloads enter enterprise events example explore faq features feed feeds gaming groups "
    "hacktivity hashtag help home i inbox install intent invoice issues jobs join joinchat kernels "
    "leaderboard learn legal lists login logout marketplace me messages models new news notifications "
    "oauth opportunities organizations orgs p pages papers people plugins pod podcasts policies popular "
    "press pricing privacy problems profile projects proxy public pulls ranking rankings readme reel "
    "reels register reports resources search security series settings share sharer shop signin signup "
    "site snippets socks solutions spaces sponsors stars stories support tag tags tasks team teams terms "
    "topics tos tr trending turbo tv user username users videos wallet watch watching your-username "
    "your_username yourname yourusername "
).split())
#: addresses with a telephone number in them, which this program does not collect
_PHONES = (".wa.me", ".whatsapp.com", ".t.me", ".line.me")


@dataclass(frozen=True, slots=True)
class Profile:
    site: str
    name: str
    url: str
    hosted: bool = False    # a site of their own at a platform (name.github.io): a page, no account

    @property
    def key(self) -> tuple[str, str]:
        return self.site, self.name.lower()


def github(name: str) -> Profile:
    return Profile("GitHub", name, f"https://github.com/{name}")


def _host(url: str) -> str:
    try:
        return re.sub(r"^(?:www|m|mobile)\.", "", (urlsplit(url).hostname or "").lower())
    except ValueError:          # https://[x.example/a
        return ""


def on_platform(url: str) -> bool:
    """A page at one of the sites above, not on a server of its owner."""
    host = _host(url)
    return host in _SITES or host.endswith((".linkedin.com", ".facebook.com"))


def profile_of(url: str, me: bool = False) -> Profile | None:
    """The account whose profile page this address is. ``me``: the owner of the page says that it is
    theirs, then ``/@name`` counts at every host (Mastodon and other servers of the fediverse)."""
    try:
        u, host = urlsplit(url), _host(url)
    except ValueError:
        return None
    path = unquote(u.path)
    known = _COMPILED.get(host) or (_COMPILED["linkedin.com"] if host.endswith(".linkedin.com") else None)
    if known:
        site, pattern, address = known
        m = pattern.fullmatch(path)
        name = m[1] if m else ""
        if site == "Facebook" and path == "/profile.php":       # accounts without a name
            i = re.search(r"(?:^|&)id=(\d{5,20})(?:&|$)", u.query)
            name = i[1] if i else ""
        if not name or name.lower() in _NOT_A_NAME or name.lower().endswith((".php", ".html")):
            return None
        if site not in _NO_USERNAME:
            name = name.lower()         # upper and lower case are the same there
        return Profile(site, name.lstrip("@"), address.format(quote(name, safe="@/")))
    name, _, parent = host.partition(".")
    if parent in _HOSTED:
        ok = name not in _NOT_A_HOST and path in ("", "/")
        return Profile(_HOSTED[parent], name, f"https://{host}/", hosted=True) if ok else None
    if me and (m := re.fullmatch(r"/@([A-Za-z0-9_]+(?:[.-]+[A-Za-z0-9_]+)*)/?", path[:100])):
        host = (u.hostname or "").lower()       # m.example.org is a server of its own, no mobile version
        return Profile(host, m[1].lower(), f"https://{host}/@{m[1]}")
    return None


def linked(n: str, src: Entity, url: str, evidence: str, via: str, *, me: bool = False,
           certainty: str = "one_way", by: str = "", **attrs: object) -> Iterator[Finding]:
    """What the page or account ``src`` links to: an account with its user name, or another page. ``by``: the
    account whose owner made the link; person.page_links looks whether the page names it too.
    ``<name>.github.io`` gets no certainty here: person.github_site reads it and knows."""
    who = profile_of(url, me)
    if who is None or who.hosted:
        page = mk("url", who.url if who else url, n, evidence=evidence, site=who.site if who else None,
                  named_by_account=by)
        if page and page.id != src.id and not f".{_host(page.value)}".endswith(_PHONES):
            yield page
            own = who is not None and who.site == "GitHub Pages" and by == github(who.name).url
            yield rel(src, page, "links_to", n, via=via, certainty=None if own else certainty, **attrs)
        return
    acc = account(n, who.url, who.site, who.name, evidence=evidence, claimed_by=src.value)
    if acc is None or acc.id == src.id:
        return
    yield acc
    yield rel(src, acc, "mentions", n, via=via, certainty=certainty, **attrs)
    if who.site not in _NO_USERNAME and (user := mk("username", who.name, n)):
        yield user
        yield rel(user, acc, "has_account", n, site=who.site)


def pick(links: Mapping[str, str], known: Profile | None) -> tuple[dict[str, str], int]:
    """The links that are the owner's as far as one can tell (address -> mark), and how many profiles were
    left out: more than ``SAME_SITE`` accounts at one site are a list of friends or a team, and beside a
    ``known`` account another one at the same site is somebody else's (the author of the theme).
    ``rel="me"`` always counts."""
    out: dict[str, str] = {}
    sites: dict[str, dict[str, Profile]] = {}
    for url, mark in links.items():
        who = profile_of(url, bool(mark))
        if who is None:
            if mark:
                out[url] = mark
        elif mark:
            out[who.url] = mark
        elif known is None or who.key != known.key:
            sites.setdefault(who.site, {})[who.url] = who
    left = 0
    for site, group in sites.items():
        if known is not None and known.site == site:
            keep = []
        elif len(group) > SAME_SITE:
            keep = [w for w in group.values() if known is not None and w.name.lower() == known.name]
        else:
            keep = list(group.values())
        for w in keep:
            out.setdefault(w.url, "")
        left += sum(u not in out for u in group)
    if known is not None:
        out.pop(known.url, None)
    return out, left


# ---------------------------------------------------------------- reading a page
@dataclass(slots=True)
class PageLinks:
    title: str = ""
    links: dict[str, str] = field(default_factory=dict)     # address -> "rel=me", "redirect" or ""
    emails: list[str] = field(default_factory=list)
    cut: bool = False
    scripted: bool = False      # no link at all, but scripts: the page is put together in the browser

    def names(self, who: Profile) -> bool:
        """The page has a link to this account."""
        found = (profile_of(url, bool(mark)) for url, mark in self.links.items())
        return any(p is not None and p.key == who.key for p in found)


_REFRESH = re.compile(r"[\s\d.]*[;,]\s*url\s*=\s*[\"']?([^\"'>]+)", re.IGNORECASE)
_CHARSET = re.compile(rb"charset\s*=\s*[\"']?([\w-]+)", re.IGNORECASE)


class _Html(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hrefs: dict[str, str] = {}
        self.base = self.title = ""
        self.cut = self.scripts = False
        self._title: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: v or "" for k, v in reversed(attrs)}        # of two with one name the first counts
        if tag in ("a", "area", "link") and a.get("href"):
            me = "me" in a.get("rel", "").lower().split()
            if tag != "link" or me:             # other <link>s are style sheets, icons and feeds
                self._add(a["href"], "rel=me" if me else "")
        elif tag == "base" and not self.base:
            self.base = a.get("href", "")[:2000]
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            if m := _REFRESH.match(a.get("content", "")[:3000]):
                self._add(m[1], "redirect")
        elif tag == "title" and not self.title:
            self._title = []
        elif tag == "script":
            self.scripts = True

    def _add(self, href: str, mark: str) -> None:
        href = href.strip()
        if len(href) > 2000:
            return
        if len(self.hrefs) >= 5000 and href not in self.hrefs:
            self.cut = True
            return
        self.hrefs[href] = mark or self.hrefs.get(href, "")

    def handle_data(self, data: str) -> None:
        if self._title is not None and len(self._title) < 50:
            self._title.append(data[:300])

    def handle_endtag(self, tag: str) -> None:
        if tag == "title" and self._title is not None:
            self.title, self._title = clip(" ".join("".join(self._title).split()), 300), None


def _collect(out: PageLinks, hrefs: Mapping[str, str], base: str) -> None:
    for href, mark in hrefs.items():
        if href[:7].lower() == "mailto:":
            address = unquote(href[7:].partition("?")[0]).strip().lower()
            if re.fullmatch(r"[^@\s,;<>]+@[^@\s,;<>]+", address) and address not in out.emails \
                    and not re.search(r"[@.]example\.(?:com|org|net)$", address):
                out.emails.append(address)
            continue
        try:
            url = normalize("url", urljoin(base, href))
        except ValueError:          # also InvalidEntity: javascript:, tel: and broken addresses
            continue
        out.links[url] = mark or out.links.get(url, "")


def read_html(content: bytes, url: str, content_type: str = "") -> PageLinks:
    said = _CHARSET.search(content_type.encode() + b" " + content[:2048])
    korean = said is not None and said[1].lower() in (b"euc-kr", b"cp949", b"ks_c_5601-1987", b"ms949")
    p = _Html()
    try:
        p.feed(content.decode("cp949" if korean else "utf-8", errors="replace"))
        p.close()
    except (AssertionError, ValueError):    # malformed markup: what was read so far counts
        p.cut = True
    out = PageLinks(title=p.title, cut=p.cut, scripted=p.scripts and not p.hrefs)
    try:
        base = urljoin(url, p.base)
    except ValueError:
        base = url
    _collect(out, p.hrefs, base)
    return out


_TEXT_URL = re.compile(r"(?:https?://|mailto:)[^\s<>\"'`)\]}|\\]{4,2000}", re.IGNORECASE)


def read_text(content: bytes, url: str) -> PageLinks:
    """Markdown or plain text, such as the README of a profile."""
    out = PageLinks()
    text = content.decode("utf-8", errors="replace")
    found = (m.group().rstrip(".,;:!?*") for m in _TEXT_URL.finditer(text))
    _collect(out, dict.fromkeys(found, ""), url)
    return out
