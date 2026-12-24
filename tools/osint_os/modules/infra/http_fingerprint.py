"""infra.http_fingerprint — one browser-like visit to the target's own web server (level: direct).

Fetches ``/`` (https first, then http), ``/robots.txt``, ``/.well-known/security.txt`` and the
favicon: at most four ordinary GET requests to the target, nothing intrusive. Extracts the HTTP
status, <title>, server banners, present/missing security headers, a small set of technology
signatures (headers, cookies, markup) and the Shodan-style favicon hash (MurmurHash3 over the
MIME-base64 favicon) so the analyst can pivot (``http.favicon.hash:<n>``) by hand.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from collections.abc import AsyncIterator, Mapping
from html.parser import HTMLParser
from typing import Any
from urllib.parse import unquote_to_bytes, urljoin, urlsplit

from ...core.entities import Entity, Finding
from ...core.module import Context, EgressDenied, HttpResponse, Module, ModuleError
from ._common import clip, mk, rel, warn
from ._mmh3 import favicon_hash

SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
)
BANNER_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "via")
HEADER_SIGS: dict[str, str] = {
    "cf-ray": "Cloudflare",
    "x-amz-cf-id": "Amazon CloudFront",
    "x-vercel-id": "Vercel",
    "x-github-request-id": "GitHub Pages",
    "x-nf-request-id": "Netlify",
    "x-drupal-cache": "Drupal",
    "x-drupal-dynamic-cache": "Drupal",
    "x-shopify-stage": "Shopify",
    "x-wix-request-id": "Wix",
    "x-litespeed-cache": "LiteSpeed Cache",
    "x-akamai-transformed": "Akamai",
    "x-azure-ref": "Azure Front Door",
    "x-goog-generation": "Google Cloud Storage",
    "x-amz-bucket-region": "Amazon S3",
    "fly-request-id": "Fly.io",
    "x-pantheon-styx-hostname": "Pantheon",
}
COOKIE_SIGS: dict[str, str] = {
    "phpsessid": "PHP",
    "jsessionid": "Java Servlet",
    "asp.net_sessionid": "ASP.NET",
    "laravel_session": "Laravel",
    "wordpress_": "WordPress",
    "wp-settings": "WordPress",
    "csrftoken": "Django",
    "_shopify_": "Shopify",
    "ci_session": "CodeIgniter",
    "connect.sid": "Express",
    "__cf_bm": "Cloudflare",
    "awsalb": "AWS Elastic Load Balancing",
}
BODY_SIGS: dict[str, str] = {
    "/wp-content/": "WordPress",
    "/wp-includes/": "WordPress",
    "/_next/static/": "Next.js",
    "window.__nuxt__": "Nuxt.js",
    "/sites/default/files/": "Drupal",
    "cdn.shopify.com": "Shopify",
    "data-reactroot": "React",
    "ng-version=": "Angular",
    "static.squarespace.com": "Squarespace",
    "static.wixstatic.com": "Wix",
    "/media/jui/": "Joomla",
    "gatsby-": "Gatsby",
    "googletagmanager.com/gtm.js": "Google Tag Manager",
    "google-analytics.com/": "Google Analytics",
}
MAX_PAGE = 2_000_000
MAX_SMALL = 512_000


class _Html(HTMLParser):
    """Collects <title>, <meta name=generator> and <link rel=icon> from untrusted HTML."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title: str | None = None
        self._in_title = False
        self._title_buf: list[str] = []
        self.generator: str | None = None
        self.icons: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "title" and self.title is None:
            self._in_title = True
        elif tag == "meta" and a.get("name", "").lower() == "generator" and not self.generator:
            self.generator = clip(a.get("content", ""), 120).strip() or None
        elif (
            tag == "link"
            and "icon" in a.get("rel", "").lower().split()
            and a.get("href")
            and len(self.icons) < 10
        ):
            self.icons.append(a["href"][:2000])

    def handle_endtag(self, tag: str) -> None:
        if tag == "title" and self._in_title:
            self._in_title = False
            self.title = clip(" ".join("".join(self._title_buf).split()), 300) or None

    def handle_data(self, data: str) -> None:
        if self._in_title and sum(map(len, self._title_buf)) < 2000:
            self._title_buf.append(data)


def _parse_robots(text: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {"disallow": [], "allow": [], "sitemap": []}
    for line in text.splitlines()[:5000]:
        k, sep, v = line.split("#", 1)[0].partition(":")
        k, v = k.strip().lower(), v.strip()
        if sep and k in out and v and len(out[k]) < 200:
            out[k].append(clip(v, 500))
    return {k: list(dict.fromkeys(v)) for k, v in out.items() if v}


def _parse_security_txt(text: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for line in text.splitlines()[:500]:
        if line.startswith(("#", "-----")):
            continue
        k, sep, v = line.partition(":")
        k = k.strip().lower()
        if sep and k in (
            "contact",
            "expires",
            "encryption",
            "policy",
            "acknowledgments",
            "preferred-languages",
            "canonical",
            "hiring",
            "csaf",
        ):
            vals = out.setdefault(k, [])
            if len(vals) < 20:
                vals.append(clip(v.strip(), 500))
    return out


def _looks_html(r: HttpResponse) -> bool:
    ct = str(r.headers.get("content-type", "")).lower()
    return "html" in ct or r.content[:200].lstrip().lower().startswith((b"<!doctype", b"<html"))


def _data_uri(uri: str) -> bytes | None:
    head, sep, payload = uri.partition(",")
    if not sep or len(payload) > 1_500_000:
        return None
    try:
        return (
            base64.b64decode(payload, validate=False)
            if head.endswith(";base64")
            else unquote_to_bytes(payload)
        )
    except (binascii.Error, ValueError):
        return None


class HttpFingerprint(Module):
    name = "infra.http_fingerprint"
    title = "HTTP fingerprint (direct)"
    title_ko = "웹사이트 직접 확인 (HTTP)"
    description = (
        "Visits the target web site like a browser (/, robots.txt, security.txt, favicon): "
        "status, title, banners, security headers, technologies, favicon hash."
    )
    description_ko = (
        "대상 웹사이트를 브라우저처럼 직접 방문해 상태, 제목, 배너, 보안 헤더, 사용 기술, 파비콘 "
        "해시를 확인합니다."
    )
    category = "infra"
    input_types = frozenset({"domain", "url"})
    output_types = frozenset({"url", "technology", "email", "hash"})
    level = "direct"
    hosts = ()  # only the target's own host (allowed for level "direct")
    rate_per_host = 1.0
    timeout = 90.0
    catalog_refs = ()

    async def _get(self, ctx: Context, url: str, max_bytes: int) -> HttpResponse:
        return await ctx.http.get(
            url,
            max_bytes=max_bytes,
            timeout=20.0,
            headers={"Accept": "text/html,application/xhtml+xml,*/*;q=0.8"},
        )

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        if entity.type == "url":
            candidates = [entity.value]
        else:
            candidates = [f"https://{entity.value}/", f"http://{entity.value}/"]
        page: HttpResponse | None = None
        last_err = ""
        code = "offline"
        for url in candidates:
            try:
                page = await self._get(ctx, url, MAX_PAGE)
                break
            except EgressDenied as e:
                raise ModuleError(f"http_fingerprint: egress denied: {e}", code="blocked") from e
            except Exception as e:  # noqa: BLE001 - transport errors differ per runtime; try http next
                last_err = f"{type(e).__name__}: {clip(e, 200)}"
                code = getattr(e, "code", "timeout" if isinstance(e, TimeoutError) else "offline")
                yield warn(f"http_fingerprint: {url} failed ({last_err})")
        if page is None:
            raise ModuleError(f"http_fingerprint: target not reachable ({last_err})", code=code)

        ev = await ctx.save_evidence(
            page.content,
            url=page.url,
            content_type=str(page.headers.get("content-type", ""))[:100],
            note=f"{n}: homepage",
        )
        yield ev
        subject = entity
        final = mk("url", page.url, n, evidence=ev.sha256)
        origin = f"{urlsplit(page.url).scheme}://{urlsplit(page.url).netloc}"
        hdrs: Mapping[str, str] = {k.lower(): str(v) for k, v in page.headers.items()}

        html = _Html()
        if _looks_html(page):
            try:
                html.feed(page.content[:MAX_PAGE].decode("utf-8", errors="replace"))
                html.close()
            except (AssertionError, ValueError, RecursionError):  # malformed markup
                pass
        info: dict[str, Any] = {
            "status": page.status,
            "final_url": clip(page.url, 500),
            "title": html.title,
            "banners": {h: clip(hdrs[h], 200) for h in BANNER_HEADERS if h in hdrs},
            "security_headers_present": [h for h in SECURITY_HEADERS if h in hdrs],
            "security_headers_missing": [h for h in SECURITY_HEADERS if h not in hdrs],
            "generator": html.generator,
        }

        techs: dict[str, dict[str, Any]] = {}

        def add_tech(name: str, via: str, version: str | None = None) -> None:
            name = clip(name, 80).strip()
            if name and name not in techs:
                techs[name] = {"via": via, "version": clip(version, 60).strip() if version else None}

        for h in ("server", "x-powered-by"):
            if h in hdrs:
                for token in hdrs[h].split()[:4]:
                    if token.startswith("("):
                        continue
                    nm, _, ver = token.partition("/")
                    add_tech(nm, f"header:{h}", ver or None)
        if "x-aspnet-version" in hdrs:
            add_tech("ASP.NET", "header:x-aspnet-version", hdrs["x-aspnet-version"])
        for h, tech in HEADER_SIGS.items():
            if h in hdrs:
                add_tech(tech, f"header:{h}")
        cookies = hdrs.get("set-cookie", "").lower()
        for c, tech in COOKIE_SIGS.items():
            if c in cookies:
                add_tech(tech, "cookie")
        body_l = page.content[:MAX_PAGE].decode("utf-8", errors="replace").lower()
        for marker, tech in BODY_SIGS.items():
            if marker in body_l:
                add_tech(tech, "markup")
        if html.generator:
            nm, _, ver = html.generator.partition(" ")
            add_tech(nm, "meta:generator", ver or None)

        # robots.txt / security.txt -------------------------------------------------------
        for path, key in (("/robots.txt", "robots"), ("/.well-known/security.txt", "security_txt")):
            try:
                r = await self._get(ctx, origin + path, MAX_SMALL)
            except EgressDenied:
                continue
            except Exception as e:  # noqa: BLE001
                yield warn(f"http_fingerprint: {path} failed ({type(e).__name__})")
                continue
            if r.status != 200 or not r.content or _looks_html(r):
                continue
            rev = await ctx.save_evidence(
                r.content, url=r.url, content_type="text/plain", note=f"{n}: {path}"
            )
            yield rev
            text = r.content.decode("utf-8", errors="replace")
            if key == "robots":
                info["robots"] = _parse_robots(text)
            else:
                sec = _parse_security_txt(text)
                info["security_txt"] = sec
                for contact in sec.get("contact", []):
                    if contact.lower().startswith("mailto:"):
                        em = mk("email", contact[7:], n, evidence=rev.sha256, role="security-contact")
                        if em:
                            yield em
                            yield rel(subject, em, "has_email", n, via="security.txt")

        # favicon -----------------------------------------------------------------------------
        icon_urls = [urljoin(page.url, h) for h in html.icons] + [origin + "/favicon.ico"]
        target_host = urlsplit(page.url).hostname
        for icon_url in dict.fromkeys(icon_urls):
            data: bytes | None = None
            if icon_url.startswith("data:"):
                data = _data_uri(icon_url)
                icon_url = page.url
            elif urlsplit(icon_url).hostname == target_host and icon_url.startswith(("http://", "https://")):
                try:
                    r = await self._get(ctx, icon_url, 1_000_000)
                except Exception as e:  # noqa: BLE001 - favicon is best effort
                    yield warn(f"http_fingerprint: favicon fetch failed ({type(e).__name__})")
                    continue
                if r.status == 200 and r.content and not _looks_html(r) and not r.truncated:
                    data = r.content
            if not data:
                continue
            fev = await ctx.save_evidence(
                data, url=icon_url, content_type="image/x-icon", note=f"{n}: favicon"
            )
            yield fev
            mm = favicon_hash(data)
            sha = hashlib.sha256(data).hexdigest()
            info["favicon"] = {
                "url": clip(icon_url, 500),
                "mmh3": mm,
                "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
                "sha256": sha,
                "shodan_query": f"http.favicon.hash:{mm}",
            }
            hsh = mk("hash", sha, n, evidence=fev.sha256, algorithm="sha256", kind="favicon", favicon_mmh3=mm)
            fu = mk("url", icon_url, n, evidence=fev.sha256)
            if hsh and fu:
                yield fu
                yield hsh
                yield rel(hsh, fu, "derived_from", n)
            break

        clean = {k: v for k, v in info.items() if v not in (None, "", [], {})}
        if final is not None:
            final.attrs["http"] = clean
            yield final
            if final.id != subject.id:
                yield rel(subject, final, "links_to", n, via="http")
        upd = mk(subject.type, subject.value, n, evidence=ev.sha256, http=clean)
        if upd:
            yield upd
        for tech, meta in sorted(techs.items()):
            t = mk("technology", tech, n)
            if t:
                yield t
                yield rel(subject, t, "uses_technology", n, **meta)
