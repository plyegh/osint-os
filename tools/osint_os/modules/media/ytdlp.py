"""media.ytdlp — video/post METADATA via ``yt-dlp --dump-json`` (never downloads media).

Pinned against yt-dlp 2026.11.23 (Kali package 2026.11.23-1; all OSV/GHSA advisories are fixed
in <= 2026.07.04). argv (every flag verified in that release's ``yt_dlp/options.py``)::

    yt-dlp --ignore-config --no-plugin-dirs --no-js-runtimes --no-remote-components
           --no-cookies --no-cookies-from-browser --no-cache-dir --no-update --no-batch-file
           --no-exec --skip-download --no-playlist --flat-playlist --playlist-items 1:<n>
           --ignore-no-formats-error --no-check-formats --no-progress
           --socket-timeout 20 --retries 2 --extractor-retries 1
           --use-extractors default,-generic
           --dump-json -- <url>

Safety: no cookies, no login/netrc, no config/plugins, no JavaScript runtime, no remote code
components, no download, no post-processing/--exec. The URL is a normalised ``url`` entity
passed after ``--`` (optparse end of options). The target host is pre-checked so the sandboxed
tool cannot be pointed at loopback/private addresses (see ``_target.py``). The ``generic`` extractor
is always off: it fetches any page and follows its redirects, which would defeat that check.

Level ``direct``: yt-dlp requests the URL itself (like a browser visit to that page).

Output: one JSON object per line (``--dump-json``), documented fields used here: ``id``,
``title``, ``description``, ``uploader``, ``uploader_id``, ``uploader_url``, ``channel``,
``channel_id``, ``channel_url``, ``upload_date`` (YYYYMMDD), ``timestamp``, ``duration``,
``view_count``, ``like_count``, ``tags``, ``categories``, ``webpage_url``, ``extractor_key``,
``thumbnail``, ``location``, ``availability``, ``_type``/``url`` (flat playlist entries).
Everything is untrusted: strings are clipped, lists capped, URLs re-normalised.
"""

from __future__ import annotations

import json
import re
from collections.abc import AsyncIterator
from typing import Any

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._common import as_list, mk, opt_int, rel, s, tool_failed, warn
from ._target import check_public_target, target_url, urls_in_text

MAX_STDOUT = 20_000_000
MAX_LINE = 5_000_000
MAX_DESC = 2000
MAX_TAGS = 50
MAX_LINKS = 50
_DATE_RE = re.compile(r"^(\d{4})(\d{2})(\d{2})$")
_STR_FIELDS = (
    "id",
    "title",
    "uploader",
    "uploader_id",
    "channel",
    "channel_id",
    "location",
    "availability",
    "extractor_key",
    "live_status",
    "playlist_title",
)
_NUM_FIELDS = (
    "timestamp",
    "duration",
    "view_count",
    "like_count",
    "comment_count",
    "channel_follower_count",
    "playlist_count",
)


def _num(v: Any) -> int | float | None:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    return v if v == v and abs(v) < 1e15 else None  # drop NaN / absurd values


def _url_or_none(v: Any) -> str | None:
    u = s(v, 2000)
    if not u:
        return None
    e = mk("url", u, "x")
    return e.value if e else None


def summarize(info: dict[str, Any]) -> dict[str, Any]:
    """Bounded, typed subset of one yt-dlp info dict."""
    out: dict[str, Any] = {}
    for k in _STR_FIELDS:
        v = s(info.get(k), 300)
        if v:
            out[k] = v
    for k in _NUM_FIELDS:
        v = _num(info.get(k))
        if v is not None:
            out[k] = v
    d = s(info.get("upload_date"), 8)
    m = _DATE_RE.match(d or "")
    if m:
        out["upload_date"] = f"{m.group(1)}-{m.group(2)}-{m.group(3)}"
    desc = s(info.get("description"), MAX_DESC)
    if desc:
        out["description"] = desc
    for k in ("tags", "categories"):
        vals = [x for x in (s(t, 100) for t in as_list(info.get(k), MAX_TAGS)) if x]
        if vals:
            out[k] = vals
    for k in ("webpage_url", "uploader_url", "channel_url", "thumbnail"):
        u = _url_or_none(info.get(k))
        if u:
            out[k] = u
    return out


def parse_lines(stdout: bytes, max_items: int) -> tuple[list[dict[str, Any]], int]:
    """Parse ``--dump-json`` output: one object per line. Returns (objects, skipped lines)."""
    items: list[dict[str, Any]] = []
    skipped = 0
    for raw in stdout.splitlines():
        line = raw.strip()
        if not line:
            continue
        if len(line) > MAX_LINE or not line.startswith(b"{"):
            skipped += 1
            continue
        try:
            obj = json.loads(line)
        except (ValueError, RecursionError):
            skipped += 1
            continue
        if not isinstance(obj, dict):
            skipped += 1
            continue
        items.append(obj)
        if len(items) >= max_items:
            break
    return items, skipped


class YtDlpMeta(Module):
    name = "media.ytdlp"
    title = "Video metadata (yt-dlp, no download)"
    title_ko = "동영상 메타데이터 (yt-dlp, 다운로드 안 함)"
    description = (
        "Title, uploader/channel, upload date, description, tags and linked URLs of a video or "
        "post page via yt-dlp --dump-json. Metadata only: never downloads media, no cookies."
    )
    description_ko = (
        "동영상이나 게시물의 제목, 채널, 게시일, 설명, 태그, 링크를 yt-dlp로 읽습니다. 동영상은 받지 "
        "않고 쿠키도 쓰지 않습니다."
    )
    category = "media"
    input_types = frozenset({"url"})
    output_types = frozenset({"url", "account", "username", "image"})
    level = "direct"
    hosts = ()  # contacted by the sandboxed binary (network=True), not by ctx.http
    requires_bins = ("yt-dlp",)
    timeout = 180.0
    resolves_target = True
    catalog_refs = ()

    def argv(self, url: str, max_items: int) -> list[str]:
        return [
            "yt-dlp",
            "--ignore-config",
            "--no-plugin-dirs",
            "--no-js-runtimes",
            "--no-remote-components",
            "--no-cookies",
            "--no-cookies-from-browser",
            "--no-cache-dir",
            "--no-update",
            "--no-batch-file",
            "--no-exec",
            "--skip-download",
            "--no-playlist",
            "--flat-playlist",
            "--playlist-items",
            f"1:{max_items}",
            "--ignore-no-formats-error",
            "--no-check-formats",
            "--no-progress",
            "--socket-timeout",
            "20",
            "--retries",
            "2",
            "--extractor-retries",
            "1",
            "--use-extractors",
            "default,-generic",
            "--dump-json",
            "--",
            url,
        ]

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        url = target_url(entity.value)
        await check_public_target(ctx, url)
        max_items = opt_int(ctx, n, "max_items", 25, 1, 200)
        res = await ctx.run_bin(self.argv(url, max_items), timeout=150.0, network=True)
        if res.timed_out:
            yield warn("yt-dlp timed out; partial results", "partial")
        out = res.stdout[:MAX_STDOUT]
        if len(res.stdout) > MAX_STDOUT:
            yield warn("yt-dlp output exceeded the size cap; truncated", "partial")
        items, skipped = parse_lines(out, max_items)
        if not items:
            if res.timed_out or res.stderr.strip():
                raise tool_failed("yt-dlp", res)
            raise ModuleError(f"yt-dlp returned no metadata (exit {res.returncode})")
        if skipped:
            yield warn(f"yt-dlp: ignored {skipped} malformed output line(s)")
        ev = await ctx.save_evidence(
            out,
            url=url,
            content_type="application/x-ndjson",
            note=f"{n}: yt-dlp --dump-json",
            entity_ids=[entity.id],
        )
        yield ev
        single = len(items) == 1
        for info in items:
            async for f in self._item(entity, info, ev.sha256, single):
                yield f

    async def _item(
        self, entity: Entity, info: dict[str, Any], evsha: str, single: bool
    ) -> AsyncIterator[Finding]:
        n = self.name
        meta = summarize(info)
        # the page itself: the input entity for single results, else the entry's own URL
        page: Entity | None
        if single:
            page = mk(entity.type, entity.value, n, evidence=evsha, media=meta)
        else:
            # flat-playlist entries (_type url) carry the playlist's webpage_url; their own is "url"
            own = _url_or_none(info.get("url")) if info.get("_type") in ("url", "url_transparent") else None
            entry_url = own or meta.get("webpage_url")
            page = mk("url", entry_url, n, evidence=evsha, media=meta) if entry_url else None
        if page is None:
            return
        yield page
        if not single and page.id != entity.id:
            yield rel(entity, page, "links_to", n, via="yt-dlp playlist")
        canon = meta.get("webpage_url")
        if single and canon and canon != entity.value:
            c = mk("url", canon, n, evidence=evsha, role="canonical")
            if c:
                yield c
                yield rel(page, c, "links_to", n, via="yt-dlp webpage_url")
        site = meta.get("extractor_key") or "unknown"
        for role, ukey, nkey, idkey in (
            ("uploader", "uploader_url", "uploader", "uploader_id"),
            ("channel", "channel_url", "channel", "channel_id"),
        ):
            purl = meta.get(ukey)
            if not purl:
                continue
            acc = mk(
                "account",
                purl,
                n,
                evidence=evsha,
                site=site,
                url=purl,
                display_name=meta.get(nkey),
                account_id=meta.get(idkey),
            )
            if acc is None:
                continue
            yield acc
            yield rel(page, acc, "mentions", n, role=role)
            uid = meta.get("uploader_id") if role == "uploader" else None
            if uid and uid != meta.get("channel_id"):
                un = mk("username", uid, n, evidence=evsha, site=site)
                if un:
                    yield un
                    yield rel(un, acc, "has_account", n, via="yt-dlp")
        thumb = meta.get("thumbnail")
        if thumb:
            img = mk("image", thumb, n, url=thumb, role="thumbnail", evidence=evsha)
            if img:
                yield img
                yield rel(img, page, "derived_from", n)
        for link in urls_in_text(meta.get("description", ""), MAX_LINKS):
            u = mk("url", link, n, evidence=evsha, found_in="description")
            if u and u.id != page.id:
                yield u
                yield rel(page, u, "links_to", n, via="description")
