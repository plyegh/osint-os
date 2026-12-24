"""media.gallerydl — gallery/post METADATA and media URL listing via ``gallery-dl -j`` (never downloads).

Pinned against gallery-dl 1.32.21 (Kali package 1.32.21-1; no OSV/GHSA/Debian advisories).
argv (every flag verified in that release's ``gallery_dl/option.py``)::

    gallery-dl --config-ignore --no-download --no-postprocessors --no-input --no-colors
               --http-timeout 20 --retries 2 --range 1-<files> --post-range 1-<posts>
               -o output.private=false -j -- <url>

``-j`` selects ``DataJob``, which only collects extractor messages and prints them; it never
downloads files and runs no post-processors (both are additionally disabled). No cookies, no
username/password/netrc, no config files, no ``--exec``, no external extractors (``-X``).
The ``generic:`` extractor needs an explicit prefix that a normalised ``url`` entity cannot have.
``--range`` / ``--post-range`` stop extraction early (StopExtraction). The URL is passed after
``--`` (argparse end of options) and the host is pre-checked (``_target.py``).

Output: one JSON array of messages (``output.jsonl`` is not used: in that mode gallery-dl exits 0
and prints nothing at all when a request fails, while the array ends with ``[-1, {error, message}]``;
the price is that a time-out leaves no partial results). Message types from
``gallery_dl/extractor/message.py``: ``[2, {post metadata}]`` (Directory), ``[3, url, {file
metadata}]`` (Url), ``[6, url, {metadata}]`` (Queue: child page/gallery). One message per line is
accepted too.
Metadata keys vary per site; we only read common ones (``category``, ``subcategory``, ``title``,
``description``/``content``, ``date``, ``tags``, author-like keys, ``extension``, ``width``,
``height``) and treat all of it as untrusted.

Level ``direct``: gallery-dl requests the URL itself (like a browser visit to that page).
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import Any

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._common import as_dict, as_list, clip, mk, opt_int, rel, s, tool_error_code, tool_failed, warn
from ._target import check_public_target, target_url, urls_in_text

MAX_STDOUT = 20_000_000
MAX_LINE = 2_000_000
MAX_POSTS_KEPT = 50
MAX_AUTHORS = 20
MAX_LINKS = 50
MSG_DIRECTORY, MSG_URL, MSG_QUEUE = 2, 3, 6
_AUTHOR_KEYS = ("author", "user", "uploader", "username", "owner", "artist", "creator", "account")
_AUTHOR_SUBKEYS = ("username", "screen_name", "login", "name", "nick")


def _author(v: Any) -> str | None:
    if isinstance(v, dict):
        for k in _AUTHOR_SUBKEYS:
            out = s(v.get(k), 100)
            if out:
                return out
        return None
    return s(v, 100)


def post_summary(kw: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k in ("category", "subcategory", "title", "date", "id", "post_id"):
        v = s(kw.get(k), 300)
        if v:
            out[k] = v
    desc = s(kw.get("description"), 2000) or s(kw.get("content"), 2000)
    if desc:
        out["description"] = desc
    tags = kw.get("tags")
    tl = (
        as_list(tags, 50)
        if isinstance(tags, list)
        else (str(tags).split()[:50] if isinstance(tags, str) else [])
    )
    tl = [x for x in (s(t, 100) for t in tl) if x]
    if tl:
        out["tags"] = tl
    authors = [a for a in (_author(kw.get(k)) for k in _AUTHOR_KEYS) if a]
    if authors:
        out["authors"] = list(dict.fromkeys(authors))[:5]
    return out


def parse_messages(stdout: bytes, max_msgs: int) -> tuple[list[list[Any]], int]:
    """Accept JSON-lines (one message per line) or a single JSON array of messages."""
    msgs: list[list[Any]] = []
    skipped = 0
    text = stdout.strip()
    if not text:
        return msgs, 0
    candidates: list[Any] = []
    if text.startswith(b"[[") or text.startswith(b"[\n"):
        try:
            whole = json.loads(text)
        except (ValueError, RecursionError):
            whole = None
        if isinstance(whole, list) and all(isinstance(m, list) for m in whole[:1]):
            candidates = whole
    if not candidates:
        for raw in text.splitlines():
            line = raw.strip()
            if not line:
                continue
            if len(line) > MAX_LINE or not line.startswith(b"["):
                skipped += 1
                continue
            try:
                candidates.append(json.loads(line))
            except (ValueError, RecursionError):
                skipped += 1
            if len(candidates) >= max_msgs:
                break
    for m in candidates[:max_msgs]:
        if isinstance(m, list) and m and isinstance(m[0], int) and not isinstance(m[0], bool):
            msgs.append(m)
        else:
            skipped += 1
    return msgs, skipped


class GalleryDlMeta(Module):
    name = "media.gallerydl"
    title = "Gallery/post metadata (gallery-dl, no download)"
    title_ko = "갤러리·게시물 메타데이터 (gallery-dl, 다운로드 안 함)"
    description = (
        "Post metadata (title, author, date, tags, description) and the media/child URLs of a "
        "gallery or post page via gallery-dl -j. Lists URLs only: never downloads files."
    )
    description_ko = (
        "게시물의 제목, 작성자, 날짜, 태그, 설명과 미디어 URL 목록을 gallery-dl로 읽습니다. 파일은 "
        "받지 않습니다."
    )
    category = "media"
    input_types = frozenset({"url"})
    output_types = frozenset({"url", "username"})
    level = "direct"
    hosts = ()  # contacted by the sandboxed binary (network=True), not by ctx.http
    requires_bins = ("gallery-dl",)
    timeout = 180.0
    resolves_target = True
    catalog_refs = ("gallery-dl",)

    @staticmethod
    def argv(url: str, max_files: int, max_posts: int) -> list[str]:
        return [
            "gallery-dl",
            "--config-ignore",
            "--no-download",
            "--no-postprocessors",
            "--no-input",
            "--no-colors",
            "--http-timeout",
            "20",
            "--retries",
            "2",
            "--range",
            f"1-{max_files}",
            "--post-range",
            f"1-{max_posts}",
            "-o",
            "output.private=false",
            "-j",
            "--",
            url,
        ]

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        url = target_url(entity.value)
        await check_public_target(ctx, url)
        max_files = opt_int(ctx, n, "max_files", 200, 1, 1000)
        max_posts = opt_int(ctx, n, "max_posts", 50, 1, 500)
        res = await ctx.run_bin(self.argv(url, max_files, max_posts), timeout=150.0, network=True)
        if res.timed_out:
            yield warn("gallery-dl timed out; partial results", "partial")
        out = res.stdout[:MAX_STDOUT]
        if len(res.stdout) > MAX_STDOUT:
            yield warn("gallery-dl output exceeded the size cap; truncated", "partial")
        msgs, skipped = parse_messages(out, max_files + max_posts + 1000)
        errors = [clip(f"{s(e.get('error'), 80) or 'error'}: {s(e.get('message'), 300) or ''}", 400)
                  for e in (as_dict(m[1]) for m in msgs if m[0] == -1 and len(m) >= 2)]
        if all(m[0] == -1 for m in msgs):  # nothing, or nothing but errors
            if errors:
                raise ModuleError(f"gallery-dl returned no metadata: {errors[0]}",
                                  code=tool_error_code("\n".join(errors)))
            if res.timed_out or res.stderr.strip():
                raise tool_failed("gallery-dl", res)
            raise ModuleError(f"gallery-dl returned no metadata (exit {res.returncode})")
        if skipped:
            yield warn(f"gallery-dl: ignored {skipped} malformed output item(s)")
        ev = await ctx.save_evidence(
            out,
            url=url,
            content_type="application/x-ndjson",
            note=f"{n}: gallery-dl -j",
            entity_ids=[entity.id],
        )
        yield ev
        posts: list[dict[str, Any]] = []
        files: list[tuple[str, dict[str, Any]]] = []
        children: list[tuple[str, dict[str, Any]]] = []
        category: str | None = None
        for m in msgs:
            kind = m[0]
            if kind == MSG_DIRECTORY and len(m) >= 2:
                kw = as_dict(m[1])
                category = category or s(kw.get("category"), 100)
                posts.append(post_summary(kw))
            elif kind in (MSG_URL, MSG_QUEUE) and len(m) >= 3:
                u = s(m[1], 4000)
                kw = as_dict(m[2])
                category = category or s(kw.get("category"), 100)
                if u:
                    (files if kind == MSG_URL else children).append((u, kw))
        for e in errors[:3]:
            yield warn(f"gallery-dl: {e}")
        site = category or "unknown"
        upd = mk(
            entity.type,
            entity.value,
            n,
            evidence=ev.sha256,
            gallery={
                "category": category,
                "posts": len(posts),
                "files": len(files),
                "children": len(children),
                "post_metadata": [p for p in posts[:MAX_POSTS_KEPT] if p],
            },
        )
        if upd is None:
            return
        yield upd
        authors: dict[str, None] = {}
        for p in posts:
            for a in p.get("authors", []):
                authors.setdefault(a, None)
        for a in list(authors)[:MAX_AUTHORS]:
            un = mk("username", a, n, evidence=ev.sha256, site=site)
            if un:
                yield un
                yield rel(upd, un, "mentions", n, role="author")
        for u, kw in files[:max_files]:
            f = mk(
                "url",
                u,
                n,
                evidence=ev.sha256,
                role="media",
                site=site,
                extension=s(kw.get("extension"), 10),
                filename=s(kw.get("filename"), 200),
                width=kw.get("width") if isinstance(kw.get("width"), int) else None,
                height=kw.get("height") if isinstance(kw.get("height"), int) else None,
            )
            if f and f.id != upd.id:
                yield f
                yield rel(upd, f, "links_to", n, via="gallery-dl", role="media")
        for u, _kw in children[:max_files]:
            c = mk("url", u, n, evidence=ev.sha256, role="child", site=site)
            if c and c.id != upd.id:
                yield c
                yield rel(upd, c, "links_to", n, via="gallery-dl", role="child")
        text = "\n".join(p.get("description", "") for p in posts[:MAX_POSTS_KEPT])
        for link in urls_in_text(text, MAX_LINKS):
            lu = mk("url", link, n, evidence=ev.sha256, found_in="description")
            if lu and lu.id != upd.id:
                yield lu
                yield rel(upd, lu, "links_to", n, via="description")
