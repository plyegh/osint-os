"""infra.waymore — archived URLs for a domain via Kali ``waymore`` (URL mode only, passive).

argv (verified against waymore 6.1 ``waymore/waymore.py``; Kali ships 6.1-1)::

    waymore -mode U -oU waymore.txt -ow --providers wayback,otx,urlscan -xcc
            -lr <n> -r 1 -wrlr 1 -urlr 1        (domain on stdin)

* ``-mode U`` only lists archived URLs; it never downloads archived responses (``R``/``B``) and
  never contacts the target: all sources are third-party archives / indexes. Read in ``main`` of the
  pinned source: mode U runs only ``get<Provider>Urls``, and found links are filtered as text
  (``tldextract``, which may load the public suffix list), never resolved or opened.
* Common Crawl is not asked: its terms forbid harvesting personal data. ``--providers`` sets every
  exclusion by itself and overrides ``-xcc`` (``main``), so leaving it out of the list is what counts;
  ``-xcc`` stays for a version that treats the two differently.
* The domain is passed on **stdin** (waymore reads its input from stdin whenever stdin is not a
  TTY), so no untrusted value is ever on argv.
* Providers are an allowlist: ``intelx`` (Intelligence X, a leak/breach search service) is
  excluded by policy §6 and ``virustotal`` needs a key we do not hand to external tools.
* When stdout is not a TTY, waymore 6.1 prints **only the found links** to stdout (one per
  line; banners and progress go nowhere or to stderr), in addition to writing ``-oU``.
* It exits 0 when a provider cannot be reached or refuses, and says so on stderr in lines starting
  with ``[ ERR ]`` or ``[ <http status> ]``. No link plus such a line is an error, not "none found".
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from urllib.parse import urlsplit

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._common import (
    clip,
    first,
    info,
    is_subdomain,
    mk,
    opt,
    opt_int,
    rel,
    safe_arg,
    strip_ansi,
    tool_error_code,
    tool_failed,
    warn,
)

SAFE_PROVIDERS = ("wayback", "otx", "urlscan")
MAX_LINES = 200_000
MAX_LINE = 4096


_PROBLEM = re.compile(r"^\[ (?:ERR|[45]\d\d) \]")


def problems(stderr: bytes) -> list[str]:
    """Provider failures waymore reports on stderr (waits for a rate limit are not failures)."""
    lines = (strip_ansi(x).strip() for x in stderr[:1_000_000].decode("utf-8", "replace").splitlines())
    return [clip(x, 300) for x in lines if _PROBLEM.match(x) and "before continuing" not in x][:20]


def parse_links(stdout: bytes, dom: str, limit: int) -> tuple[list[str], int]:
    """URLs under ``dom`` from waymore's stdout. Returns (urls, lines_considered)."""
    urls: dict[str, None] = {}
    count = 0
    for raw in first(stdout.splitlines(), MAX_LINES):
        line = strip_ansi(raw.decode("utf-8", errors="replace")).strip()
        if not line or len(line) > MAX_LINE or " " in line:
            continue
        count += 1
        if "://" not in line:
            line = "http://" + line  # some sources return scheme-less URLs
        try:
            host = (urlsplit(line).hostname or "").rstrip(".").lower()
        except ValueError:
            continue
        if not is_subdomain(host, dom):
            continue
        urls.setdefault(line, None)
        if len(urls) >= limit:
            break
    return list(urls), count


class Waymore(Module):
    name = "infra.waymore"
    title = "waymore (archived URLs)"
    title_ko = "waymore (보관된 URL)"
    description = "Archived URLs for a domain from Wayback, OTX and urlscan via waymore (URL mode)."
    description_ko = "waymore로 Wayback, OTX, urlscan에 보관된 도메인의 URL을 모읍니다."
    category = "infra"
    input_types = frozenset({"domain"})
    output_types = frozenset({"url", "domain"})
    level = "passive"
    hosts = ()  # contacted by the sandboxed binary, not by ctx.http
    requires_bins = ("waymore",)
    timeout = 900.0
    catalog_refs = ()
    history = True

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        dom = safe_arg(entity.value)
        wanted = opt(ctx, n, "providers", SAFE_PROVIDERS)
        if isinstance(wanted, str):
            wanted = wanted.split(",")
        provs = (
            [x.strip().lower() for x in wanted if isinstance(x, str)]
            if isinstance(wanted, (list, tuple))
            else []
        )
        rejected = [x for x in provs if x not in SAFE_PROVIDERS]
        provs = [x for x in dict.fromkeys(provs) if x in SAFE_PROVIDERS]
        if rejected:
            yield warn(f"waymore: ignoring non-allowlisted providers: {', '.join(rejected)[:200]}")
        if not provs:
            raise ModuleError("waymore: no allowed providers selected", code="bad_input")
        limit = opt_int(ctx, n, "max_urls", 5000, 1, 50_000)
        argv = [
            "waymore",
            "-mode",
            "U",
            "-oU",
            "waymore.txt",
            "-ow",
            "--providers",
            ",".join(provs),
            "-xcc",
            "-lr",
            str(opt_int(ctx, n, "limit_requests", 50, 1, 1000)),
            "-r",
            "1",
            "-wrlr",
            "1",
            "-urlr",
            "1",
        ]
        res = await ctx.run_bin(argv, timeout=self.timeout - 30, stdin=(dom + "\n").encode(), network=True)
        failed = problems(res.stderr)
        urls, considered = parse_links(res.stdout, dom, limit)
        if not urls:
            if res.timed_out or (res.returncode != 0 and not res.stdout):
                raise tool_failed("waymore", res)
            if failed:
                code = tool_error_code("\n".join(failed))
                shown = next((x for x in failed if tool_error_code(x) == code), failed[0])
                raise ModuleError(f"waymore found nothing, but some archives failed: {shown}", code=code)
        if res.timed_out:
            yield warn("waymore timed out; it prints links only at the end, results may be missing",
                       "partial")
        for line in failed[:5]:
            yield warn(f"waymore: {line}; links may be missing")
        if not res.stdout.strip():
            yield info("waymore: the archives hold no URL for this domain", "no_result")
            return
        ev = await ctx.save_evidence(res.stdout, content_type="text/plain", note=f"{n}: stdout (links)")
        yield ev
        e = ev.sha256
        hosts_seen: set[str] = set()
        for raw in urls:
            u = mk("url", raw, n, evidence=e, archived=True)
            if u is None:
                continue
            host = urlsplit(u.value).hostname or ""
            if not is_subdomain(host, dom):
                continue
            yield u
            hd = mk("domain", host, n, evidence=e)
            if hd is None:
                continue
            if hd.value not in hosts_seen:
                hosts_seen.add(hd.value)
                yield hd
                if hd.value != dom:
                    yield rel(hd, entity, "subdomain_of", n, via="waymore")
            yield rel(u, hd, "hosted_on", n)
        if len(urls) >= limit:
            yield warn(f"waymore: stopped at {limit} URLs (setting modules.{n}.max_urls)", "partial")
        elif considered and not urls:
            yield warn("waymore: output contained no URLs for this domain")
