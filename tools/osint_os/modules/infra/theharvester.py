"""infra.theharvester — wrapper for Kali ``theHarvester`` restricted to passive, key-less sources.

argv (verified against theHarvester 4.11.1 ``__main__.py``; Kali ships 4.11.1)::

    theHarvester -d <domain> -b <src,src,...> -l <limit> -q

We parse the summary that theHarvester prints on stdout (``[*] IPs found``, ``[*] Emails found``,
``[*] Hosts found`` sections, hosts as ``name`` or ``name:ip``). ``-f`` (JSON/XML report) is not
used because ``Context.run_bin`` does not return files written in the sandbox workdir.
Sources are an allowlist: breach/leak sources theHarvester also offers (haveibeenpwned,
dehashed, leaklookup, hudsonrock, intelx, ...) are excluded by policy §6 and cannot be enabled;
``hackertarget`` is left out too: it reads theHarvester's ``api-keys.yaml``, which stays outside the
sandbox. Active options (``-c`` DNS brute force, ``-n``, ``-r``, ``-t``, ``--screenshot``, ``-a``) are
never used: without them no host that was found is resolved or opened (``__main__.py store``: only
``-r`` starts ``hostchecker``).

Three more key-less sources are left out. ``duckduckgo`` opens every address in the answer
(``discovery/duckduckgosearch.py do_search``), and that can be the site of the target, so it is not passive.
``otx`` answers only with a key and theHarvester sends none, which would look like "nothing found".
``commoncrawl``: its terms forbid harvesting personal data.

theHarvester needs ``proxies.yaml`` to start (read at import time, ``lib/core.py Core.proxy_list``; the
file is not used without ``-p``). Kali ships it as ``/etc/theHarvester/proxies.yaml``: the engine must bind
that one file read-only at the same path. Nothing else from ``/etc/theHarvester`` is needed.

Its HTTP layer swallows every network error and rate limit (``AsyncFetcher.fetch`` returns "") and the
exit status is 0, so "nothing found" says nothing by itself. When it finds nothing we check that the
sources' names resolve: if not, the run ends in an ``offline`` error, otherwise in a warning.
"""

from __future__ import annotations

from collections.abc import AsyncIterator

from ...core.entities import Entity, Finding
from ...core.module import Context, EgressDenied, Module, ModuleError
from ._common import (
    Lookups,
    first,
    is_subdomain,
    mk,
    opt,
    opt_int,
    rel,
    safe_arg,
    strip_ansi,
    tool_failed,
    warn,
)

# passive, key-less sources of theHarvester 4.11.1 that are not leak/breach databases
SAFE_SOURCES: dict[str, str] = {  # source -> host it asks
    "certspotter": "api.certspotter.com",
    "crtsh": "crt.sh",
    "rapiddns": "rapiddns.io",
    "robtex": "freeapi.robtex.com",
    "subdomaincenter": "api.subdomain.center",
    "thc": "ip.thc.org",
    "urlscan": "urlscan.io",
    "waybackarchive": "web.archive.org",
}
DEFAULT_SOURCES = ("crtsh", "certspotter", "rapiddns", "urlscan", "waybackarchive")
MAX_LINES = 50_000


def parse_output(text: str) -> dict[str, list[str]]:
    """Split theHarvester's console summary into sections."""
    sections: dict[str, list[str]] = {"ips": [], "emails": [], "hosts": []}
    current: str | None = None
    for raw in first(text.splitlines(), MAX_LINES):
        line = strip_ansi(raw).strip()
        if line.startswith(("[*]", "[!]")):
            low = line.lower()
            current = None
            if low.startswith("[*] ips found"):
                current = "ips"
            elif low.startswith("[*] emails found"):
                current = "emails"
            elif low.startswith("[*] hosts found:"):
                current = "hosts"
            continue
        if not line or set(line) <= {"-"}:
            continue
        if current and len(line) <= 600:
            sections[current].append(line)
    return sections


class TheHarvester(Module):
    name = "infra.theharvester"
    title = "theHarvester (passive sources)"
    title_ko = "theHarvester (키 없는 공개 출처)"
    description = "Hosts, IPs and e-mail addresses for a domain from theHarvester's passive key-less sources."
    description_ko = (
        "theHarvester의 키가 필요 없는 공개 출처에서 도메인의 호스트, IP, 이메일 주소를 찾아요."
    )
    category = "infra"
    input_types = frozenset({"domain"})
    output_types = frozenset({"domain", "ip", "email"})
    level = "passive"
    hosts = ()  # contacted by the sandboxed binary, not by ctx.http
    requires_bins = ("theHarvester",)
    timeout = 600.0
    catalog_refs = ()
    history = True

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        dom = safe_arg(entity.value)
        wanted = opt(ctx, n, "sources", DEFAULT_SOURCES)
        if isinstance(wanted, str):
            wanted = wanted.split(",")
        srcs = (
            [x.strip().lower() for x in wanted if isinstance(x, str)]
            if isinstance(wanted, (list, tuple))
            else []
        )
        rejected = [x for x in srcs if x not in SAFE_SOURCES]
        srcs = [x for x in dict.fromkeys(srcs) if x in SAFE_SOURCES]
        if rejected:
            yield warn(f"theHarvester: ignoring non-allowlisted sources: {', '.join(rejected)[:200]}")
        if not srcs:
            raise ModuleError("theHarvester: no allowed sources selected", code="bad_input")
        limit = opt_int(ctx, n, "limit", 500, 10, 5000)
        argv = ["theHarvester", "-d", dom, "-b", ",".join(srcs), "-l", str(limit), "-q"]
        res = await ctx.run_bin(argv, timeout=self.timeout - 30, network=True)
        sec = parse_output(res.stdout.decode("utf-8", errors="replace"))
        if not any(sec.values()):
            if res.timed_out or res.returncode != 0:
                raise tool_failed("theHarvester", res)
            look = Lookups(ctx)
            try:
                for src in srcs[:3]:
                    if await look(SAFE_SOURCES[src], "A") is not None:
                        break
                look.check()
            except EgressDenied:  # Tor mode: names are resolved by Tor, nothing to check here
                pass
            except ModuleError as e:    # about the data sources; the engine's text would blame the target
                raise ModuleError(f"theHarvester found nothing and its data sources ({', '.join(srcs[:3])}) "
                                  "cannot be reached: no internet connection", code=e.code) from e
            yield warn("theHarvester found nothing; it does not report sources that failed or refused, "
                       "so this is not proof that nothing exists")
            return
        if res.timed_out:
            yield warn("theHarvester timed out; partial results", "partial")
        ev = await ctx.save_evidence(res.stdout, content_type="text/plain", note=f"{n}: stdout")
        yield ev
        e = ev.sha256
        seen: set[str] = set()

        def once(x: Entity | None) -> Entity | None:
            if x is None or x.id in seen:
                return None
            seen.add(x.id)
            return x

        for line in sec["hosts"]:
            name, _, addrs = line.partition(":")
            d = mk("domain", name, n, evidence=e)
            if d is None or not is_subdomain(d.value, dom):
                continue
            if once(d):
                yield d
                if d.value != dom:
                    yield rel(d, entity, "subdomain_of", n, via="theharvester")
            for a in first(addrs.replace(";", ",").split(","), 20):
                ip = mk("ip", a.strip(), n, evidence=e)
                if ip:
                    if once(ip):
                        yield ip
                    yield rel(d, ip, "resolves_to", n, via="theharvester")
        for line in sec["emails"]:
            em = mk("email", line, n, evidence=e)
            if em and once(em):
                yield em
                yield rel(
                    entity,
                    em,
                    "has_email",
                    n,
                    via="theharvester",
                    same_domain=is_subdomain(em.value.split("@", 1)[1], dom),
                )
        for line in sec["ips"]:
            ip = mk("ip", line, n, evidence=e) or mk("netblock", line, n, evidence=e)
            if ip and once(ip):
                yield ip
