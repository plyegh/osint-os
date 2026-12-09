"""infra.theharvester — wrapper for Kali ``theHarvester`` restricted to passive, key-less sources.

argv (verified against theHarvester 4.11.1 ``__main__.py``; Kali ships 4.11.1)::

    theHarvester -d <domain> -b <src,src,...> -l <limit> -q

We parse the summary that theHarvester prints on stdout (``[*] IPs found``, ``[*] Emails found``,
``[*] Hosts found`` sections, hosts as ``name`` or ``name:ip``). ``-f`` (JSON/XML report) is not
used because ``Context.run_bin`` does not return files written in the sandbox workdir.
Sources are an allowlist: breach/leak sources theHarvester also offers (haveibeenpwned,
dehashed, leaklookup, hudsonrock, intelx, ...) are excluded by policy §6 and cannot be enabled;
active options (``-c`` DNS brute force, ``-n``, ``-r``, ``-t``, ``--screenshot``, ``-a``) are never used.
"""

from __future__ import annotations

from collections.abc import AsyncIterator

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._common import is_subdomain, mk, opt, opt_int, rel, safe_arg, strip_ansi, warn

# passive, key-less sources of theHarvester 4.11.1 that are not leak/breach databases
SAFE_SOURCES = (
    "certspotter",
    "crtsh",
    "duckduckgo",
    "hackertarget",
    "otx",
    "rapiddns",
    "robtex",
    "subdomaincenter",
    "thc",
    "urlscan",
    "waybackarchive",
    "commoncrawl",
)
DEFAULT_SOURCES = ("crtsh", "certspotter", "hackertarget", "otx", "rapiddns", "urlscan", "waybackarchive")
MAX_LINES = 50_000


def parse_output(text: str) -> dict[str, list[str]]:
    """Split theHarvester's console summary into sections."""
    sections: dict[str, list[str]] = {"ips": [], "emails": [], "hosts": []}
    current: str | None = None
    for raw in text.splitlines()[:MAX_LINES]:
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
        if current and len(line) <= 600 and len(sections[current]) < 20_000:
            sections[current].append(line)
    return sections


class TheHarvester(Module):
    name = "infra.theharvester"
    title = "theHarvester (passive sources)"
    description = "Hosts, IPs and e-mail addresses for a domain from theHarvester's passive key-less sources."
    category = "infra"
    input_types = frozenset({"domain"})
    output_types = frozenset({"domain", "ip", "email"})
    level = "passive"
    hosts = ()  # contacted by the sandboxed binary, not by ctx.http
    requires_bins = ("theHarvester",)
    timeout = 600.0
    catalog_refs = ()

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
            raise ModuleError("theHarvester: no allowed sources selected")
        limit = opt_int(ctx, n, "limit", 500, 10, 5000)
        argv = ["theHarvester", "-d", dom, "-b", ",".join(srcs), "-l", str(limit), "-q"]
        res = await ctx.run_bin(argv, timeout=self.timeout - 30, network=True)
        if res.timed_out:
            yield warn("theHarvester timed out; partial results")
        if res.returncode != 0 and not res.stdout:
            raise ModuleError(
                f"theHarvester failed (exit {res.returncode}): {res.stderr[-300:].decode('utf-8', 'replace')}"
            )
        ev = await ctx.save_evidence(res.stdout, content_type="text/plain", note=f"{n}: stdout")
        yield ev
        e = ev.sha256
        sec = parse_output(res.stdout.decode("utf-8", errors="replace"))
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
            for a in addrs.replace(";", ",").split(",")[:20]:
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
