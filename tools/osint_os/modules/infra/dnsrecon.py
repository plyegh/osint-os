"""infra.dnsrecon — wrapper for Kali ``dnsrecon`` standard enumeration (level **active**).

argv (verified against dnsrecon 1.6.3 ``dnsrecon/cli.py``; Kali ships 1.6.3-1)::

    dnsrecon -t std -d <domain> --lifetime 3 --threads 4 --disable_check_recursion
             --disable_check_bindversion --disable_check_nxdomain -j /dev/stdout

Why ``active``: dnsrecon's ``std`` type is not a plain record lookup. ``general_enum`` sends
its queries to the target's **own** authoritative servers (no ``-n``: "the SOA of the target
will be used"), probes a random name for wildcards, checks DNSSEC and **brute-forces a list of
~50 SRV names** (``brute_srv``). By default it would also ask every NS for ``version.bind``
and test it for open recursion — fingerprinting the target's infrastructure. We disable those
two checks, but the SRV word list and direct NS contact remain, so the module sits behind the
active gate (``--active`` + case scope + human approval for AI agents). The passive equivalent
is ``infra.dns``.

Never used: ``-a`` (AXFR), ``-z`` / ``-t zonewalk`` (NSEC walk), ``-t brt`` / ``-D``, ``-s``/``-w``
(reverse sweeps), ``-b``/``-y``/``-k`` (search-engine scraping), ``--shodan*``, ``-t snoop``.

Output: dnsrecon logs to **stderr** (loguru) and writes the records with ``-j <file>`` at the
end of the run as one JSON array (first element ``{"type": "ScanInfo", ...}``). ``run_bin``
does not return files from the sandbox, so the file is ``/dev/stdout`` (bubblewrap's ``--dev``
provides the ``/proc/self/fd/1`` link; stdout is otherwise unused by dnsrecon 1.6.3).
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import AsyncIterator
from typing import Any

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._common import as_dict, is_subdomain, mk, opt_int, rel, s, safe_arg, warn

MAX_RECORDS = 20_000
_TYPES = {"SOA", "NS", "MX", "A", "AAAA", "CNAME", "TXT", "SPF", "SRV"}


def parse_records(stdout: bytes) -> list[dict[str, Any]]:
    """Return the record dicts of dnsrecon's ``-j`` JSON (ScanInfo / unknown types dropped)."""
    text = stdout.decode("utf-8", errors="replace")
    start = text.find("[")
    if start < 0:
        return []
    try:
        data, _ = json.JSONDecoder().raw_decode(text, start)
    except (ValueError, RecursionError):
        return []
    if not isinstance(data, list):
        return []
    out = []
    for item in data[:MAX_RECORDS]:
        item = as_dict(item)
        if s(item.get("type"), 10) in _TYPES:
            out.append(item)
    return out


def _ip(v: Any) -> str | None:
    x = s(v, 64)
    if not x:
        return None
    try:
        return str(ipaddress.ip_address(x))
    except ValueError:
        return None


class DnsRecon(Module):
    name = "infra.dnsrecon"
    title = "dnsrecon standard enumeration (active)"
    description = (
        "SOA/NS/MX/A/AAAA/TXT and common SRV records via dnsrecon -t std, queried at the target's "
        "own name servers (SRV word list = light brute force, hence active)."
    )
    category = "infra"
    input_types = frozenset({"domain"})
    output_types = frozenset({"domain", "ip"})
    level = "active"
    hosts = ()  # the sandboxed binary talks DNS itself; ctx.http is not used
    requires_bins = ("dnsrecon",)
    timeout = 300.0
    catalog_refs = ()

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        dom = safe_arg(entity.value)
        threads = opt_int(ctx, n, "threads", 4, 1, 10)
        argv = [
            "dnsrecon",
            "-t",
            "std",
            "-d",
            dom,
            "--lifetime",
            "3",
            "--threads",
            str(threads),
            "--disable_check_recursion",
            "--disable_check_bindversion",
            "--disable_check_nxdomain",
            "-j",
            "/dev/stdout",
        ]
        res = await ctx.run_bin(argv, timeout=self.timeout - 30, network=True)
        if res.timed_out:
            yield warn("dnsrecon timed out; it writes its JSON only at the end, results may be missing")
        if res.returncode != 0 and not res.stdout:
            raise ModuleError(
                f"dnsrecon failed (exit {res.returncode}): {res.stderr[-300:].decode('utf-8', 'replace')}"
            )
        ev = await ctx.save_evidence(res.stdout, content_type="application/json", note=f"{n}: -j output")
        yield ev
        e = ev.sha256
        records = parse_records(res.stdout)
        if res.stdout.strip() and not records:
            yield warn("dnsrecon: no records could be parsed from its output")
        seen: set[str] = set()
        txt: list[str] = []

        def once(x: Entity | None) -> Entity | None:
            if x is None or x.id in seen:
                return None
            seen.add(x.id)
            return x

        for r in records:
            typ = s(r.get("type"), 10)
            if typ in ("TXT", "SPF"):
                t = s(r.get("strings"), 2000)
                if t and len(txt) < 100:
                    txt.append(t)
                continue
            if typ in ("A", "AAAA", "CNAME"):
                host = mk("domain", s(r.get("name"), 300), n, evidence=e)
            elif typ == "SRV":
                host = mk("domain", s(r.get("target"), 300), n, evidence=e)
            elif typ == "NS":
                host = mk("domain", s(r.get("target"), 300), n, evidence=e)
            elif typ == "MX":
                host = mk("domain", s(r.get("exchange"), 300), n, evidence=e)
            else:  # SOA
                host = mk("domain", s(r.get("mname"), 300), n, evidence=e)
            if host is None:
                continue
            if typ in ("A", "AAAA", "CNAME") and not is_subdomain(host.value, dom):
                continue  # dnsrecon only asks for names under the target; anything else is noise
            if once(host):
                yield host
            if typ == "NS":
                yield rel(entity, host, "name_server", n, via="dnsrecon")
            elif typ == "MX":
                yield rel(entity, host, "mail_handled_by", n, via="dnsrecon")
            elif typ == "SRV":
                srv_name = s(r.get("name"), 300)
                port = s(r.get("port"), 6)
                yield rel(entity, host, "links_to", n, via="dnsrecon", srv=srv_name, port=port)
            elif typ == "SOA":
                yield rel(entity, host, "name_server", n, via="dnsrecon", soa_mname=True)
            elif host.value != dom and is_subdomain(host.value, dom):
                yield rel(host, entity, "subdomain_of", n, via="dnsrecon")
            if typ == "CNAME":
                target = mk("domain", s(r.get("address"), 300), n, evidence=e)
                if target and once(target):
                    yield target
                if target:
                    yield rel(host, target, "links_to", n, via="dnsrecon", cname=True)
                continue
            addr = _ip(r.get("address"))
            ip = mk("ip", addr, n, evidence=e) if addr else None
            if ip:
                if once(ip):
                    yield ip
                yield rel(host, ip, "resolves_to", n, via="dnsrecon")
        if txt:
            upd = mk("domain", dom, n, evidence=e, dnsrecon_txt=txt)
            if upd:
                yield upd
