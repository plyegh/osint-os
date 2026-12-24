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
provides the ``/proc/self/fd/1`` link; stdout is otherwise unused by dnsrecon 1.6.3). It exits 0
when no name server answers; the ``ERROR`` lines on stderr tell that apart from an empty zone.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import AsyncIterator
from typing import Any

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._common import (
    as_dict,
    clip,
    info,
    is_subdomain,
    mk,
    opt_int,
    rel,
    s,
    safe_arg,
    tool_error_code,
    tool_failed,
    warn,
)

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


def _errors(stderr: bytes) -> list[str]:
    lines = stderr[:1_000_000].decode("utf-8", "replace").splitlines()
    return [clip(x.split(" ERROR ", 1)[1], 300) for x in lines if " ERROR " in x][:50]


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
    title_ko = "dnsrecon 표준 조사 (능동)"
    description = (
        "SOA/NS/MX/A/AAAA/TXT and common SRV records via dnsrecon -t std, queried at the target's "
        "own name servers (SRV word list = light brute force, hence active)."
    )
    description_ko = (
        "dnsrecon으로 대상의 네임서버에 SOA, NS, MX, A, AAAA, TXT와 흔한 SRV 레코드를 직접 "
        "질의합니다. SRV 이름을 대입하므로 능동 단계입니다."
    )
    category = "infra"
    input_types = frozenset({"domain"})
    output_types = frozenset({"domain", "ip"})
    level = "active"
    hosts = ()  # the sandboxed binary talks DNS itself; ctx.http is not used
    requires_bins = ("dnsrecon",)
    timeout = 300.0
    resolves_target = True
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
        records = parse_records(res.stdout)
        if not records:
            if res.timed_out or res.returncode != 0:
                raise tool_failed("dnsrecon", res)
            errors = _errors(res.stderr)
            text = "\n".join(errors)
            if errors and "NXDOMAIN" not in text and "does not exist" not in text:
                code = tool_error_code(text)
                shown = next((x for x in errors if tool_error_code(x) == code), errors[0])
                raise ModuleError(f"dnsrecon got no records: {shown}", code=code)
            if len(res.stdout.strip()) > 2 and b"ScanInfo" not in res.stdout:
                raise ModuleError("dnsrecon: no records could be parsed from its output")
            yield info("dnsrecon: no records for this name", "no_result")
            return
        if res.timed_out:
            yield warn("dnsrecon timed out; it writes its JSON only at the end, results may be missing")
        ev = await ctx.save_evidence(res.stdout, content_type="application/json", note=f"{n}: -j output")
        yield ev
        e = ev.sha256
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
