"""Helpers for media modules that hand a URL to a networked, sandboxed downloader (yt-dlp,
gallery-dl) in *metadata-only* mode.

The sandbox shares the host network namespace (core/sandbox.py, review L-10), so a tool given
``http://127.0.0.1:<port>/`` or a name that resolves to a private address could reach local
listeners. :func:`check_public_target` refuses such targets before the tool starts:

* IP-literal hosts must be globally routable;
* ``localhost`` / ``*.localhost`` / ``*.local`` / ``*.internal`` / ``*.home.arpa`` are refused;
* names are resolved through ``ctx.dns`` (A + AAAA) and refused unless **every** address is
  public. In Tor mode ``ctx.dns`` is disabled (it would leak the lookup); the tool then reaches
  the network only through the Tor proxy, so the name is resolved at the exit, not locally.

Residual risk (documented): the tool resolves the name again itself (TOCTOU / DNS rebinding) and
may follow redirects or extractor-specific API hosts we do not vet.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from urllib.parse import urlsplit

from ...core.entities import InvalidEntity, normalize
from ...core.module import Context, EgressDenied, ModuleError

_LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa", ".lan", ".intranet")
_URL_RE = re.compile(r"https?://[^\s<>\"'`\\\x00-\x1f\x7f]{1,2000}", re.IGNORECASE)
_TRAIL = ".,;:!?)]}'\">*_"


def target_url(value: str) -> str:
    """Normalised http(s) URL that is safe as a single argv element after ``--``."""
    try:
        url = normalize("url", value)
    except InvalidEntity as e:
        raise ModuleError("input is not an http(s) URL", code="bad_input") from e
    if url.startswith("-") or any(c in url for c in ("\x00", "\n", "\r", " ")):
        raise ModuleError("refusing unsafe URL value", code="bad_input")
    return url


def _global(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr.strip().strip("[]").split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


async def check_public_target(ctx: Context, url: str) -> None:
    host = (urlsplit(url).hostname or "").lower().rstrip(".")
    if not host:
        raise ModuleError("URL has no host", code="bad_input")
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip:
        if not _global(host):
            raise ModuleError("refusing non-public address (loopback/private/link-local)", code="blocked")
        return
    if host == "localhost" or host.endswith(_LOCAL_SUFFIXES) or "." not in host:
        raise ModuleError("refusing local host name", code="blocked")
    addrs: list[str] = []
    try:
        for rdtype in ("A", "AAAA"):
            addrs += await ctx.dns.resolve(host, rdtype)
    except EgressDenied:
        ctx.log("info", "DNS pre-check skipped (Tor mode: the tool resolves through the Tor proxy)")
        return
    if not addrs:
        raise ModuleError(f"{host} does not resolve", code="bad_input")
    if not all(_global(a) for a in addrs):
        raise ModuleError(f"refusing {host}: it resolves to a non-public address", code="blocked")


def urls_in_text(text: str, limit: int) -> Iterator[str]:
    """Yield distinct http(s) URLs found in untrusted free text (bounded)."""
    seen: set[str] = set()
    for m in _URL_RE.finditer(text[:200_000]):
        u = m.group(0).rstrip(_TRAIL)
        if u in seen:
            continue
        seen.add(u)
        yield u
        if len(seen) >= limit:
            return
