"""Egress policy + SSRF guard shared by the real HTTP client and the test fakes."""
from __future__ import annotations

import asyncio
import ipaddress
import socket
from dataclasses import dataclass, field

import httpx

from .entities import LEVEL_ORDER, Entity
from .module import EgressDenied, Module, ModuleError

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

_NAT64 = ipaddress.ip_network("64:ff9b::/96")
# Names that only exist inside a private network (RFC 6762, RFC 8375, ICANN "internal", common habits).
LOCAL_SUFFIXES = (".localhost", ".local", ".localdomain", ".internal", ".lan", ".home.arpa",
                  ".intranet", ".private", ".corp", ".home")


def lookup_failed(host: str) -> ModuleError:
    """The name lookup before a connection failed. Not a policy refusal: the resolver cannot be
    reached, or (it does not say which) the name does not exist."""
    return ModuleError(f"cannot reach {host}: its name could not be looked up (no internet connection, or "
                       "there is no such host)", code="offline")


def is_public_ip(ip: IPAddress) -> bool:
    """True only for globally routable unicast addresses (also checks embedded IPv4)."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip in _NAT64:   # well-known NAT64 prefix: judge the embedded IPv4 address
            return is_public_ip(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
        for embedded in (ip.ipv4_mapped, ip.sixtofour, ip.teredo[1] if ip.teredo else None):
            if embedded is not None and not is_public_ip(embedded):
                return False
    return not (ip.is_multicast or not ip.is_global or ip.is_unspecified or ip.is_reserved
                or getattr(ip, "is_site_local", False))


def parse_ip_literal(host: str) -> IPAddress | None:
    """Return the address if ``host`` is any form of IP literal (incl. legacy forms like
    ``2130706433`` or ``0x7f.1`` that resolvers accept), else None."""
    h = host.strip("[]")
    try:
        return ipaddress.ip_address(h)
    except ValueError:
        pass
    try:
        return ipaddress.IPv4Address(socket.inet_aton(h))
    except OSError:
        return None


def url_host(url: httpx.URL) -> str:
    """Host in ASCII (punycode), the form of scopes and ``domain`` entities; ``.host`` decodes it."""
    return url.raw_host.decode("ascii")


def target_host(entity: Entity | None) -> str | None:
    if entity is None:
        return None
    if entity.type in ("domain", "ip"):
        return entity.value
    if entity.type in ("url", "account") and entity.value.startswith(("http://", "https://")):
        return url_host(httpx.URL(entity.value)) or None
    if entity.type == "email":
        return entity.value.rpartition("@")[2]
    return None


@dataclass(frozen=True, slots=True)
class EgressPolicy:
    module: str
    hosts: frozenset[str]                       # declared third-party hosts ("*.x" allowed)
    target: str | None = None                   # target host (only for level >= direct)
    target_port: int | None = None
    allowed_ports: frozenset[int] = field(default_factory=lambda: frozenset({80, 443}))
    proxied: bool = False                       # Tor SOCKS proxy: no local DNS, no peer check
    via_proxy: bool = False                     # other (opt-in) proxy: DNS check, peer unverifiable

    @classmethod
    def for_module(cls, module: type[Module], entity: Entity | None, *, allowed_ports: tuple[int, ...]
                   = (80, 443), proxied: bool = False, via_proxy: bool = False) -> EgressPolicy:
        tgt, tport = None, None
        if LEVEL_ORDER[module.level] >= LEVEL_ORDER["direct"]:
            tgt = target_host(entity)
            if tgt and entity is not None and entity.type in ("url", "account"):
                tport = httpx.URL(entity.value).port
        return cls(module=module.name, hosts=frozenset(h.lower().rstrip(".") for h in module.hosts),
                   target=tgt, target_port=tport, allowed_ports=frozenset(allowed_ports),
                   proxied=proxied, via_proxy=via_proxy)

    def host_allowed(self, host: str) -> bool:
        host = host.lower().rstrip(".")
        for pattern in self.hosts:
            if pattern == "*":          # any public host: core/webpage.py only, no module of the registry
                return True
            if pattern.startswith("*."):
                if host.endswith(pattern[1:]):
                    return True
            elif host == pattern:
                return True
        if self.target:
            # the target itself, and (for domains) its own sub-domains, e.g. example.com -> www.
            return host == self.target or (not _is_ip(self.target) and host.endswith("." + self.target))
        return False

    def check_url(self, url: str | httpx.URL) -> httpx.URL:
        """Static checks (no DNS): scheme, host allowlist, IP literals, local names, ports."""
        try:
            u = httpx.URL(url)
        except (httpx.InvalidURL, TypeError, ValueError) as e:
            raise EgressDenied(f"{self.module}: invalid URL") from e
        if u.scheme not in ("http", "https"):
            raise EgressDenied(f"{self.module}: scheme {u.scheme!r} not allowed")
        if u.userinfo:
            raise EgressDenied(f"{self.module}: credentials in URL are not allowed")
        host = url_host(u).lower().rstrip(".")
        if not host:
            raise EgressDenied(f"{self.module}: URL has no host")
        ip = parse_ip_literal(host)
        if ip is not None:
            if not is_public_ip(ip):
                raise EgressDenied(f"{self.module}: non-public address {ip} refused (SSRF guard)")
            if str(ip) != host.strip("[]"):
                raise EgressDenied(f"{self.module}: obfuscated IP literal {host!r} refused")
        elif "." not in host or host == "localhost" or host.endswith(LOCAL_SUFFIXES):
            raise EgressDenied(f"{self.module}: local host name {host!r} refused (SSRF guard)")
        if not self.host_allowed(host):
            raise EgressDenied(f"{self.module}: host {host!r} is not declared in Module.hosts"
                               + ("" if self.target else " (and the module may not contact the target)"))
        port = u.port or (443 if u.scheme == "https" else 80)
        if port not in self.allowed_ports and not (port == self.target_port and host == self.target):
            raise EgressDenied(f"{self.module}: port {port} not allowed")
        return u

    async def check_resolved(self, host: str, port: int) -> None:
        """Early DNS check (skipped behind the Tor proxy to avoid DNS leaks). Direct connections
        are additionally pinned to vetted addresses at connect time (``netguard``); behind a
        non-Tor proxy this check is the only resolution-based guard."""
        if self.proxied or parse_ip_literal(host) is not None:
            return
        loop = asyncio.get_running_loop()
        try:
            infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as e:
            raise lookup_failed(host) from e
        if not infos:
            raise EgressDenied(f"{self.module}: {host!r} did not resolve")
        for info in infos:
            ip = ipaddress.ip_address(str(info[4][0]).split("%")[0])
            if not is_public_ip(ip):
                raise EgressDenied(f"{self.module}: {host!r} resolves to non-public {ip} (SSRF guard)")

    def check_peer(self, addr: object) -> None:
        """Verify the actual connected peer (belt and braces after the connect-time check in
        ``netguard``). Fails closed. Behind a proxy the peer is the proxy itself."""
        if self.proxied or self.via_proxy:
            return
        if not (isinstance(addr, tuple) and addr):
            raise EgressDenied(f"{self.module}: cannot verify peer address; aborting")
        try:
            ip = ipaddress.ip_address(str(addr[0]).split("%")[0])
        except ValueError as e:
            raise EgressDenied(f"{self.module}: bad peer address") from e
        if not is_public_ip(ip):
            raise EgressDenied(f"{self.module}: connected peer {ip} is not public (DNS rebinding?)")


def check_connect_addr(host: str, ip: IPAddress) -> None:
    """Connect-time SSRF guard used by ``netguard.GuardedBackend`` for direct connections:
    every address a name resolves to, and the connected peer, must be public."""
    if not is_public_ip(ip):
        raise EgressDenied(f"egress: {host!r} resolves to non-public {ip} (SSRF / DNS rebinding guard)")


def _is_ip(host: str) -> bool:
    return parse_ip_literal(host) is not None
