"""Connect-time network guards (role ⑤), used below httpx so that checks run **before any
request byte is written**.

* :class:`GuardedBackend` — an ``httpcore.AsyncNetworkBackend`` wrapper. ``connect_tcp`` resolves
  the host itself, hands every resolved address to ``check_addr`` (all must pass, fail closed),
  then connects to a *vetted IP literal*. httpcore keeps SNI and certificate verification bound to
  the original host name (``server_hostname`` comes from the request origin, not from the
  stream), and the ``Host`` header comes from the URL, so TLS still authenticates the name. An
  optional ``after_connect`` hook sees the connected stream before it is returned to httpcore.
  This closes the DNS-rebinding window of check-then-connect (review M-6).
* :func:`guarded_transport` — an ``httpx.AsyncHTTPTransport`` whose pool uses such a backend.
* :func:`tcp_socket_uid` — owner uid of a local TCP socket from ``/proc/net/tcp{,6}`` (used to
  verify who is listening behind a loopback port, review M-4).
"""
from __future__ import annotations

import asyncio
import ipaddress
import socket
import typing
from collections.abc import Awaitable, Callable, Iterable
from pathlib import Path

import httpcore
import httpx

from .egress import IPAddress, parse_ip_literal
from .module import EgressDenied

Resolver = Callable[[str, int], Awaitable[list[str]]]
AddrCheck = Callable[[str, IPAddress], None]          # (host, ip) -> None or raise EgressDenied
AfterConnect = Callable[[httpcore.AsyncNetworkStream], None]


async def system_resolve(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as e:
        raise EgressDenied(f"cannot resolve {host!r}: {e}") from e
    out: list[str] = []
    for info in infos:
        a = str(info[4][0]).split("%")[0]
        if a not in out:
            out.append(a)
    return out


class GuardedBackend(httpcore.AsyncNetworkBackend):
    def __init__(self, check_addr: AddrCheck, *, resolve: Resolver = system_resolve,
                 inner: httpcore.AsyncNetworkBackend | None = None,
                 after_connect: AfterConnect | None = None) -> None:
        self._check = check_addr
        self._resolve = resolve
        self._inner = inner if inner is not None else httpcore.AnyIOBackend()
        self._after = after_connect

    async def _vetted(self, host: str) -> list[str]:
        lit = parse_ip_literal(host)
        if lit is not None:
            if str(lit) != host.strip("[]"):
                raise EgressDenied(f"obfuscated IP literal {host!r} refused")
            self._check(host, lit)
            return [str(lit)]
        addrs = await self._resolve(host, 0)
        if not addrs:
            raise EgressDenied(f"{host!r} did not resolve")
        out: list[str] = []
        for a in addrs:
            try:
                ip = ipaddress.ip_address(a.split("%")[0])
            except ValueError as e:
                raise EgressDenied(f"{host!r} resolved to an invalid address") from e
            self._check(host, ip)                  # every address must pass (fail closed)
            out.append(str(ip))
        return out

    async def connect_tcp(self, host: str, port: int, timeout: float | None = None,
                          local_address: str | None = None,
                          socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None
                          ) -> httpcore.AsyncNetworkStream:
        addrs = await self._vetted(host)
        last: Exception | None = None
        for ip in addrs:
            try:
                stream = await self._inner.connect_tcp(ip, port, timeout=timeout,
                                                       local_address=local_address,
                                                       socket_options=socket_options)
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as e:
                last = e
                continue
            try:
                peer = stream.get_extra_info("server_addr")
                if not (isinstance(peer, tuple) and peer):
                    raise EgressDenied(f"cannot verify peer address for {host!r}")
                self._check(host, ipaddress.ip_address(str(peer[0]).split("%")[0]))
                if self._after is not None:
                    self._after(stream)
            except BaseException:
                await stream.aclose()
                raise
            return stream
        assert last is not None  # nosec B101 - addrs is never empty here
        raise last

    async def connect_unix_socket(self, path: str, timeout: float | None = None,
                                  socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None
                                  ) -> httpcore.AsyncNetworkStream:
        raise EgressDenied("unix sockets are not allowed")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class _GuardedTransport(httpx.AsyncHTTPTransport):
    def __init__(self, backend: httpcore.AsyncNetworkBackend, *, verify: typing.Any,
                 limits: httpx.Limits) -> None:
        super().__init__(verify=verify, trust_env=False, limits=limits, http1=True, http2=False)
        # Same pool httpx would build, plus our network backend (httpx has no public knob).
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=httpx.create_ssl_context(verify=verify, trust_env=False),
            max_connections=limits.max_connections,
            max_keepalive_connections=limits.max_keepalive_connections,
            keepalive_expiry=limits.keepalive_expiry,
            http1=True, http2=False, network_backend=backend)


def guarded_transport(backend: httpcore.AsyncNetworkBackend, *, verify: typing.Any = True,
                      limits: httpx.Limits | None = None) -> httpx.AsyncHTTPTransport:
    return _GuardedTransport(backend, verify=verify, limits=limits or httpx.Limits())


# --------------------------------------------------------------------------- /proc/net/tcp
_LISTEN, _ESTABLISHED = "0A", "01"


def _hex_addr(field: str) -> tuple[IPAddress, int]:
    """Decode ``0100007F:2CAA`` / 32-hex-digit IPv6 (both host byte order per 32-bit word)."""
    a, p = field.split(":")
    raw = bytes.fromhex(a)
    if len(raw) == 4:
        ip: IPAddress = ipaddress.IPv4Address(raw[::-1])
    elif len(raw) == 16:
        ip = ipaddress.IPv6Address(b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4)))
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
    else:
        raise ValueError("bad address")
    return ip, int(p, 16)


def tcp_sockets(proc: Path = Path("/proc")) -> Iterable[tuple[IPAddress, int, IPAddress, int, str, int]]:
    """Yield ``(local_ip, local_port, remote_ip, remote_port, state, uid)`` for every TCP
    socket in our network namespace (IPv4-mapped IPv6 addresses are folded to IPv4)."""
    for name in ("tcp", "tcp6"):
        try:
            lines = (proc / "net" / name).read_text(encoding="ascii", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines[1:]:
            f = line.split()
            if len(f) < 8:
                continue
            try:
                lip, lport = _hex_addr(f[1])
                rip, rport = _hex_addr(f[2])
                yield lip, lport, rip, rport, f[3].upper(), int(f[7])
            except ValueError:
                continue


def tcp_socket_uid(local: tuple[str, int], remote: tuple[str, int], *,
                   proc: Path = Path("/proc")) -> int | None:
    """Owner uid of the socket whose local end is ``local`` and remote end is ``remote``.

    Called with ``local`` = the server address we connected to and ``remote`` = our own client
    address, this returns the uid of the *server* side of our connection (an accepted socket
    inherits ``sk_uid`` from the listening socket of the process that created it).
    """
    lip, rip = _norm(local[0]), _norm(remote[0])
    for a, ap, b, bp, state, uid in tcp_sockets(proc):
        if state in (_ESTABLISHED, "02", "03") and a == lip and ap == local[1] \
                and b == rip and bp == remote[1]:
            return uid
    return None


def _norm(addr: str) -> IPAddress:
    ip = ipaddress.ip_address(addr.split("%")[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip
