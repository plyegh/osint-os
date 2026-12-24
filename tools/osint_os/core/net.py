"""Policy-enforcing async HTTP client and DNS resolver handed to modules via Context.

HTTP: allowlist (Module.hosts ∪ target host for level >= direct), SSRF guard (static + DNS +
connect-time pinning: direct connections resolve once inside the network backend, refuse the
connection unless every address is public and connect to the vetted IP before any byte is sent,
see ``netguard``; plus a post-connect peer check), manual redirects (re-checked, max 5), TLS
verification always on, no cookie persistence, bounded streaming + bounded decompression,
per-host token bucket (process-wide), global semaphore, fixed OSINT OS User-Agent.
"""
from __future__ import annotations

import asyncio
import email.utils
import http.cookiejar
import ssl
import time
import zlib
from collections.abc import Mapping
from typing import Any

import dns.asyncresolver
import dns.exception
import dns.resolver
import dns.reversename
import httpx

from ..config import Config
from . import ratelimit
from .egress import EgressPolicy, check_connect_addr, parse_ip_literal
from .entities import InvalidEntity, normalize
from .module import EgressDenied, HttpResponse, ModuleError
from .netguard import GuardedBackend, Resolver, guarded_transport, system_resolve

_REDIRECTS = {301, 302, 303, 307, 308}
RETRY_STATUSES = frozenset({429, 503})
MAX_RETRIES = 2              # at most 3 attempts per request
MAX_RETRY_WAIT = 30.0        # never sleep longer than this for one retry (seconds)
_BUDGET_MARGIN = 5.0         # keep this much of the module time budget after a retry wait
_FORBIDDEN_HEADERS = {"host", "user-agent", "accept-encoding", "content-length", "transfer-encoding",
                      "connection", "proxy-authorization", "te", "upgrade"}
_SAFE_CROSS_HOST_HEADERS = {"accept", "accept-language"}
DNS_RDTYPES = frozenset({"A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", "PTR", "SRV",
                         "DS", "DNSKEY", "HTTPS", "SVCB", "TLSA", "NAPTR"})


class _NoCookies(http.cookiejar.DefaultCookiePolicy):
    def set_ok(self, cookie: http.cookiejar.Cookie, request: Any) -> bool:
        return False

    def return_ok(self, cookie: http.cookiejar.Cookie, request: Any) -> bool:
        return False


def _ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()          # system trust store; honours SSL_CERT_FILE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


class SharedNet:
    """Per-run network state shared by every module's client. The rate limit per host is shared by all
    runs of this process."""

    def __init__(self, config: Config, *, transport: httpx.AsyncBaseTransport | None = None,
                 resolve: Resolver = system_resolve) -> None:
        self.config = config
        use_proxy = bool(config.proxy) and transport is None
        kind = (config.proxy_kind or "other") if use_proxy else ""
        self.proxied = kind == "tor"            # Tor resolves names: no local DNS, no peer check
        self.via_proxy = kind == "other"        # other proxy: keep DNS checks, peer unverifiable
        self.semaphore = asyncio.Semaphore(config.concurrency)
        self.limiter = ratelimit.HostRateLimiter(config.rate_per_host, ratelimit.PROCESS_BUCKETS)
        self._transport, self._resolve, self._use_proxy = transport, resolve, use_proxy
        self._client: httpx.AsyncClient | None = None
        self._closed = False
        try:
            resolver = dns.asyncresolver.Resolver()
        except dns.resolver.NoResolverConfiguration:   # no resolv.conf: every lookup fails (offline)
            resolver = dns.asyncresolver.Resolver(configure=False)
        resolver.lifetime = config.dns_timeout
        self.resolver = resolver
        self.dns_semaphore = asyncio.Semaphore(config.concurrency)

    @property
    def client(self) -> httpx.AsyncClient:
        """Made at the first request: a run of offline modules needs none."""
        if self._client is None:
            if self._closed:
                raise RuntimeError("the network of this run is closed")
            self._client = self._make_client()
        return self._client

    def _make_client(self) -> httpx.AsyncClient:
        config, transport, use_proxy = self.config, self._transport, self._use_proxy
        tls = _ssl_context()
        limits = httpx.Limits(max_connections=config.concurrency * 2, max_keepalive_connections=8)
        if transport is None and not use_proxy:
            # Direct: pin every connection to addresses vetted at connect time (anti-rebinding).
            transport = guarded_transport(GuardedBackend(check_connect_addr, resolve=self._resolve),
                                          verify=tls, limits=limits)
        client = httpx.AsyncClient(
            verify=tls, proxy=config.proxy if use_proxy else None,
            transport=transport, trust_env=False, follow_redirects=False, http2=False,
            timeout=httpx.Timeout(config.timeout, connect=config.connect_timeout), limits=limits)
        # httpx copies cookie jars passed to the constructor, so set the policy on its own jar
        client.cookies.jar.set_policy(_NoCookies())
        return client

    async def aclose(self) -> None:
        self._closed = True
        if self._client is not None:
            await self._client.aclose()


def _server_addr(resp: httpx.Response) -> object:
    stream = resp.extensions.get("network_stream")
    if stream is None:
        return None
    try:
        return stream.get_extra_info("server_addr")
    except Exception:  # noqa: BLE001 - any failure means "unknown" -> fail closed
        return None


async def _read_capped(resp: httpx.Response, max_bytes: int) -> tuple[bytes, bool]:
    enc = resp.headers.get("content-encoding", "").strip().lower()
    dec = None
    if enc in ("gzip", "x-gzip"):
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
    elif enc == "deflate":
        dec = zlib.decompressobj(zlib.MAX_WBITS)
    out = bytearray()
    async for chunk in resp.aiter_raw():
        if dec is None:
            out += chunk
        else:
            data = chunk
            try:
                while data and len(out) <= max_bytes:
                    out += dec.decompress(data, max_bytes + 1 - len(out))
                    data = dec.unconsumed_tail
            except zlib.error as e:
                raise ModuleError(f"bad {enc} body: {e}") from e
        if len(out) > max_bytes:
            return bytes(out[:max_bytes]), True
    if dec is not None and len(out) <= max_bytes:
        out += dec.flush(max_bytes + 1 - len(out))
    if len(out) > max_bytes:
        return bytes(out[:max_bytes]), True
    return bytes(out), False


def retry_after_seconds(value: str | None, *, attempt: int, now: float | None = None) -> float:
    """Seconds to wait before retry ``attempt`` (1-based): the server's ``Retry-After``
    (delta-seconds or HTTP-date) when valid, else exponential back-off 1 s, 2 s, ...
    Negative/garbage values fall back to the back-off; the result is not capped here."""
    default = float(2 ** (attempt - 1))
    v = (value or "").strip()
    if not v or len(v) > 64:
        return default
    if v.isascii() and v.isdigit():
        return float(int(v[:10]))
    try:
        when = email.utils.parsedate_to_datetime(v)
    except (TypeError, ValueError, IndexError, OverflowError):
        return default
    if when is None or when.tzinfo is None:
        return default
    return max(0.0, when.timestamp() - (time.time() if now is None else now))


class _Answers:
    """Remembers whether anything answered: a module that swallows every failed lookup must not end
    ``ok`` (the runtime checks this, contract C1)."""

    def __init__(self) -> None:
        self.answered = 0
        self.failure: ModuleError | None = None

    def failed(self, err: ModuleError) -> ModuleError:
        if err.code in ("offline", "timeout"):
            self.failure = err
        return err


def connection_error(host: str, e: httpx.HTTPError) -> ModuleError:
    """What went wrong, in words, with the contract's error code."""
    if isinstance(e, httpx.TimeoutException):
        return ModuleError(f"{host} did not answer in time", code="timeout")
    if isinstance(e, httpx.ProxyError):
        return ModuleError(f"cannot reach {host}: the proxy (Tor) did not connect", code="offline")
    if isinstance(e, httpx.ConnectError):
        if "certificate" in str(e).lower() or "ssl" in str(e).lower():
            return ModuleError(f"no secure connection to {host}: its certificate or TLS was not accepted")
        return ModuleError(f"cannot reach {host}: the connection failed", code="offline")
    if isinstance(e, httpx.NetworkError):
        return ModuleError(f"the connection to {host} was lost", code="offline")
    return ModuleError(f"request to {host} failed: {type(e).__name__}")


class PolicyHttpClient(_Answers):
    """Implements module.HttpClient for one module in one run.

    429/503 answers are retried at most ``MAX_RETRIES`` times, honouring ``Retry-After`` up to
    ``MAX_RETRY_WAIT`` seconds, and only while the wait still fits in the module's time budget
    (``deadline``, a ``time.monotonic()`` value set by the runtime when the module starts).
    Otherwise the 429/503 response is returned to the module unchanged."""

    def __init__(self, shared: SharedNet, policy: EgressPolicy, rate_per_host: float,
                 *, deadline: float | None = None) -> None:
        super().__init__()
        self._shared = shared
        self.policy = policy
        self._rate = rate_per_host
        self.deadline = deadline
        self._sleep = asyncio.sleep

    async def get(self, url: str, *, params: Mapping[str, str] | None = None,
                  headers: Mapping[str, str] | None = None, max_bytes: int = 10_000_000,
                  timeout: float = 30.0) -> HttpResponse:
        return await self._request("GET", url, params=params, headers=headers,
                                   max_bytes=max_bytes, timeout=timeout)

    async def post(self, url: str, *, data: Any = None, json: Any = None,
                   headers: Mapping[str, str] | None = None, max_bytes: int = 10_000_000,
                   timeout: float = 30.0) -> HttpResponse:
        return await self._request("POST", url, data=data, json=json, headers=headers,
                                   max_bytes=max_bytes, timeout=timeout)

    def _headers(self, headers: Mapping[str, str] | None) -> dict[str, str]:
        out: dict[str, str] = {}
        for k, v in (headers or {}).items():
            k, v = str(k), str(v)
            if k.lower() in _FORBIDDEN_HEADERS or any(c in k + v for c in "\r\n\0"):
                raise EgressDenied(f"{self.policy.module}: header {k!r} not allowed")
            out[k] = v
        out["User-Agent"] = self._shared.config.user_agent
        out["Accept-Encoding"] = "gzip, deflate"
        return out

    async def _request(self, method: str, url: str, *, params: Mapping[str, str] | None = None,
                       headers: Mapping[str, str] | None = None, data: Any = None, json: Any = None,
                       max_bytes: int, timeout: float) -> HttpResponse:
        cfg = self._shared.config
        max_bytes = max(1, min(int(max_bytes), cfg.max_body_bytes))
        timeout = max(1.0, min(float(timeout), 300.0))
        u = self.policy.check_url(url)
        if params:
            u = u.copy_merge_params(dict(params))
        hdrs = self._headers(headers)
        attempt = 0
        while True:
            try:
                async with asyncio.timeout(timeout), self._shared.semaphore:
                    resp = await self._follow(method, u, dict(hdrs), data, json, max_bytes, timeout)
            except TimeoutError as e:
                raise self.failed(ModuleError(f"{u.host} did not answer within {timeout:.0f} seconds",
                                              code="timeout")) from e
            except httpx.HTTPError as e:
                raise self.failed(connection_error(u.host, e)) from e
            except ModuleError as e:
                self.failed(e)
                raise
            self.answered += 1
            attempt += 1
            wait = self._retry_wait(resp, attempt)
            if wait is None:
                return resp
            await self._sleep(wait)      # outside the global semaphore

    def _retry_wait(self, resp: HttpResponse, attempt: int) -> float | None:
        if resp.status not in RETRY_STATUSES or attempt > MAX_RETRIES:
            return None
        wait = retry_after_seconds(resp.headers.get("retry-after"), attempt=attempt)
        if wait > MAX_RETRY_WAIT:
            return None                  # the server asks for longer than we are willing to wait
        if self.deadline is not None and time.monotonic() + wait + _BUDGET_MARGIN > self.deadline:
            return None                  # would eat the module's time budget
        return wait

    async def _follow(self, method: str, u: httpx.URL, hdrs: dict[str, str], data: Any, json: Any,
                      max_bytes: int, timeout: float) -> HttpResponse:
        first_host = u.host
        for _hop in range(self._shared.config.max_redirects + 1):
            u = self.policy.check_url(u)
            port = u.port or (443 if u.scheme == "https" else 80)
            await self.policy.check_resolved(u.host, port)
            await self._shared.limiter.acquire(u.host, self._rate)
            if u.host != first_host:
                hdrs = {k: v for k, v in hdrs.items()
                        if k.lower() in _SAFE_CROSS_HOST_HEADERS | {"user-agent", "accept-encoding"}}
            req = self._shared.client.build_request(method, u, headers=hdrs, data=data, json=json,
                                                    timeout=timeout)
            resp = await self._shared.client.send(req, stream=True)
            self._shared.client.cookies.clear()     # belt and braces: never persist cookies
            try:
                self.policy.check_peer(_server_addr(resp))
                location = resp.headers.get("location")
                if resp.status_code in _REDIRECTS and location:
                    try:
                        nxt = u.join(location)
                    except httpx.InvalidURL as e:
                        raise EgressDenied(f"{self.policy.module}: invalid redirect target") from e
                    if u.scheme == "https" and nxt.scheme != "https":
                        raise EgressDenied(f"{self.policy.module}: refusing https -> {nxt.scheme} "
                                           f"redirect from {u.host}")
                    if resp.status_code == 303 or (resp.status_code in (301, 302) and method == "POST"):
                        method, data, json = "GET", None, None
                    if nxt.host != first_host:
                        data = json = None      # never replay a request body to another host
                    u = nxt
                    continue
                body, truncated = await _read_capped(resp, max_bytes)
                headers = {k.lower(): ", ".join(resp.headers.get_list(k)) for k in resp.headers.keys()}
                return HttpResponse(status=resp.status_code, url=str(u), headers=headers,
                                    content=body, truncated=truncated)
            finally:
                await resp.aclose()
        raise EgressDenied(f"{self.policy.module}: more than {self._shared.config.max_redirects} redirects")


class PolicyDnsResolver(_Answers):
    """Implements module.DnsResolver. NXDOMAIN / no such record -> []; no answer at all (SERVFAIL,
    no name server, time-out) -> ModuleError(code="offline"), so that "could not ask" is never
    stored as "does not exist"."""

    def __init__(self, shared: SharedNet, module: str) -> None:
        super().__init__()
        self._shared = shared
        self._module = module

    async def resolve(self, name: str, rdtype: str) -> list[str]:
        rdtype = str(rdtype).upper()
        if self._shared.config.net_mode == "tor":
            # dnspython would query the system resolvers directly and leak the lookup outside Tor.
            raise EgressDenied(f"{self._module}: DNS lookups are disabled in Tor mode (would bypass Tor)")
        if rdtype not in DNS_RDTYPES:
            raise ModuleError(f"DNS record type {rdtype!r} not allowed", code="bad_input")
        if rdtype == "PTR" and parse_ip_literal(name) is not None:
            qname = dns.reversename.from_address(name.strip("[]")).to_text()
        else:
            try:
                qname = normalize("domain", name.rstrip(".")) + "."
            except InvalidEntity as e:
                raise ModuleError(f"invalid DNS name {name!r}", code="bad_input") from e
        try:
            async with self._shared.dns_semaphore:
                answer = await self._shared.resolver.resolve(qname, rdtype, raise_on_no_answer=False)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.YXDOMAIN):
            self.answered += 1
            return []
        except (dns.resolver.NoNameservers, dns.exception.Timeout, OSError) as e:
            raise self.failed(ModuleError(
                f"no name server answered for {qname.rstrip('.')} ({rdtype}): no internet connection, or the "
                "domain's own name servers are down", code="offline")) from e
        except dns.exception.DNSException as e:
            raise ModuleError(f"DNS error for {qname} {rdtype}: {type(e).__name__}") from e
        self.answered += 1
        return [rr.to_text() for rr in answer] if answer.rrset is not None else []
