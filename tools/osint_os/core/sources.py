"""Source check (contract S1): does each outside source still answer, and in the form that we read?

Only a person starts it (CLI, Studio), never the AI gateway. Every source gets one fixed, harmless question
about a public thing (``Module.probe``), one source at a time, through the same egress rules, network mode and
rate limits as a run. Nothing of a case is used and nothing goes into one: the last results are in the user's
state directory. A module that would contact a target is never started.
"""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import os
import re
import stat
import time
import uuid
from collections import Counter
from collections.abc import AsyncIterator, Callable, Iterator, Mapping
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, quote_plus

from ..config import Config, load_config, user_state_dir
from .detect import INVISIBLE, mask_sensitive
from .entities import Entity, Evidence, LogEvent, Relation
from .fsutil import ensure_private_dir, write_private
from .module import EgressDenied, Module, ModuleError, RunEvent
from .registry import default_registry, local_only

if TYPE_CHECKING:
    import httpx

log = logging.getLogger(__name__)

STATES = ("works", "changed", "unreachable", "limited", "needs_key", "skipped")
BAD = frozenset({"changed", "unreachable", "limited"})
ACTORS = frozenset({"cli", "gui"})
MAX_SECONDS = 90.0          # for one source, when the module itself allows more
MAX_FILE = 1 << 20
_END_OF_TIME = 253402300800.0      # year 10000
_FILE, _LOCK = "sources.json", ".sources.lock"
# Code -> (state, what a person reads). ``changed_form`` and ``moved`` add the words of the module.
WHY: dict[str, tuple[str, str]] = {
    "": ("works", ""),
    "touches_target": ("skipped", "it contacts the target itself, so there is nothing harmless to ask"),
    "asks_target_dns": ("skipped", "it sends DNS queries for the name that is looked up"),
    "large_tool": ("skipped", "it runs a large external program"),
    "no_question": ("skipped", "there is no harmless question with a known answer for it"),
    "no_dns_in_tor": ("skipped", "it asks by DNS, which is off in the Tor modes"),
    "needs_key": ("needs_key", "it needs an API key, or does not accept the stored one"),
    "offline": ("unreachable", "no connection"),
    "timeout": ("unreachable", "no answer in time"),
    "no_dns_answer": ("unreachable", "the name server in use has no answer for it"),
    "server_error": ("unreachable", "the source reports a fault of its own"),
    "rate_limited": ("limited", "it takes no more requests from this address at the moment"),
    "refused": ("limited", "it refuses requests from this address"),
    "changed_form": ("changed", "it answered, but not in the form that is read here"),
    "moved": ("changed", "it sends the request on to an address that is not allowed here"),
    "no_result": ("changed", "it answered, but without a result where there has to be one"),
}
# Asked, understood, and nothing there at this moment: these sources only show what is going on now.
_LIVE = frozenset({"not_seen_baltic", "not_heard_adsb"})
# The answer to their question is only facts about the input. Any other source has to give a new item: a few
# facts come out of an answer in a strange form, too.
_FACTS_ONLY = frozenset({"infra.tor_relay", "person.btc_explorer"})


class CheckRunning(RuntimeError):
    """A source check is going on already, here or in another program of this user."""


@contextlib.contextmanager
def no_check() -> Iterator[None]:
    """No source check is going on inside, in no program of this user; ``CheckRunning`` when there is one."""
    from .watch import only_one
    with only_one(ensure_private_dir(user_state_dir()), _LOCK) as free:
        if not free:
            raise CheckRunning("a source check is running already")
        yield


def sources(registry: Mapping[str, type[Module]] | None = None) -> dict[str, type[Module]]:
    """The modules that ask somebody else, by name."""
    reg = registry if registry is not None else default_registry()
    return {name: reg[name] for name in sorted(reg) if not local_only(reg[name])}


# --------------------------------------------------------------------------- what was found last
def _row(name: str, code: str, detail: str, ms: int, at: float) -> dict[str, Any]:
    return {"name": name, "state": WHY[code][0], "code": code, "detail": detail, "ms": ms, "at": at}


def _load() -> dict[str, dict[str, Any]]:
    """The kept rows, each one checked: anything else in the file is left out."""
    try:
        fd = os.open(user_state_dir() / _FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return {}
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return {}
        try:
            raw = json.loads(fh.read(MAX_FILE))
            rows = raw["sources"].items()
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
            log.warning("ignoring an unreadable %s", _FILE)
            return {}
    out = {}
    for name, r in rows:
        if not isinstance(r, dict) or not isinstance(r.get("detail"), str):
            continue
        code, ms, at = r.get("code"), r.get("ms"), r.get("at")
        if isinstance(code, str) and code in WHY and type(ms) is int and 0 <= ms < 10**9 \
                and type(at) in (int, float) and 0 <= at < _END_OF_TIME:        # NaN is in no range
            detail = "".join(c for c in r["detail"][:400].translate(INVISIBLE) if c.isprintable())
            out[name] = _row(name, code, detail, ms, float(at))
    return out


def _save(rows: Mapping[str, Mapping[str, Any]]) -> None:
    write_private(ensure_private_dir(user_state_dir()) / _FILE,
                  json.dumps({"sources": rows}, ensure_ascii=False).encode("utf-8"))


def _named(cls: type[Module], row: Mapping[str, Any] | None) -> dict[str, Any]:
    return {"name": cls.name, "title": cls.title, "title_ko": cls.title_ko,
            **{k: (row or {}).get(k, "" if k in ("code", "detail") else None)
               for k in ("state", "code", "detail", "ms", "at")}}


def last(registry: Mapping[str, type[Module]] | None = None) -> dict[str, Any]:
    """``{checked_at, sources: [...]}``; ``state`` is None for a source that was never checked."""
    kept = _load()
    rows = [_named(cls, kept.get(name)) for name, cls in sources(registry).items()]
    return {"checked_at": max((r["at"] for r in rows if r["at"] is not None), default=None), "sources": rows}


# --------------------------------------------------------------------------- one question
def _skip(cls: type[Module], config: Config, secret: Callable[[str], str | None]) -> str:
    """Why a source is not asked, or ""."""
    if cls.level != "passive":
        return "touches_target"
    if cls.requires_bins:
        return "large_tool"
    if cls.resolves_target:
        return "asks_target_dns"
    if cls.probe is None:
        return "no_question"
    if not cls.hosts and config.net_mode == "tor":
        return "no_dns_in_tor"
    return "needs_key" if any(not secret(k) for k in cls.requires_secrets) else ""


def _denied(message: str) -> str:
    """A refusal of our own network rules: sent on elsewhere, or a name that leads into a private network."""
    return "offline" if re.search(r"non-public|not public|did not resolve|peer address", message) else "moved"


def _hollow(facts: Any) -> bool:
    """A table in which most of the fields stayed empty: the module did not find what it reads."""
    return isinstance(facts, dict) and sum(v is None for v in facts.values()) * 2 > len(facts)


async def _ask(cls: type[Module], config: Config, transport: httpx.AsyncBaseTransport | None,
               secret: Callable[[str], str | None]) -> tuple[str, str]:
    """(code, words of the module) of one question."""
    from .context import RunContext
    from .egress import EgressPolicy
    from .net import PolicyDnsResolver, PolicyHttpClient, SharedNet
    from .sandbox import SandboxLimits

    class Http(PolicyHttpClient):
        status, broken = 0, False

        async def _request(self, *a: Any, **kw: Any) -> Any:
            try:
                resp = await super()._request(*a, **kw)
            except ModuleError:
                self.broken = True
                raise
            self.status = resp.status
            return resp

    class Context(RunContext):
        """Keeps nothing and runs nothing."""
        async def save_evidence(self, data: bytes, *, url: str = "", content_type: str = "",
                                entity_ids: list[str] | None = None, note: str = "") -> Evidence:
            return Evidence(sha256=hashlib.sha256(data).hexdigest(), module=self.module, size=len(data))

        async def run_bin(self, *a: Any, **kw: Any) -> Any:
            raise PermissionError("a source check runs no program")

    assert cls.probe is not None  # nosec B101 - _skip
    entity = Entity(*cls.probe)
    shared = SharedNet(config, transport=transport)
    policy = EgressPolicy.for_module(cls, entity, allowed_ports=config.allowed_ports, proxied=shared.proxied,
                                     via_proxy=shared.via_proxy)
    http = Http(shared, policy, cls.rate_per_host)
    seconds = min(cls.timeout, MAX_SECONDS)
    http.deadline = time.monotonic() + seconds
    resolver = PolicyDnsResolver(shared, cls.name)
    ctx = Context(case_id="", module=cls, level_max="passive",
                  settings={**config.as_settings(), "case": {}, "options": {}}, http=http,
                  dns=resolver, store=None, files=None,  # type: ignore[arg-type]
                  scope=[], sink=lambda *_: None, sandbox_limits=SandboxLimits(), secret_lookup=secret)
    codes: set[str] = set()
    facts = False
    try:
        async with asyncio.timeout(seconds):
            async with contextlib.aclosing(cls().run(ctx, entity)) as found:  # type: ignore[type-var]
                async for f in found:
                    if isinstance(f, LogEvent):
                        codes.add(f.code)
                    elif isinstance(f, Relation) or isinstance(f, Entity) and f.id != entity.id:
                        if http.answered or resolver.answered:
                            return "", ""           # enough: no further pages are asked for
                    elif isinstance(f, Entity):
                        facts = facts or bool(f.attrs) and not any(map(_hollow, f.attrs.values()))
        if (silent := ctx.lookup_failure()) is not None:
            raise silent
    except TimeoutError:
        return "timeout", ""
    except EgressDenied as e:
        return _denied(str(e)), str(e)
    except ModuleError as e:
        if e.code == "blocked":
            return _denied(str(e)), str(e)
        if http.status >= 500:                      # "busy" for the investigator, but no limit of ours
            return "server_error", ""
        if e.code in ("offline", "timeout", "rate_limited", "needs_key"):
            return e.code, ""
        if http.broken and not http.answered:       # no TLS, or cut off
            return "offline", str(e)
        if http.status in (401, 403, 429, 451):
            return "rate_limited" if http.status == 429 else "refused", ""
        return "changed_form", str(e)
    except Exception as e:  # noqa: BLE001 - a strange answer must not end the check of the others
        log.info("source check: %s crashed: %s", cls.name, type(e).__name__)
        return "changed_form", type(e).__name__
    finally:
        await shared.aclose()
    if codes & _LIVE or cls.name in _FACTS_ONLY and facts and "no_result" not in codes:
        return "", ""
    return ("no_result" if cls.hosts else "no_dns_answer"), ""


async def _check(cls: type[Module], config: Config, transport: httpx.AsyncBaseTransport | None,
                 lookup: Callable[[str], str | None]) -> dict[str, Any]:
    secrets: list[str] = []

    def secret(name: str) -> str | None:
        value = lookup(name)
        if value:
            secrets.append(value)
        return value

    started = time.monotonic()
    code, said = _skip(cls, config, secret), ""
    if not code:
        code, said = await _ask(cls, config, transport, secret)
    # the words of a module can hold a piece of the answer
    for value in secrets:
        for form in (value, quote(value, safe=""), quote_plus(value)):
            said = said.replace(form, "***")
    said = " ".join(mask_sensitive("".join(c if c.isprintable() else " " for c in said.translate(INVISIBLE)))
                    .split())[:200]
    detail = WHY[code][1] + (f" ({said})" if said else "")
    ms = 0 if WHY[code][0] == "skipped" else round((time.monotonic() - started) * 1000)
    return _row(cls.name, code, detail, ms, time.time())


# --------------------------------------------------------------------------- all of them
async def check(names: list[str] | None = None, *, actor: str,
                registry: Mapping[str, type[Module]] | None = None, config: Config | None = None,
                transport: httpx.AsyncBaseTransport | None = None,
                secret_lookup: Callable[[str], str | None] | None = None) -> AsyncIterator[RunEvent]:
    """``sources_started`` {names}, ``source_checked`` (one row of ``last``) for each, ``sources_finished``
    {status, counts}. LookupError for a name that is no source, CheckRunning when one is going on."""
    if actor not in ACTORS:
        raise PermissionError("only a person can start a source check (osint CLI or OSINT Studio)")
    known = sources(registry)
    if unknown := [n for n in names or () if n not in known]:
        raise LookupError(f"no such source: {', '.join(unknown)[:300]} (see `osint sources check`)")
    from .secrets_store import lookup_secret
    chosen = [known[n] for n in dict.fromkeys(names or known)]
    run_id, counts = uuid.uuid4().hex, Counter[str]()

    def event(kind: str, module: str = "", **data: Any) -> RunEvent:
        return RunEvent(kind=kind, run_id=run_id, module=module, data=data, ts=time.time())

    with no_check():
        yield event("sources_started", names=[c.name for c in chosen])
        for cls in chosen:
            # read each time: the network mode can change while the check runs
            row = await _check(cls, config or load_config(), transport, secret_lookup or lookup_secret)
            counts[row["state"]] += 1
            _save({**{n: r for n, r in _load().items() if n in known}, cls.name: row})
            yield event("source_checked", cls.name, **_named(cls, row))
        yield event("sources_finished", status="ok", counts=dict(counts))
