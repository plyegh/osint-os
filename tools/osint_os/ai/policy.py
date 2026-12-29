"""PolicyGateway: the single choke point for every AI-originated tool call
(docs/contracts/ai-gateway.md).

``await PolicyGateway().call(actor, tool, args)`` -> JSON-able envelope (see ``untrusted``).

Rules enforced here:
* actor must be ``mcp:<client>`` or ``ai:<provider>`` (never ``cli``/``gui``, which are the only
  actors allowed to resolve approvals);
* tool allowlist, strict argument validation, per-actor rate limit;
* level ceiling: run/pivot run at most at ``level_max`` (default passive) without approval;
  ``direct``/``active`` only via ``request_active`` -> human approval -> ``run_approved``
  (single-use, expiring, same actor, policy + scope re-checked at execution time);
* a module that sends the target's name to the target's own DNS servers (``resolves_target``, or
  any level above passive) runs without approval only for a name in the case scope or entered by
  the investigator: a name made up by the model could carry case data out (C7);
* the case setting ``ai_web`` (set by the investigator only, off by default; ``allow_ai_web`` of the policy
  can forbid it) stands for all approvals of ordinary visits: ``open_page``, modules that look names up and
  modules of level ``direct``. What may be put into an address or name is limited in ``pages``.
  ``active`` is not touched by it;
* pictures go to a model only as small new JPEGs without metadata (``pictures``), at most one in an answer and
  beside ``data``. ``look`` needs the case setting ``ai_images`` (like ``ai_web``; ``allow_ai_images`` of the
  policy can forbid it); pictures of public pages need ``ai_web`` only, allowed since 1.3.0, when the question
  began to name them (``ai_web_pictures``). Logs get the sha256 and the size;
* external actors (any ``mcp:*``, ``ai:anthropic|openai|xai|ollama-cloud``) only see cases whose
  ``allow_external_llm`` is true; local ``ai:ollama`` sees all;
* every call / denial is audited in the case (hash-chained) and in the gateway log;
* no answer or error holds a path of this computer (``local_paths``);
* results are wrapped as untrusted data; the gateway never interprets a result and never
  issues a call by itself (no auto-chaining).
"""
from __future__ import annotations

import asyncio
import collections
import contextlib
import dataclasses
import fcntl
import ipaddress
import json
import logging
import os
import re
import sqlite3
import time
import tomllib
from collections.abc import AsyncIterator, Callable, Iterator, Mapping
from functools import partial
from pathlib import Path
from typing import Any

from ..core.detect import mask_all, mask_sensitive, sensitive_kind
from ..core.report_options import MASKS, default
from . import files as F
from . import pictures as Pic
from . import tools as T
from .local_paths import hider
from .pages import MAX_SHORT, Pages, from_elsewhere, only_address
from .untrusted import clean_text, envelope

log = logging.getLogger(__name__)

SYSTEM_POLICY = Path("/etc/osint-os/policy.toml")
MAX_POLICY_BYTES = 200_000
MAX_NOTES = 30
MAX_AI_NOTES = 2000            # in one case
MAX_AI_CASES = 20              # that AIs make in 24 hours
LEVELS = ("passive", "direct", "active")
LOCAL_PROVIDERS = frozenset({"ollama"})
ALL_PROVIDERS = ("anthropic", "openai", "xai", "ollama")
ACTOR_RE = re.compile(r"^(mcp|ai):[a-z0-9][a-z0-9._-]{0,31}$")
RESOLVERS = frozenset({"cli", "gui"})


# --------------------------------------------------------------------------- policy
@dataclasses.dataclass(frozen=True, slots=True)
class Policy:
    level_max: str = "passive"            # ceiling WITHOUT human approval
    allow_direct: bool = False            # may an AI even *request* direct / active runs
    allow_active: bool = False
    direct_requires_scope: bool = True    # approved direct runs also need an in-scope target
    allow_ai_web: bool = True             # does the case setting "AI may open web pages" count
    allow_ai_images: bool = True          # the same for "AI may see the pictures of this case"
    max_calls_per_minute: int = 60
    max_run_modules: int = 20
    max_pending_approvals: int = 5        # per actor and case (approval-fatigue guard)
    approval_ttl_seconds: int = 900       # approved -> must be used within this window
    run_timeout_seconds: int = 900
    tools: tuple[str, ...] = T.TOOL_NAMES
    providers: tuple[str, ...] = ALL_PROVIDERS
    ai_created_cases_allow_external_llm: bool = True
    chat_max_steps: int = 30
    max_result_chars: int = 200_000
    max_string_chars: int = 4000
    max_items: int = 200
    max_page_chars: int = 12_000          # text of a web page in one answer (open_page)


_TIGHTEN: dict[str, Callable[[Any, Any], Any]] = {
    "level_max": lambda a, b: LEVELS[min(LEVELS.index(a), LEVELS.index(b))],
    "allow_direct": lambda a, b: a and b,
    "allow_active": lambda a, b: a and b,
    "direct_requires_scope": lambda a, b: a or b,
    "allow_ai_web": lambda a, b: a and b,
    "allow_ai_images": lambda a, b: a and b,
    "ai_created_cases_allow_external_llm": lambda a, b: a and b,
    "tools": lambda a, b: tuple(x for x in a if x in b),
    "providers": lambda a, b: tuple(x for x in a if x in b),
}


def _coerce(key: str, val: Any, where: str) -> Any:
    default = getattr(Policy(), key)
    if isinstance(default, bool):
        ok = isinstance(val, bool)
    elif isinstance(default, int):
        ok = isinstance(val, int) and not isinstance(val, bool) and val >= 0
    elif isinstance(default, tuple):
        ok = isinstance(val, list) and all(isinstance(x, str) for x in val)
        val = tuple(val) if ok else val
    else:
        ok = isinstance(val, str)
    if ok and key == "level_max":
        ok = val in LEVELS
    if ok and key == "tools":
        val = tuple(x for x in val if x in T.TOOLS)
    if ok and key == "providers":
        val = tuple(x for x in val if x in ALL_PROVIDERS)
    if not ok:
        log.warning("%s: ignoring invalid value for %r", where, key)
        return None
    return val


def _read(path: Path) -> dict[str, Any]:
    try:
        if path.is_symlink() and not path.resolve().is_file():
            return {}
        if not path.is_file():
            return {}
        if path.stat().st_size > MAX_POLICY_BYTES:
            log.warning("ignoring oversized policy %s", path)
            return {}
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError) as e:
        log.warning("ignoring unreadable policy %s: %s", path, e)
        return {}
    gw = data.get("gateway", data)
    return gw if isinstance(gw, dict) else {}


def user_policy_path() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "osint-os" / "policy.toml"


def load_policy(system: Path | None = None, user: Path | None = None) -> Policy:
    """Package defaults <- system file (admin: may loosen) <- user file (may only tighten)."""
    vals = dataclasses.asdict(Policy())
    sys_path = system or SYSTEM_POLICY
    for k, v in _read(sys_path).items():
        if k not in vals:
            log.warning("%s: unknown policy key %r ignored", sys_path, k)
            continue
        c = _coerce(k, v, str(sys_path))
        if c is not None:
            vals[k] = c
    user_path = user or user_policy_path()
    for k, v in _read(user_path).items():
        if k not in vals:
            continue
        c = _coerce(k, v, str(user_path))
        if c is None:
            continue
        if k in _TIGHTEN:
            vals[k] = _TIGHTEN[k](vals[k], c)
        else:  # numeric limits: lower is stricter
            vals[k] = min(vals[k], c)
    return Policy(**vals)


# --------------------------------------------------------------------------- helpers
class Denied(PermissionError):
    code = ""


class WebOff(Denied):
    """The case does not let an AI visit pages. Front ends can offer the setting."""
    code = "ai_web_off"


class WebForbidden(Denied):
    """The administrator has turned it off for every case."""
    code = "ai_web_forbidden"


class ImagesOff(Denied):
    """The case does not let an AI see its pictures. Front ends can offer the setting."""
    code = "ai_images_off"


class ImagesForbidden(Denied):
    code = "ai_images_forbidden"


@dataclasses.dataclass(slots=True)
class Shown:
    """An answer with a picture."""
    data: dict[str, Any]
    picture: Pic.Picture


def is_external(actor: str) -> bool:
    kind, _, name = actor.partition(":")
    return not (kind == "ai" and name in LOCAL_PROVIDERS)


def dns_name(entity: Any) -> str:
    """The exact name a ``resolves_target`` module sends out for this entity."""
    from ..core.egress import target_host
    if entity.type == "ip":
        return ipaddress.ip_address(entity.value).reverse_pointer
    return target_host(entity) or entity.value


class RateLimiter:
    def __init__(self, per_minute: int, clock: Callable[[], float] = time.monotonic) -> None:
        self.per_minute = per_minute
        self.clock = clock
        self._hits: dict[str, collections.deque[float]] = collections.defaultdict(collections.deque)

    def hit(self, key: str) -> bool:
        now = self.clock()
        q = self._hits[key]
        while q and now - q[0] >= 60.0:
            q.popleft()
        if len(q) >= self.per_minute:
            return False
        q.append(now)
        return True


class GatewayLog:
    """JSONL log of every gateway decision (incl. calls that touch no case). 0600, rotated."""

    MAX_BYTES = 10_000_000

    def __init__(self, path: Path | None = None) -> None:
        if path is None:
            base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
            path = Path(base) / "osint-os" / "ai-gateway.jsonl"
        self.path = path

    def write(self, **rec: Any) -> None:
        rec = {"ts": time.time(), **{k: _short(v) if k == "args" else mask_all(v) for k, v in rec.items()}}
        line = json.dumps(rec, ensure_ascii=False, default=str)[:20_000] + "\n"
        try:
            from ..core.fsutil import ensure_private_dir
            ensure_private_dir(self.path.parent)
            with self._alone():
                with contextlib.suppress(FileNotFoundError):
                    if self.path.stat().st_size > self.MAX_BYTES:
                        os.replace(self.path, self._older)
                fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, "a", encoding="utf-8") as fh:
                    fh.write(line)
        except OSError as e:  # never let logging break the gateway
            log.warning("gateway log write failed: %s", e)

    @property
    def _older(self) -> Path:
        return self.path.with_suffix(".jsonl.1")

    @contextlib.contextmanager
    def _alone(self) -> Iterator[None]:
        """The gateway, Studio and the command line write to one log; ``forget`` puts a new file in its place.
        A file of its own holds the lock, for the log itself is replaced."""
        fd = os.open(self.path.with_suffix(".lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def forget(self, case: str) -> bool:
        """Take the lines about a deleted case out, also of the older file. False: that did not work."""
        from ..core.fsutil import write_private
        if not self.path.parent.is_dir():
            return True
        try:
            with self._alone():
                for path in (self.path, self._older):
                    if path.is_symlink() or not path.is_file():
                        continue
                    lines = path.read_bytes().splitlines(keepends=True)
                    keep = [x for x in lines if not _about_case(x, {case, mask_all(case)})]
                    if len(keep) < len(lines):
                        write_private(path, b"".join(keep))
        except OSError as e:
            log.warning("the lines about the deleted case are still in the gateway log: %s", e)
            return False
        return True


def _about_case(line: bytes, names: set[str]) -> bool:
    try:
        rec = json.loads(line)
        args = rec.get("args")
        return rec.get("case") in names or (
            rec.get("tool") == "case_create" and isinstance(args, dict) and args.get("name") in names)
    except (ValueError, AttributeError, TypeError):         # a line that was cut
        return any(f'"case": "{x}"'.encode() in line for x in names)


def _short(value: Any) -> Any:
    """Arguments as they go into the logs, which cannot be corrected later: short, and without
    identity or payment numbers."""
    if isinstance(value, str):
        kind = sensitive_kind(value)
        return f"[redacted: {kind}]" if kind else clean_text(value, 300)
    if isinstance(value, Mapping):
        return {k: _short(v) for k, v in value.items()}
    return [_short(v) for v in value] if isinstance(value, list | tuple) else value


def _for_logs(tool: str, args: Mapping[str, Any]) -> dict[str, Any]:
    """The arguments without what an AI wrote: neither log can be corrected when the investigator removes the
    note, the summary or the item."""
    def counted(a: Mapping[str, Any]) -> dict[str, Any]:
        return {**{k: v for k, v in a.items() if k not in ("text", "sources", "description")},
                **{name: len(a[k]) for k, name in (("text", "chars"), ("sources", "sources"),
                                                   ("description", "chars")) if k in a}}
    if tool == "record" and isinstance(args.get("facts"), list):
        return {**args, "facts": [counted(f) for f in args["facts"]]}
    return counted(args) if tool in ("write_summary", "case_create") else dict(args)


def _consume_approval(case: Any, approval_id: str, actor: str) -> bool:
    """Atomically mark an approval as used (audit row ``approval.consume`` inside one
    BEGIN IMMEDIATE transaction). Returns False if it was already consumed.

    TODO(⑤): replace with a first-class ``Store.consume_approval`` / status ``used``.
    """
    from ..core import audit as _audit
    with case.store.tx() as c:
        row = c.execute("SELECT 1 FROM audit WHERE action = 'approval.consume' AND "
                        "json_extract(params_json, '$.id') = ? LIMIT 1", (approval_id,)).fetchone()
        if row is not None:
            return False
        _audit.append(c, actor, "approval.consume", {"id": approval_id})
    return True


#: Attributes that help no reader: hashes and times of the evidence. ``entity_get`` shows everything.
_DULL = frozenset({"evidence", "avatar_url", "github_id", "updated_at", "from_sender", "checked_here",
                   "ai_input", "named_by_account", "reverse_image_links", "md5", "sha1"})
_BRIEF = 700


def brief_entity(row: Mapping[str, Any]) -> dict[str, Any]:
    """An item as a model needs it to choose the next step: what it is, who found it, what is known."""
    out: dict[str, Any] = {"id": row.get("id"), "by": row.get("sources") or []}
    if row.get("trust") == "analyst":
        out["entered_by_investigator"] = True
    said, left = {}, _BRIEF
    for k, v in (row.get("attrs") or {}).items():
        if k in _DULL or v in (None, "", [], {}):
            continue
        v = mask_sensitive(v)[:300] if isinstance(v, str) else v[:8] if isinstance(v, list) else v
        size = len(json.dumps(v, ensure_ascii=False, default=str))
        if size > left:
            out["more"] = True          # entity_get has it
            continue
        left -= size
        said[k] = v
    return {**out, "attrs": said} if said else out


def brief_relation(row: Mapping[str, Any]) -> dict[str, Any]:
    attrs = row.get("attrs") or {}
    return {"from": row.get("src"), "kind": row.get("kind"), "to": row.get("dst"),
            **{k: attrs[k] for k in ("certainty", "role", "via", "verified_at", "checked_by")
               if attrs.get(k)}}


def _plain_to_see(row: Mapping[str, Any], shown: Mapping[str, dict[str, Any]]) -> bool:
    """Do the two items, as they are ``shown``, say this relation themselves?"""
    from ..core.hosts import snapshot_of
    from ..core.webrender import host_of
    if len(row) > 3 or row["from"] not in shown or row["to"] not in shown:
        return False                                    # it says more: who claims it, how sure
    kind, a, b = row["kind"], row["from"].partition(":")[2], row["to"].partition(":")[2]
    if kind == "issued_for":
        names = shown[row["from"]].get("attrs", {}).get("names")
        return isinstance(names, list) and b in names           # an imported case can have anything there
    if kind == "archived_as":
        return (snapshot_of(b) or ("",))[0] == a
    if kind == "hosted_on":
        return row["from"].startswith("url:") and host_of(a) == b
    return kind == "subdomain_of" and a.endswith("." + b)


def brief(entities: list[dict[str, Any]], relations: list[dict[str, Any]], most: int) -> dict[str, Any]:
    """Items and relations in the short form. ``relations_plain`` counts, by kind, the relations left out
    because the items say them: names on a certificate, the host of an address, the address of a copy."""
    ents = [brief_entity(x) for x in entities[:most]]
    shown, plain, rels = {x["id"]: x for x in ents}, collections.Counter[str](), []
    for x in map(brief_relation, relations):
        if _plain_to_see(x, shown):
            plain[x["kind"]] += 1
        else:
            rels.append(x)
    left = max(0, len(entities) - most) + max(0, len(rels) - most)
    return {"entities": ents, "relations": rels[:most], **({"relations_plain": dict(plain)} if plain else {}),
            **({"left_out": left} if left else {})}     # graph_query shows them


def _offers(page: Mapping[str, Any], here: str) -> tuple[list[Any], set[str]]:
    """(links that the owner of this page made, addresses of those that visitors left). ``nofollow`` tells
    them apart where the site uses it for visitors only: profile sites put it on every link."""
    from ..core.hosts import live_address
    from ..core.leads import Offer
    from ..core.webrender import host_of
    from ..modules.person._profiles import on_platform
    live = live_address(page["url"])            # the links of a copy are those of the original
    home, everywhere = host_of(live).removeprefix("www."), on_platform(live)
    own = [x for x in page["page"].links.values() if x.rel != "ugc" and (not x.rel or everywhere)]
    same = {x.url for x in own if host_of(x.url).removeprefix("www.") == home}
    offers = [Offer(x.url, here, x.text, x.me, x.url in same) for x in own
              if not (everywhere and x.url in same)]        # the menu of a big site
    return offers, {x.url for x in page["page"].links.values() if x.rel == "ugc"}


def _also_on(case: Any, numbers: list[str], url: str) -> list[dict[str, Any]]:
    """The Korean business registration numbers of a page, each with other sites whose pages name it.
    Pages of which only an imported archive says so do not count."""
    from ..core.hosts import live_address, site_of
    from ..core.kr_numbers import BUSINESS
    from ..core.webrender import host_of

    def site(u: str) -> str:
        return site_of(host_of(live_address(u)))
    came = float((case.settings.get("imported") or {}).get("at") or 0.0)
    out = []
    for n in numbers:
        pages: dict[str, str] = {}
        for r in case.store.relations(f"organization:{n}"):
            kind, _, u = r["src"].partition(":")
            if r["ts"] > came and r["attrs"].get("role") == BUSINESS and kind == "url" \
                    and u.startswith("http") and site(u) != site(url):
                pages.setdefault(site(u), u)
        out.append({"number": n, **({"also_on": list(pages.values())[:5]} if pages else {})})
    return out


def _led_to(page: Mapping[str, Any]) -> list[str]:
    """Where the buttons that were pressed lead to, if that was not opened: as good as links of the page."""
    from ..core.entities import InvalidEntity, normalize
    out = []
    for x in page.get("pressed", ()):
        with contextlib.suppress(InvalidEntity):
            out.append(normalize("url", x.get("address", "")))
    return out


# --------------------------------------------------------------------------- gateway
class PolicyGateway:
    def __init__(self, policy: Policy | None = None, *, clock: Callable[[], float] = time.time,
                 logger: GatewayLog | None = None, case_opener: Callable[[str], Any] | None = None,
                 max_concurrent_runs: int = 2) -> None:
        self.policy = policy or load_policy()
        self.clock = clock
        self.log = logger or GatewayLog()
        self.rate = RateLimiter(self.policy.max_calls_per_minute)
        self._open = case_opener
        self._runs = asyncio.Semaphore(max_concurrent_runs)
        self._visits = asyncio.Semaphore(3)         # pages do not wait for a long run of modules
        self._shots = asyncio.Semaphore(1)          # pages with their images take much memory
        self._looks = asyncio.Semaphore(2)
        self._counts = asyncio.Semaphore(1)         # ``leads``: a thread that only computes
        self.pages = Pages()

    # ------------------------------------------------------------------ public
    def tool_schemas(self, only_case: str = "") -> list[dict[str, Any]]:
        return T.schemas(tuple(x for x in self.policy.tools if not only_case or x != "case_create"))

    async def call(self, actor: str, tool: str, args: Any, *, only_case: str = "") -> dict[str, Any]:
        """``only_case``: the case that this session was started for; it gets no other one."""
        p = self.policy
        if not isinstance(actor, str) or not ACTOR_RE.fullmatch(actor):
            self.log.write(actor=str(actor)[:64], tool=str(tool)[:64], result="denied: invalid actor")
            return self._err(str(tool)[:64], "denied: invalid actor")
        tool = str(tool)[:64]
        if not self.rate.hit(actor):
            self.log.write(actor=actor, tool=tool, result="denied: rate limit")
            return self._err(tool, f"denied: rate limit ({p.max_calls_per_minute} calls/minute)")
        if tool not in T.TOOLS or tool not in p.tools:
            self.log.write(actor=actor, tool=tool, result="denied: tool not allowed")
            return self._err(tool, f"denied: tool {tool!r} is not allowed by policy")
        try:
            clean = T.validate(tool, args)
        except (T.ToolArgError, KeyError) as e:
            self.log.write(actor=actor, tool=tool, result="denied: invalid arguments")
            return self._err(tool, f"invalid arguments: {e}")

        case, shown = None, None
        longest = max(p.max_string_chars, p.max_page_chars) if tool == "open_page" else p.max_string_chars
        if tool == "write_summary":                     # it comes back whole: the next AI goes on from it
            longest = max(longest, T.MAX_SUMMARY)
        try:
            try:
                if only_case and (tool == "case_create" or clean.get("case", only_case) != only_case):
                    raise Denied(f"this session was opened for the case {only_case!r} and works in no other "
                                 "one. The investigator can open the other case in OSINT Studio and start "
                                 "the AI there, or make a new one")
                if tool in T.CASE_TOOLS:
                    # An outside model must not learn from the answer whether a case of that name exists.
                    closed = Denied(f"case {clean['case']!r} does not exist or does not allow external LLMs "
                                    "(allow_external_llm=false); use a local model or ask the investigator")
                    try:
                        case = self._case(clean["case"])
                    except (LookupError, ValueError):
                        if is_external(actor):
                            raise closed from None
                        raise
                    if is_external(actor) and not case.settings["allow_external_llm"]:
                        raise closed
                data = await getattr(self, f"_t_{tool}")(actor, clean, case)
                if isinstance(data, Shown):
                    data, shown = data.data, data.picture
                if only_case and tool == "case_list":
                    data = [x for x in data if x["name"] == only_case]
            except Denied as e:
                self._audit(case, actor, tool, clean, f"denied: {e}", e.code)
                return self._err(tool, f"denied: {e}", case, e.code)
            except TimeoutError:
                self._audit(case, actor, tool, clean, "error: timeout")
                return self._err(tool, "timed out")
            except (LookupError, ValueError, TypeError, RuntimeError, OSError, sqlite3.Error) as e:
                msg = getattr(e, "strerror", None) or (str(e.args[0]) if e.args else type(e).__name__)
                self._audit(case, actor, tool, clean, f"error: {msg}")
                return self._err(tool, msg, case)
            self._audit(case, actor, tool, clean, "ok" if shown is None else
                        f"ok, picture {shown.sha256} ({shown.width}x{shown.height}, {len(shown.data)} bytes)")
            env = envelope(tool, hider(case)(data), max_string=longest, max_items=p.max_items,
                           max_chars=p.max_result_chars)
        except Exception as e:  # noqa: BLE001 - a mistake of ours: said, but not what it was about
            self._audit(case, actor, tool, clean, f"error: {type(e).__name__}")
            return self._err(tool, "unexpected error in this tool; its kind is in the log")
        finally:
            if case is not None:
                with contextlib.suppress(Exception):
                    case.close()
        return env if shown is None else {**env, "pictures": [shown.to_dict()]}

    # ------------------------------------------------------------------ plumbing
    def _err(self, tool: str, msg: str, case: Any = None, code: str = "") -> dict[str, Any]:
        env = envelope(tool, hider(case)(msg), ok=False, max_string=2000)
        return {**env, "code": code} if code else env

    def _case(self, name: str) -> Any:
        if self._open is not None:
            return self._open(name)
        from .. import api
        return api.open_case(name)

    def _audit(self, case: Any, actor: str, tool: str, args: Mapping[str, Any], result: str,
               code: str = "") -> None:
        result = clean_text(result, 1000)
        args = _for_logs(tool, args)
        more = {"code": code} if code else {}
        self.log.write(actor=actor, tool=tool, case=args.get("case"), args=args, result=result, **more)
        if case is not None:
            try:
                case.audit_event(actor, "ai.tool", {"tool": tool, "args": _short(args), **more}, result)
            except Exception as e:  # noqa: BLE001 - audit failure must not crash the gateway
                log.warning("case audit failed: %s", e)

    def _web(self, case: Any) -> bool:
        return self.policy.allow_ai_web and case.settings["ai_web"]

    def web_search(self, case: Any, provider_id: str) -> bool:
        """The search in Studio's chat costs the investigator money: only where that was said of this
        company."""
        agreed = {"anthropic": "ai_web_search", "openai": "ai_web_search_openai"}.get(provider_id)
        return agreed is not None and self._web(case) and case.settings[agreed]

    def _web_off(self, what: str) -> Denied:
        if not self.policy.allow_ai_web:
            return WebForbidden(f"{what}: the administrator of this computer has turned visits by an AI off "
                                f"(allow_ai_web in {SYSTEM_POLICY})")
        return WebOff(f"{what}: this case does not let an AI visit web pages. Ask the investigator to turn "
                      "on \"AI may open web pages\" in the case settings of OSINT Studio, then try again")

    def _images(self, case: Any) -> bool:
        return self.policy.allow_ai_images and case.settings["ai_images"]

    def _page_pictures(self, case: Any) -> bool:
        """Pictures of public pages: said when ``ai_web`` was allowed, or covered by ``ai_images``."""
        return self._web(case) and (case.settings["ai_web_pictures"] or self._images(case))

    def _page_pictures_off(self) -> Denied:
        both = " or turn on \"AI may see pictures\"" if self.policy.allow_ai_images else ""
        said = ("open_page: web pages were allowed in this case before that included pictures of them. Ask "
                f"the investigator to turn \"AI may open web pages\" off and on again{both} in the case "
                "settings of OSINT Studio, or go on without picture")
        return (ImagesOff if both else Denied)(said)

    def _images_off(self) -> Denied:
        if not self.policy.allow_ai_images:
            return ImagesForbidden("look: the administrator of this computer does not let an AI see the "
                                   f"pictures of a case (allow_ai_images in {SYSTEM_POLICY})")
        return ImagesOff("look: this case does not let an AI see its pictures. Ask the investigator to "
                         "turn on \"AI may see pictures\" in the case settings of OSINT Studio, "
                         "then try again")

    def _look_hint(self, case: Any, rows: list[dict[str, Any]]) -> dict[str, Any]:
        """Pictures among these items that the model can see."""
        ids = [x["id"] for x in rows if str(x.get("id")).startswith("image:")][:5]
        if not ids or "look" not in self.policy.tools or not self._images(case):
            return {}
        return {"look": {"why": "the tool look shows these pictures", "picture": ids}}

    def _check_level(self, case: Any, a: Mapping[str, Any]) -> str:
        web = self._web(case)
        # modules named one by one are meant: with ai_web nobody has to say "direct" as well
        level = str(a.get("level") or ("direct" if web and a.get("modules") else "passive"))
        if LEVELS.index(level) > LEVELS.index(self.policy.level_max) and not (web and level == "direct"):
            if self.policy.allow_direct:
                raise Denied(f"level {level!r} exceeds the policy ceiling {self.policy.level_max!r} "
                             "(use request_active for human approval)")
            raise self._web_off(f"level {level!r}")
        return level

    def _check_modules(self, modules: list[str] | None, entity_type: str, level: str) -> None:
        if modules:
            n = len(set(modules))
        else:
            from .. import api
            n = sum(1 for m in api.list_modules() if entity_type in m.get("input_types", [])
                    and LEVELS.index(m.get("level", "active")) <= LEVELS.index(level))
        if n > self.policy.max_run_modules:
            raise Denied(f"{n} modules selected; policy allows at most {self.policy.max_run_modules} "
                         "per run (pass an explicit 'modules' list)")

    @staticmethod
    def _entity_for(case: Any, action: str, target: str, type_: str | None = None) -> Any:
        from ..core.case import LocalFileDenied, resolve_input
        from ..core.entities import Entity
        if action == "pivot":
            d = case.store.get_entity(target)
            if d is None:
                raise LookupError(f"no entity {target!r} in case")
            return Entity(type=d["type"], value=d["value"])
        # Same resolver as Case.run, without local files: an AI client must never make the
        # engine hash / EXIF-read a file on this machine as the investigator.
        try:
            return resolve_input(target, allow_local_files=False, type=type_)
        except LocalFileDenied as e:
            raise Denied(str(e)) from e

    @staticmethod
    def _name_senders(case: Any, entity: Any, modules: list[str] | None,
                      level: str) -> tuple[list[str], list[str]]:
        """(modules that send the target's name to its DNS servers, the other modules) among those
        this run would execute."""
        from ..core.runtime import default_registry
        reg = case.registry if case.registry is not None else default_registry()
        unknown = [m for m in modules or [] if m not in reg]
        if unknown:
            raise LookupError(f"unknown module(s): {', '.join(unknown)}")
        send: list[str] = []
        rest: list[str] = []
        for name in dict.fromkeys(modules or sorted(reg)):
            cls = reg[name]
            if entity.type in cls.input_types and LEVELS.index(cls.level) <= LEVELS.index(level):
                (send if cls.resolves_target or cls.level != "passive" else rest).append(name)
        return send, rest

    @staticmethod
    def _name_known(case: Any, entity: Any) -> bool:
        """True if the name is in the case scope or the investigator entered exactly this host.
        ``trust`` is set by the engine from the run's actor, so AI runs never create "analyst"."""
        from ..core.egress import target_host
        from ..core.entities import Entity
        from ..core.scope import in_scope
        if in_scope(entity, case.settings.get("scope") or []):
            return True
        own = case.store.get_entity(entity.id)
        if own is not None and own["trust"] == "analyst":
            return True
        host = target_host(entity)
        return host is not None and any(
            e["trust"] == "analyst" and target_host(Entity(type=t, value=e["value"])) == host
            for t in ("domain", "url", "email", "ip") for e in case.entities(type=t, q=host))

    def _passive_modules(self, case: Any, entity: Any, modules: list[str] | None,
                         level: str) -> tuple[list[str] | None, dict[str, Any]]:
        """C7 gate for runs without approval -> (modules to run, note for the model)."""
        send, rest = self._name_senders(case, entity, modules, level)
        if not send:
            return modules, {}
        if self._web_covers(case, entity, level):
            self._spend(case, entity)
            return modules, {}
        if self._name_known(case, entity):
            # the host is known, the rest of the address is not: it could carry out what the AI read
            visit = [m for m in send if self._goes_there(case, m)] \
                if entity.type in ("url", "account") and not self.pages.allowed(case, entity) else []
            if not visit:
                return modules, {}
            why = (f"{', '.join(visit)} would open this long address, which is neither in the case nor "
                   "on a page you opened. Open the page that links to it first, or ask the "
                   "investigator to add it.")
            left = [m for m in send if m not in visit] + rest
            if modules or not left:
                raise Denied(why)
            return left, {"not_run": visit, "not_run_reason": why}
        why = (f"{', '.join(send)} would send the name {dns_name(entity)!r} to outside DNS servers, and "
               "it is neither in the case scope nor entered by the investigator. If it is needed, use "
               "request_active with level 'passive' to ask the investigator"
               + ("." if self._web(case) else ", or ask for the case setting \"AI may open web pages\"."))
        if modules or not rest:
            raise Denied(why)
        return rest, {"not_run": send, "not_run_reason": why}

    @staticmethod
    def _goes_there(case: Any, module: str) -> bool:
        from ..core.runtime import default_registry
        reg = case.registry if case.registry is not None else default_registry()
        return bool(reg[module].level != "passive")

    def _spend(self, case: Any, entity: Any) -> None:
        """Before a value goes out: each short one of the AI's own can carry a piece of the case."""
        if not self.pages.spend(case, entity, self.clock()):
            raise Denied(f"limit: in the last hour {MAX_SHORT} addresses and names went out from this case "
                         "that neither the investigator nor a page gave. Go on with links of pages and items "
                         "of the case (leads). Or look with suggest which sites fit, and ask the "
                         "investigator to add the address to the case")

    def _web_covers(self, case: Any, entity: Any, level: str) -> bool:
        return level != "active" and self._web(case) and self.pages.allowed(case, entity)

    def _check_scope(self, case: Any, entity: Any, level: str) -> None:
        if level == "passive" or level == "direct" and (
                not self.policy.direct_requires_scope or self._web(case)):
            return
        from ..core.scope import in_scope
        scope = case.settings.get("scope") or []
        if not scope:
            raise Denied(f"level {level!r} requires a case scope set by the investigator")
        if not in_scope(entity, scope):
            raise Denied(f"{entity.id} is outside the case scope")

    async def _run(self, gen: AsyncIterator[Any], case: Any) -> dict[str, Any]:
        got = await self._collect(gen, hider(case))
        self._twins(case, got["entities"])
        return got | self._look_hint(case, got["entities"])

    @staticmethod
    def _twins(case: Any, rows: list[dict[str, Any]]) -> None:
        """An account found by name and the page read at its address stay two items: each says so."""
        from ..core.backlinks import same_address
        same = same_address(case.store, [x["id"] for x in rows])
        for x in rows:
            if x["id"] in same:
                x["same_address"] = same[x["id"]]

    async def _collect(self, gen: AsyncIterator[Any], hide: Callable[[Any], Any],
                       turn: contextlib.AbstractAsyncContextManager[Any] | None = None) -> dict[str, Any]:
        from ..core.runtime import NOT_CHECKED_CODES
        summary: dict[str, Any] = {"run_id": None, "status": "unknown", "stats": {}, "entities": [],
                                   "relations": [], "errors": [], "notes": [], "notes_left_out": 0}
        found: dict[str, dict[str, Any]] = {}
        links: dict[tuple[str, ...], dict[str, Any]] = {}
        nothing, not_checked = list[str](), dict[str, str]()
        async with turn or self._runs, asyncio.timeout(self.policy.run_timeout_seconds):
            async with contextlib.aclosing(gen):
                async for ev in gen:
                    d = ev.to_dict() if hasattr(ev, "to_dict") else dict(ev)
                    summary["run_id"] = d.get("run_id")
                    kind, data = d.get("kind"), d.get("data") or {}
                    if kind == "log" and data.get("skipped"):
                        not_checked[str(d.get("module"))] = str(data.get("code") or "")
                    elif kind == "module_finished" and data.get("outcome") == "nothing":
                        nothing.append(str(d.get("module")))
                    elif kind == "module_finished" and data.get("outcome") == "not_checked":
                        not_checked[str(d.get("module"))] = next(
                            (n["code"] for n in data.get("notes", ()) if n["code"] in NOT_CHECKED_CODES), "")
                    if kind == "entity":
                        found[str(data.get("id"))] = data       # the last one has what all modules gave
                    elif kind == "relation":
                        links[tuple(str(data.get(k)) for k in ("src", "kind", "dst"))] = data
                    elif kind == "module_error" and len(summary["errors"]) < 50:
                        summary["errors"].append({"module": d.get("module"),
                                                  "message": hide(data.get("message"))})
                    elif kind == "log" and (data.get("code") == "private_not_sent" if data.get("skipped") else
                                              data.get("code") or data.get("level") in ("warning", "error")):
                        if len(summary["notes"]) < MAX_NOTES:   # what was not checked or is incomplete
                            summary["notes"].append({
                                "module": d.get("module"), "level": data.get("level"),
                                "code": data.get("code", ""),
                                "message": hide(str(data.get("message")))[:300]})
                        else:
                            summary["notes_left_out"] += 1
                    elif kind == "finished":
                        summary["status"] = data.get("status")
                        summary["stats"] = {k: v for k, v in data.items() if k != "status"}
        if nothing:                 # they asked, and the source has no entry
            summary["nothing_found"] = nothing
        if not_checked:
            summary["not_checked"] = [{"module": m, "why": code} for m, code in not_checked.items()]
        return summary | brief(list(found.values()), list(links.values()), self.policy.max_items)

    # ------------------------------------------------------------------ tools
    async def _t_detect(self, actor: str, a: dict[str, Any], case: Any) -> Any:
        from .. import api
        return api.detect(a["text"])

    async def _t_suggest(self, actor: str, a: dict[str, Any], case: Any) -> Any:
        from .. import api
        return api.suggest(a["text"], limit=a.get("limit", 15), category=a.get("category"))

    async def _t_list_modules(self, actor: str, a: dict[str, Any], case: Any) -> Any:
        from .. import api
        from ..config import load_config
        want, strict = a.get("type"), load_config().tor_strict
        out = []
        for m in api.list_modules():
            if want and want not in m["input_types"]:
                continue
            row = {"name": m["name"], "input": m["input_types"], "level": m["level"],
                   "does": str(m["description"]) if want else str(m["title"])}
            why = "" if m["available"] else str(m["reason"])
            if not why and strict and m.get("resolves_target"):
                why = 'looks names up in DNS, which "Tor only" blocks'
            if want:
                row["asks"] = self._asks(m)
            out.append({**row, "not_available": why} if why else row)
        return out

    @staticmethod
    def _asks(m: Mapping[str, Any]) -> list[str]:
        """Who gets the input of this module, from what it declares."""
        from .. import api
        from ..core.registry import local_only
        if local_only(api.default_registry()[m["name"]]):
            return ["nobody"]
        hosts, programs = m["hosts"], m["requires_bins"]
        out = [*hosts[:4], *([f"{len(hosts) - 4} more"] if len(hosts) > 4 else [])]
        if m["resolves_target"]:
            out.append("DNS servers of the name")
        if m["level"] != "passive":
            out.append("the site itself")
        elif programs and not hosts:
            out.append(f"the sites that {', '.join(programs)} asks")
        return out or ["public DNS"]

    async def _t_case_list(self, actor: str, a: dict[str, Any], case: Any) -> Any:
        from .. import api
        out = []
        for c in api.list_cases():
            try:
                with api.open_case(c["name"]) as cc:
                    allow, web, images = cc.settings["allow_external_llm"], self._web(cc), self._images(cc)
                    summary = self._summary(cc)
            except (LookupError, ValueError, OSError):
                continue
            if is_external(actor) and not allow:
                continue
            by = {"description_by": x, "description_note": "written by an AI, not checked by a person"} \
                if (x := c["description_by"]) else {}
            out.append({"name": c["name"], "description": c["description"], **by, "entities": c["entities"],
                        "allow_external_llm": allow, "ai_web": web, "ai_images": images, **summary})
        return out

    @staticmethod
    def _made_by_ai() -> int:
        """Cases of the last 24 hours that an AI made here and that are still there."""
        from .. import api
        n, since = 0, time.time() - 86400
        for row in api.list_cases():
            if row["created"] > since:
                with contextlib.suppress(LookupError, ValueError, OSError), api.open_case(row["name"]) as c:
                    n += not c.settings["imported"] and bool(c.store._q(
                        "SELECT 1 FROM audit WHERE action = 'case.create' AND"
                        " (instr(actor, 'mcp:') = 1 OR instr(actor, 'ai:') = 1) LIMIT 1"))
        return n

    async def _t_case_create(self, actor: str, a: dict[str, Any], case: Any) -> Any:
        from .. import api
        if any(sensitive_kind(str(a.get(k) or "")) for k in ("name", "description")):
            raise Denied("a case name or description must not hold an identity or payment number")
        if self._made_by_ai() >= MAX_AI_CASES:
            raise Denied(f"AIs made {MAX_AI_CASES} cases in the last 24 hours, and that is the most. Go on "
                         "in one of them, or ask the investigator to make a case")
        allow = is_external(actor) and self.policy.ai_created_cases_allow_external_llm
        with api.create_case(a["name"], description=a.get("description", ""), scope=[],
                             allow_external_llm=allow, actor=actor) as c:
            c.audit_event(actor, "ai.case_create", {"name": c.name, "allow_external_llm": allow})
            return {"name": c.name, "scope": [], "allow_external_llm": allow}

    async def _t_run_passive(self, actor: str, a: dict[str, Any], case: Any) -> Any:
        level = self._check_level(case, a)
        ent = self._entity_for(case, "run", a["input"], a.get("type"))
        self._check_scope(case, ent, level)
        self._check_modules(a.get("modules"), ent.type, level)
        modules, note = self._passive_modules(case, ent, a.get("modules"), level)
        gen = case.run(a["input"], modules=modules, level_max=level, actor=actor, type=a.get("type"),
                       vouched=self.pages.allowed(case, ent))
        got = await self._run(gen, case)
        return {**self._why_nothing(case, got, a.get("modules"), ent.type), **note}

    @staticmethod
    def _why_nothing(case: Any, got: dict[str, Any], modules: list[str] | None,
                     type_: str) -> dict[str, Any]:
        """Says why no module ran: the names given do not take this kind of input."""
        if got["status"] != "nothing_to_run":
            return got
        from ..core.registry import default_registry
        reg = case.registry if case.registry is not None else default_registry()
        takes = [{"module": m, "input": sorted(reg[m].input_types) if m in reg else []}
                 for m in modules or ()]
        return {**got, "why": f"no module that may run here takes the input as {type_}",
                "modules_take": takes}

    async def _t_pivot_passive(self, actor: str, a: dict[str, Any], case: Any) -> Any:
        level = self._check_level(case, a)
        ent = self._entity_for(case, "pivot", a["entity_id"])
        if stored := case.frame_path(case.store.get_entity(a["entity_id"])):
            row = case.store.get_evidence(stored.name)
            # an address that only the sender of an archive gives has no place in words of ours
            if row and row["module"] == "web.page" and not case.sent_evidence()(row):
                again = (f". To have it examined again, open its address: {row['url']}"
                         if re.fullmatch(r"https?://[^\s\"'<>]{1,2000}", row["url"]) else "")
                raise Denied("this file was examined when open_page took it: entity_get has what was found"
                             + again)
        self._check_scope(case, ent, level)
        self._check_modules(a.get("modules"), ent.type, level)
        modules, note = self._passive_modules(case, ent, a.get("modules"), level)
        gen = case.pivot(a["entity_id"], modules=modules, level_max=level, actor=actor,
                       vouched=self.pages.allowed(case, ent))
        got = await self._run(gen, case)
        return {**self._why_nothing(case, got, a.get("modules"), ent.type), **note}

    async def _t_open_page(self, actor: str, a: dict[str, Any], case: Any) -> Any:
        if bool(a.get("url")) == bool(a.get("urls")):
            raise ValueError("give either url or urls")
        for what in ("picture", "press"):
            if a.get("urls") and a.get(what):
                raise ValueError(f"{what} works with url, not with urls: one page at a time")
        if a.get("url"):
            return await self._visit(actor, a, case, self.policy.max_page_chars)
        if not self._web(case):
            raise self._web_off("open_page")
        urls, batch = list(dict.fromkeys(a["urls"])), F.Batch(F.MAX_FILES)
        size = max(1500, self.policy.max_page_chars * 2 // len(urls))

        async def one(i: int, url: str) -> dict[str, Any]:
            if i and not self.rate.hit(actor):      # every page counts as a call
                return {"url": url, "error": f"rate limit ({self.policy.max_calls_per_minute} calls/minute)"}
            try:
                return await self._visit(actor, {**a, "url": url}, case, size, batch)
            except (Denied, LookupError, ValueError, TypeError, RuntimeError, OSError, TimeoutError,
                    sqlite3.Error) as e:
                denied = isinstance(e, Denied)
                self._audit(case, actor, "open_page", {"url": url}, f"denied: {e}" if denied else
                            f"error: {type(e).__name__}", getattr(e, "code", "") if denied else "")
                return {"url": url, "error": str(e) or type(e).__name__}
        pages = await asyncio.gather(*(one(i, u) for i, u in enumerate(urls)))
        return {"pages": pages, **await asyncio.to_thread(F.in_short, case, pages)}

    async def _visit(self, actor: str, a: dict[str, Any], case: Any, size: int,
                     batch: F.Batch | None = None) -> Any:
        from ..core.backlinks import same_address, tie
        from ..core.egress import EgressPolicy
        from ..core.entities import Entity
        from ..core.hosts import copy_like
        from ..core.module import ModuleError
        from ..core.runtime import Runtime
        from ..core.webfile import FILE_ADDRESS
        from ..core.webpage import Link, reader, view
        from ..modules.person._profiles import on_platform
        batch = batch or F.Batch()
        if not self._web(case):
            raise self._web_off("open_page")
        if a.get("picture") and not self._page_pictures(case):
            raise self._page_pictures_off()
        asked = a["url"].strip()
        ent = Entity("url", asked if "://" in asked else f"https://{asked}")
        if sensitive_kind(ent.value):
            raise Denied("the address holds an identity or payment number")
        EgressPolicy("open_page", frozenset({"*"})).check_url(ent.value)
        if not self.pages.allowed(case, ent):
            raise Denied("this long address is neither a link on a page you opened, nor in the case, nor "
                         "entered by the investigator. Open the page that links to it first, or ask the "
                         "investigator to add it to the case")
        self._spend(case, ent)
        more: dict[str, Any] = {}
        render, look, failed = None, None, list[str]()
        press = tuple(a.get("press", ()))
        file = FILE_ADDRESS.search(ent.value.partition("?")[0]) is not None     # nothing to draw or press
        if not file and (a.get("render") or a.get("picture") or a.get("scroll") or press):
            from ..core import webrender
            if why := webrender.unavailable(case.config):
                more["render_note"] = f"render is not available here ({why}): page without JavaScript"
            else:
                look = webrender.Look(a.get("scroll", 0), a.get("picture", False), press)

                async def drawn(url: str, policy: Any) -> Any:
                    try:
                        return await webrender.render(case.config, url, policy, look=look)
                    except ModuleError as e:            # a refusal by a rule (EgressDenied) is none
                        failed.append(str(e))
                        raise
                render = drawn
        now, rendered = self.clock(), render is not None
        page = self.pages.recall(case, ent.value, rendered, now) if a.get("offset") or a.get("find") else None
        if page is not None and look and (look.picture and "picture" not in page
                                          or look.scroll > page.get("asked_scroll", 0)
                                          or press and press != page.get("asked_press")):
            page = None                                     # that one was read without
        if page is None:
            page = {}

            async def read(render: Any, look: Any) -> str:
                """Fills ``page``, or says why not."""
                cls = reader(page, render=render, came_from=self.pages.came_from(case, ent.value),
                             by_visitor=self.pages.by_visitor(case, ent.value), look=look,
                             files=partial(F.why_not, case), room=batch.room)
                runtime = Runtime(case_name=case.name, store=case.store, files=case.files, config=case.config,
                                  case_settings=case.settings, registry={cls.name: cls},
                                  transport=case.transport)
                gen = runtime.run(ent, input_text=ent.value, modules=[cls.name], level_max="direct",
                                  actor=actor, seed=False)
                async with self._shots if look and look.picture else contextlib.nullcontext():
                    done = await self._collect(gen, hider(case), self._visits)
                return "; ".join(str(e["message"]) for e in done["errors"]) or "nothing was read"
            why = await read(render, look)
            if not page and look and failed:            # the page as it comes is better than nothing
                why = f"{await read(None, None)} (before that: {why})"
                if page:
                    page |= {"not_rendered": failed[-1], "picture_error": failed[-1]}
                    if press:
                        page["pressed"] = [{"name": x, "ok": False, "why": "the page was not rendered"}
                                           for x in press]
            if not page:
                raise RuntimeError(why)
            if look:
                page |= {"asked_scroll": look.scroll, "asked_press": look.press}
            if page.get("file"):
                await self._take_file(actor, case, page, ent.value, batch)
            else:                           # also when an error page came with the bytes of an item
                await case.store.write(F.settle, case, page["evidence"])
            self.pages.remember(case, ent.value, rendered, now, page)
            here = Entity("url", page["url"]).id if page["access"] == "ok" else ""
            if here:
                if numbers := _also_on(case, page["page"].businesses, page["url"]):
                    more["business_numbers"] = numbers
                links = page["page"].links.values()
                offers, visitors = _offers(page, here)
                self.pages.offer(case, [page["url"], *page["page"].links, *_led_to(page)], here, visitors)
                images = [x for x in page["page"].images if x.url not in page["page"].links]
                visitors |= {x.url for x in images if x.visitor}
                self.pages.offer(case, [x.url for x in images], here, visitors)
                self.pages.show(case, here, [x.url for x in page["page"].images if not x.visitor])
                copies = {x: copy_like(page["url"], x)
                          for x in [*page["page"].links, *(x.url for x in images)]}
                self.pages.offer(case, [y for y in copies.values() if y], here, {copies[x] for x in visitors})
                self.pages.keep_offers(case, offers, visitors)
                # on a server of many people the frame can be somebody else's page
                name = page["url"].partition("://")[2].partition("/")[2].partition("/")[0]
                frame = page.get("frame", "")
                owner = page["url"] if not frame or name and name in frame else frame
                pictures = [Link(0, x.alt, x.url, rel="ugc" if x.visitor else "") for x in images]
                if ties := await case.store.write(tie, case.store, owner, [*links, *pictures], "web.page"):
                    more["ties"] = ties
        if "not_rendered" in page:
            more["render_note"] = (f"Rendering failed ({page['not_rendered']}): this is the page without "
                                   "JavaScript, nothing was drawn, scrolled or pressed. What a script adds "
                                   "is missing here.")
        if page.get("file_note"):
            more["not_taken"] = True
        if re.fullmatch(r"https?://[^/]+/@[\w.-]+/?", page["url"]) and not on_platform(page["url"]) \
                and page["access"] != "not_found" and self._takes("person.mastodon", ent) \
                and "run_passive" in self.policy.tools:
            more["better"] = {
                "tool": "run_passive", "args": {"case": case.name, "input": page["url"], "type": "url",
                                                "modules": ["person.mastodon"]},
                "why": "If this is a Mastodon server, it gives the profile, its links and the posts. The "
                       "module takes this address, not a user name."}
        data = {"entity_id": Entity("url", page["url"]).id,
                **view(page, offset=a.get("offset", 0), find=a.get("find", ""), size=size,
                       images=a.get("images", False)), **more}
        if same := same_address(case.store, [data["entity_id"]]):
            data["same_address"] = same[data["entity_id"]]
        self._in_case(case, data.get("images", ()))
        if page["page"].images and page["access"] == "ok" and not a.get("offset"):
            away, known = from_elsewhere(case, page)
            for x in data.get("images", ()):
                if x["url"] in away:
                    x["from_site"] = away[x["url"]]
            if known:
                data |= {"pictures_from_sites_in_case": known, "pictures_note":
                         "This page loads pictures straight from the server of another site of this case: a "
                         "copy often does that with the original, and so does one owner with two sites."}
        if page.get("taken") and not a.get("offset") and not a.get("find"):
            return await self._show_file(a, case, page, data)
        if not a.get("picture") or look is None:
            return data
        if "picture" not in page:
            return {**data, "picture_note": "no picture: " + (page.get("picture_error") or data.get("note") or
                                                               "nothing was drawn")}
        try:
            seen = await Pic.prepare(await asyncio.to_thread(Pic.read_evidence, case,
                                                             page["picture"]["evidence"]), most=Pic.PAGE)
        except (ValueError, RuntimeError, OSError) as e:            # the text is there all the same
            return {**data, "picture": page["picture"], "picture_note": f"the picture cannot be shown: {e}"}
        return Shown({**data, "picture": page["picture"]}, seen)

    async def _take_file(self, actor: str, case: Any, page: dict[str, Any], asked: str,
                         batch: F.Batch) -> None:
        """A picture or document that was just read: an item of the case, examined by modules that ask nobody.
        ``page`` gets its text and ``taken``, the answer about it."""
        from ..core.webpage import MAX_TEXT, read_apart, talks_to_ai
        shown_on = list(dict.fromkeys(x for u in (asked, page["url"]) for x in self.pages.shown_on(case, u)))
        if not shown_on and not self.pages.by_visitor(case, asked):
            shown_on = [x for x in (self.pages.came_from(case, asked),) if x]
        # before the wait for the files in front of it: a call that is cancelled there leaves an item, which
        # the investigator can remove, not bytes that belong to nothing
        ent, new = await case.store.write(F.enter, case, page, shown_on)
        async with batch.lock:
            size = await asyncio.to_thread(F.size_of, case, ent.id) if ent.type == "image" else None
            missing = await F.run(case, ent, page, actor, partial(self._collect, hide=hider(case)),
                                  self._runs, batch)
            text = F.text_of(case, ent)
            page["taken"] = await asyncio.to_thread(partial(F.answer, case, ent, page, new=new, size=size,
                                                            missing=missing))
        # made here, of the address of the picture only
        self.pages.offer(case, list(page["taken"].get("search_elsewhere", {}).values()))
        if ent.type == "file" and text:             # its addresses are links, as those of a page of text
            page["page"] = await read_apart(text.encode(), "text/plain; charset=utf-8", page["url"])
        else:
            page["page"].text, page["page"].readable = mask_sensitive(text)[:MAX_TEXT], True
        page["page"].for_ai = talks_to_ai(F.said(page["taken"], text))

    async def _show_file(self, a: Mapping[str, Any], case: Any, page: Mapping[str, Any],
                         data: dict[str, Any]) -> Any:
        """The answer for a file; with ``picture`` the picture itself beside it."""
        data["file"] = page["taken"]
        if page["file"]["type"] != "image" or "look" not in self.policy.tools and not a.get("picture"):
            return data
        if not a.get("picture"):
            if self._page_pictures(case) and page["file"]["kind"] not in ("heic", "avif"):
                data["look"] = {"why": "the tool look shows this picture", "picture": [page["evidence"]]}
            return data
        try:
            async with self._looks:
                seen = await Pic.prepare(await asyncio.to_thread(Pic.read_evidence, case, page["evidence"]))
        except (ValueError, RuntimeError, OSError) as e:
            return {**data, "picture_note": f"the picture cannot be shown: {e}"}
        return Shown(data, seen)

    @staticmethod
    def _in_case(case: Any, images: Any) -> None:
        """Which pictures of a page were taken into the case already."""
        from ..core.entities import entity_id
        for x in images:
            address = entity_id("url", x["url"])
            if item := next((r["src"] for r in case.store.relations(address)
                             if r["kind"] == "derived_from" and r["dst"] == address), ""):
                x["in_case"] = item

    async def _t_look(self, actor: str, a: dict[str, Any], case: Any) -> Any:
        sha = "" if ":" in a["picture"] else a["picture"].lower()
        item = None if sha else case.store.get_entity(a["picture"])
        stored = case.frame_path(item) if item else None        # taken from a page: the same rule as for one
        row = case.store.get_evidence(sha or stored.name) if sha or stored else None
        # a public page that an AI opened here, not one of which an archive says so
        public = row is not None and row["module"] == "web.page" and not case.sent_evidence()(row)
        if not self._images(case) and not (public and self._page_pictures(case)):
            raise self._images_off()
        async with self._looks:                     # each holds a whole file in memory
            seen = await Pic.prepare(await asyncio.to_thread(Pic.find, case, a["picture"]),
                                     part=a.get("part"))
        out: dict[str, Any] = {"width": seen.full[0], "height": seen.full[1],
                               "orientation": Pic.shape(seen.full),
                               "shown": {"width": seen.width, "height": seen.height}}
        if a.get("part"):
            out["part"] = a["part"]
        if not sha:
            out["entity_id"] = a["picture"]
        if row is not None and (sha or public):
            out["from"] = {"evidence": row["sha256"], "url": row["url"], "module": row["module"]}
        return Shown(out, seen)

    @staticmethod
    def _takes(name: str, ent: Any) -> bool:
        from ..core.registry import default_registry
        cls = default_registry().get(name)
        return cls is not None and ent.type in cls.input_types

    async def _t_record(self, actor: str, a: dict[str, Any], case: Any) -> Any:
        """What an AI concluded, as notes under its own name, never as the word of the investigator. It can
        change and take back its own ones (core/ai_notes.py)."""
        from ..core import ai_notes as N
        facts, gone = a.get("facts", []), a.get("withdraw", [])
        if not facts and not gone:
            raise ValueError("give facts, or withdraw")
        done: list[dict[str, Any]] = []
        room = MAX_AI_NOTES - sum(n["actor"].startswith(("ai:", "mcp:")) for n in case.store.notes())
        texts = [clean_text(f["text"], 2000).split("\n") for f in facts]
        # a line of the text that is nothing but an address is read as a source, so it is judged as one
        named = [x for f in facts for x in f.get("sources", ())] + [
            x.strip() for lines in texts for x in lines if only_address(x)]
        # what to put behind a source that proves nothing: nobody saw it, or there was no page
        marks: dict[str, str] = {}
        if named:
            unseen = await asyncio.to_thread(self.pages.unseen, case, named)
            marks = {x: N.missing(status) if status else N.NOT_SEEN for x, status in unseen.items()}

        def counted(i: int) -> None:                        # five of them count as a call
            if i and i % 5 == 0 and not self.rate.hit(actor):
                raise Denied(f"rate limit ({self.policy.max_calls_per_minute} calls/minute)")
        for i, f in enumerate(facts):
            await asyncio.sleep(0)                          # each one is a write: others get a turn
            try:
                counted(i)
                if room <= 0 and "replaces" not in f:
                    raise Denied("this case has too many notes of AI programs already")
                eid = self._about(case, f["about"], f.get("type"))
            except (Denied, LookupError, ValueError, OSError) as e:
                self._audit(case, actor, "record", {"about": f["about"]}, f"denied: {e}")
                done.append({"about": clean_text(f["about"], 200), "error": str(e)})
                continue
            first, *rest = texts[i]
            sources = {" ".join(clean_text(x, 500).split()): marks.get(x, "") for x in f.get("sources", ())}
            if only_address(first):             # the first line has no place for the mark
                sources = {first.strip(): marks.get(first.strip(), "")} | sources
            inside = {x.strip(): marks.get(x.strip(), "") for x in rest if only_address(x)}
            said = "\n".join([f"[{f['certainty']}] {first}",
                              *(x.strip() + inside[x.strip()] if x.strip() in inside else x
                                for x in rest),
                              *(x + mark for x, mark in sources.items())])
            there = next((n for n in case.store.notes(eid) if n["actor"] == actor
                          and N.without_marks(n["text"]) == N.without_marks(said)), None)
            how: Any = True
            try:
                if there and f.get("replaces") in (None, there["id"]):
                    note, how = there["id"], "already there"
                    if there["text"] != said:               # its source was opened since, or is gone
                        N.replace(case.store, note, eid, said, actor)
                elif "replaces" in f:
                    note, how = f["replaces"], "replaced"
                    if there:                               # the right one is there: the wrong one goes
                        N.withdraw(case.store, note, actor)
                        note = there["id"]
                    else:
                        N.replace(case.store, note, eid, said, actor)
                else:
                    note, room = N.add(case.store, eid, said, actor), room - 1
            except N.NotYours as e:
                self._audit(case, actor, "record", {"about": f["about"], "replaces": f["replaces"]},
                            f"denied: {e}")
                done.append({"about": clean_text(f["about"], 200), "error": f"{e}. Nothing was recorded"})
                continue
            named_here = inside | sources
            unread = [x for x, mark in named_here.items() if mark == N.NOT_SEEN]
            missing = [x for x, mark in named_here.items() if mark not in ("", N.NOT_SEEN)]
            done.append({"entity_id": eid, "note": note, "recorded": how,
                         **({"source_not_seen": unread} if unread else {}),
                         **({"source_missing": missing} if missing else {})})
        back: list[dict[str, Any]] = []
        for i, note in enumerate(gone, len(facts)):
            try:
                counted(i)
                about = N.withdraw(case.store, note, actor)
                back.append({"note": note, "withdrawn": True, "was_about": about})
            except (Denied, N.NotYours) as e:
                self._audit(case, actor, "record", {"withdraw": note}, f"denied: {e}")
                back.append({"note": note, "error": str(e)})
        hint = ("Nobody has seen a page at the addresses under source_not_seen in this case: never opened, "
                "or the site did not show it. The fact is kept and marked: open the address and record it "
                "again, or correct it with replaces")
        gone_hint = ("The addresses under source_missing were opened and answered that there is no page (404 "
                     "or 410); the note says so. That can only support that nothing is there: every other "
                     "fact needs another source")
        return {"facts": done, **({"withdrawn": back} if back else {}),
                **({"source_note": hint} if any("source_not_seen" in x for x in done) else {}),
                **({"missing_note": gone_hint} if any("source_missing" in x for x in done) else {})}

    @staticmethod
    def _about(case: Any, about: str, type_: str | None) -> str:
        """The item of the case that is meant; a new one for an address, name ... that is not in it yet."""
        from ..core.case import resolve_input
        from ..core.entities import ENTITY_TYPES
        if case.store.get_entity(about) is not None:
            return about
        if sensitive_kind(about):
            raise Denied("this holds an identity or payment number: nothing was stored")
        about = clean_text(about, 2000)
        head, _, rest = about.partition(":")
        if rest and head in ENTITY_TYPES and type_ in (None, head):     # an id: the type and the value
            type_, about = head, rest
        ent = resolve_input(about, allow_local_files=False, type=type_)
        if ent.type in ("file", "image"):
            raise Denied("files are added by the investigator")
        for t in ("account", ent.type):                 # https://github.com/name is there as an account
            if ent.type in ("url", "account") and case.store.get_entity(f"{t}:{ent.value}") is not None:
                return f"{t}:{ent.value}"
        if case.store.get_entity(ent.id) is None:
            ent.trust, ent.sources = "untrusted", ["ai"]        # its own words: see known_without_ai
            case.store.upsert_entity(ent)
        return str(ent.id)

    async def _t_write_summary(self, actor: str, a: dict[str, Any], case: Any) -> Any:
        """Where the investigation stands, one text for the case; without ``text`` the one that is there."""
        if "text" in a:
            return case.write_ai_summary(a["text"], a.get("sources", []), actor=actor)
        if a.get("sources"):
            raise ValueError("sources without a text: nothing was written")
        if (now := case.ai_summary()) is None:
            return {"summary": None}
        return {"summary": {"by": now["actor"], "at": now["ts"], "text": now["text"],
                            "sources": now["sources"]}}

    def _summary(self, case: Any) -> dict[str, Any]:
        """For other tools: that an AI has left one."""
        from ..core.ai_summary import about
        there = about(case.ai_summary()) if "write_summary" in self.policy.tools else None
        return {"summary": {**there, "read": "write_summary without text"}} if there else {}

    async def _t_graph_query(self, actor: str, a: dict[str, Any], case: Any) -> Any:
        limit = min(a.get("limit", 100), self.policy.max_items)
        ents = case.entities(type=a.get("type"), q=a.get("q"), limit=limit)
        ids = {e["id"] for e in ents}
        rels = [r for r in case.relations() if r["src"] in ids or r["dst"] in ids]
        left = max(0, len(rels) - 20 * self.policy.max_items)
        rels = rels[:20 * self.policy.max_items]
        said = brief(ents, rels, self.policy.max_items)
        self._twins(case, said["entities"])
        if left := left + said.pop("left_out", 0):      # items are not cut here: ``total`` counts them
            said["relations_left_out"] = left
        shown = ids | {r["id"] for r in rels}       # "gone": no source has shown it since a check
        return {**said, "total": case.store.count_entities(type=a.get("type"), q=a.get("q")),
                "notes": [{"id": n["id"], "about": n["entity_id"], "by": n["actor"],
                           "text": mask_sensitive(n["text"])[:500]}
                          for n in case.store.notes() if n["entity_id"] in ids][-MAX_NOTES * 2:],
                "gone": [{"id": k, **v} for k, v in case.gone().items() if k in shown],
                **self._summary(case), **self._look_hint(case, ents)}

    async def _t_leads(self, actor: str, a: dict[str, Any], case: Any) -> Any:
        """What is left to look at. Facts for a choice: nothing is run."""
        from ..core.leads import leads
        web, tools = self._web(case), self.policy.tools
        offers, visitors, more = self.pages.offers(case)
        async with self._counts:
            return await asyncio.to_thread(partial(
                leads, case, web=web and "open_page" in tools, images=self._images(case) and "look" in tools,
                limit=min(a.get("limit", 30), self.policy.max_items), offers=offers, visitors=visitors,
                more_links=more))

    async def _t_entity_get(self, actor: str, a: dict[str, Any], case: Any) -> Any:
        ent = case.entity(a["entity_id"])
        if ent is None:
            raise LookupError(f"no entity {a['entity_id']!r} in case")
        self._twins(case, [ent])
        shown = {ent["id"], *(r["id"] for r in ent["relations"])}
        return {**ent, "gone": [{"id": k, **v} for k, v in case.gone().items() if k in shown]}

    async def _t_findings(self, actor: str, a: dict[str, Any], case: Any) -> Any:
        from ..core.findings import findings
        keep = ("id", "severity", "kind", "params", "entity_id", "module", "evidence", "status")
        rows = [{k: f.get(k) for k in keep} for f in findings(case)
                if all(a.get(k) in (None, f.get(k)) for k in ("severity", "status"))]
        gaps: dict[tuple[str, str], dict[str, Any]] = {}        # one line for each module
        for f in rows:
            if f["kind"] == "module_failed":
                p = f["params"]
                gap = gaps.setdefault((f["module"], f["status"]), {
                    "module": f["module"], "status": f["status"], "times": 0, "inputs": [], "messages": []})
                gap["times"] += 1
                for k, v, most in (("inputs", p.get("input"), 5), ("messages", p.get("message"), 3)):
                    if v and v not in gap[k] and len(gap[k]) < most:
                        gap[k].append(v)
        rows = [f for f in rows if f["kind"] != "module_failed"]
        limit = min(a.get("limit", 100), self.policy.max_items)
        return {"total": len(rows), "findings": rows[:limit], **({"failed_modules": list(gaps.values())}
                                                                 if gaps else {})}

    async def _t_changes(self, actor: str, a: dict[str, Any], case: Any) -> Any:
        # reads only: what the investigator has not seen yet stays marked as new
        rows = [r for r in case.changes(since=a.get("since", 0),
                                        limit=min(a.get("limit", 100), self.policy.max_items))
                if r["attr"].rpartition(".")[2] != "path"]
        keep = ("id", "entity_id", "last_run", "not_checked")
        return {"changes": rows, "watches": [{k: w[k] for k in keep} for w in case.watches()]}

    async def _t_report(self, actor: str, a: dict[str, Any], case: Any) -> Any:
        # The draft is the investigator's: what is not finished yet does not go into a file that an AI asked
        # for, and everything that can be hidden is, whatever the draft says.
        options = {**default(), "mask": list(MASKS)}
        path = await asyncio.to_thread(partial(case.report, a.get("format", "md"), options=options))
        return {"file": path.name, "bytes": path.stat().st_size, "hidden": list(MASKS),
                "note": "For the investigator, in the folder 'reports' of the case. Without the "
                        "investigator's title, author and summary; names, phone numbers and "
                        "e-mail addresses are hidden. For another report the investigator uses OSINT "
                        "Studio or `osint report`."}

    async def _t_request_active(self, actor: str, a: dict[str, Any], case: Any) -> Any:
        level = a["level"]
        if level == "direct" and self._web(case):
            raise Denied("no approval needed: use run_passive or pivot_passive with level 'direct'")
        if level != "passive" and not getattr(self.policy, f"allow_{level}"):
            raise Denied(f"policy does not allow AI requests for level {level!r} "
                         f"(admin: set allow_{level} = true in {SYSTEM_POLICY})")
        ent = self._entity_for(case, a["action"], a["target"])
        self._check_scope(case, ent, level)
        modules = a.get("modules") or []
        self._check_modules(modules, ent.type, level)
        send, rest = self._name_senders(case, ent, modules, level)
        if level == "passive":
            if not send or self._name_known(case, ent) or self._web_covers(case, ent, level):
                raise Denied("no approval needed: use run_passive or pivot_passive")
            modules = send + (rest if modules else [])     # the card lists exactly what will run
        pending = [x for x in case.approvals("pending") if x["actor"] == actor]
        if len(pending) >= self.policy.max_pending_approvals:
            raise Denied(f"too many pending approval requests ({len(pending)}); wait for the investigator")
        args = {"action": a["action"], "target": a["target"], "level": level,
                "modules": modules, "entity": ent.id}
        if send:
            args["dns_name"] = dns_name(ent)      # shown on the approval card: what leaves the machine
        ap = case.create_approval(actor=actor, tool=f"{a['action']}:{level}", args=args,
                                  reason=clean_text(a["reason"], 2000))
        return {"approval": {k: ap.get(k) for k in ("id", "status", "tool", "args", "created")},
                "case": case.name,
                "next": ("Pending human approval. The investigator approves in OSINT Studio or with "
                         f"`osint approvals approve {ap.get('id')}`; then call run_approved.")}

    async def _t_run_approved(self, actor: str, a: dict[str, Any], case: Any) -> Any:
        ap = case.get_approval(a["approval_id"])
        if ap is None:
            raise LookupError(f"no approval {a['approval_id']!r} in case")
        if ap["status"] != "approved":
            raise Denied(f"approval {ap['id']} is {ap['status']}, not approved")
        if ap.get("resolved_by") not in RESOLVERS:
            raise Denied("approval was not resolved by the investigator")
        if ap["actor"] != actor:
            raise Denied("approval belongs to a different requester")
        now = self.clock()
        if not ap.get("resolved_at") or now - float(ap["resolved_at"]) > self.policy.approval_ttl_seconds:
            raise Denied(f"approval expired (must be used within {self.policy.approval_ttl_seconds}s)")
        args = ap["args"]
        action, level, target = args.get("action"), args.get("level"), args.get("target")
        if action not in ("run", "pivot") or level not in LEVELS or not isinstance(target, str):
            raise Denied("malformed approval")
        if level != "passive" and not getattr(self.policy, f"allow_{level}"):
            raise Denied(f"policy no longer allows level {level!r}")
        ent = self._entity_for(case, action, target)
        self._check_scope(case, ent, level)            # scope may have changed since the request
        modules = list(args.get("modules") or []) or None
        if level == "passive" and (not modules or args.get("dns_name") != dns_name(ent)):
            raise Denied("malformed approval")
        self._check_modules(modules, ent.type, level)
        if not _consume_approval(case, ap["id"], actor):
            raise Denied(f"approval {ap['id']} was already used")
        if action == "run":
            gen = case.run(target, modules=modules, level_max=level, actor=actor,
                       vouched=self.pages.allowed(case, ent))
        else:
            gen = case.pivot(target, modules=modules, level_max=level, actor=actor,
                       vouched=self.pages.allowed(case, ent))
        return {"approval_id": ap["id"], **(await self._run(gen, case))}
