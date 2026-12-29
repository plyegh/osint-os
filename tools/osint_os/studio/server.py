"""OSINT Studio backend (docs/contracts/studio-api.md). Security design: SECURITY.md.

    python -m osint_os.studio.server --port 0 --token-fd N

Binds 127.0.0.1 only, prints the chosen port on stdout, serves the built frontend from
``static/`` and the JSON/SSE API under ``/api``. Every request passes GuardMiddleware (Host /
Origin / Sec-Fetch checks, body limit, CSP + security headers); every ``/api`` request needs
the bearer token or the HttpOnly session cookie obtained through the one-time bootstrap code.
"""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import errno
import hashlib
import hmac
import importlib
import json
import logging
import os
import re
import secrets
import shutil
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import unicodedata
from collections.abc import AsyncIterator, Callable, Iterator, Mapping
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi import Path as PathParam
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, field_validator

from .. import __version__, api, catalog
from ..config import user_config_dir
from ..core import ai_summary, guides, ocr_langs
from ..core import sources as source_check
from ..core.case import (
    Case,
    clean_options,
    clean_title,
    generated_names,
    local_file_entity,
    resolve_input,
    validate_name,
)
from ..core.detect import INVISIBLE, mask_sensitive, sensitive_kind
from ..core.entities import ENTITY_TYPES, LEVEL_ORDER, Entity, InvalidEntity, normalize
from ..core.errors import CaseBusy, CaseDamaged, CaseNotFound, CaseUnavailable, InvalidCaseName, MaskTimeout
from ..core.findings import findings, set_status, verdicts
from ..core.fsutil import ensure_private_dir, private_umask, write_private
from ..core.registry import entity_from_id
from ..core.scope import in_scope
from ..core.store import IMPORTED
from . import system
from .security import COOKIE_NAME, CSRF_HEADER, Auth, GuardMiddleware, parse_cookie, read_token_fd
from .streams import RunManager, RunState, sse_relay
from .thumbs import PREVIEW, NoThumbnail, Thumbnails

log = logging.getLogger("osint_os.studio")

STATIC_DIR = Path(__file__).with_name("static")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
REPORT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
APPROVAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}$")
PROVIDER_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
SOURCE_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")   # same shape as core.secrets_store names
RUN_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
GUIDE_RE = re.compile(r"^[a-z][a-z0-9-]{0,39}$")
FINDING_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
ARM_DELAY = 1.5            # seconds: approve refused if the confirm nonce is younger (ux.md §6.2)
NONCE_TTL = 900.0
MAX_BODY = 1 << 20
MAX_UPLOAD = 512 << 20     # an added case file or a case archive; streamed to disk, never held in memory
UPLOAD_PATH = re.compile(r"/api/cases/(?:import|[^/]{1,64}/files)")
IMPORT_PREFIX = ".tmp-import-"
# These refusals in the audit log have the code `<setting>_off` (ai/policy.py). Before 1.3.0: only the words
REFUSED = {"ai_web": "this case does not let an AI visit web pages",
           "ai_images": "this case does not let an AI see its pictures"}
REFUSED_FOR = 3600.0
MAX_AI_NOTE = 8000        # text and ten addresses (ai/policy.py)
UPLOAD_IDLE = 60.0         # seconds without a single byte: an upload that stalled is given up
IMPORT_STALE = 6 * 3600.0  # seconds; an archive this old was left by a Studio that was killed
VIEW_PATH = re.compile(r"/api/(?:cases/[^/]{1,64}/reports/[^/]{1,128}|docs/[A-Z_]{1,20})/view")
DOCS = Path("/usr/share/osint-os/docs")     # the guides of the system, made when the image is built
DOC_NAMES = ("GUIDE", "INSTALL", "RESPONSIBLE_USE", "PRIVACY")
TZ_RE = r"^[A-Za-z][A-Za-z0-9_+-]{0,31}(/[A-Za-z0-9_+-]{1,31}){0,2}$"
VIEW_TYPES = {".html": "text/html; charset=utf-8", ".md": "text/plain; charset=utf-8"}
UPLOAD_RESERVE = 256 << 20  # free space that must remain after an upload
MAX_CASE_FILES = 2000
ACTOR = "gui"
EXPORT_SUFFIX = {"archive": "tar.zst", "csv": "csv.zip", "graphml": "graphml", "stix": "stix.json",
                 "geojson": "geojson"}
TARGET_KEYS = ("entity_id", "entity", "target", "input", "value", "text")

Level = Literal["passive", "direct", "active"]
ReportSection = Literal["summary", "findings", "unchecked", "notes", "changes", "evidence", "method"]
WatchId = Annotated[int, PathParam(ge=1, le=2**53)]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", str_max_length=20_000)


def _title(v: str) -> str:
    v = clean_title(v)
    if not v:
        raise ValueError("the title is empty")
    return v


Title = Annotated[str, Field(min_length=1, max_length=120), AfterValidator(_title)]


class CaseCreate(_Model):
    title: Title | None = None                          # free text; the folder name is generated
    name: str | None = Field(default=None, max_length=64)
    description: str = Field(default="", max_length=10_000)
    scope: list[Annotated[str, Field(max_length=300)]] = Field(default_factory=list, max_length=500)
    allow_external_llm: bool = False
    ai_web: bool = False
    ai_images: bool = False


class CasePatch(_Model):
    title: Title | None = None
    description: str | None = Field(default=None, max_length=10_000)
    scope: list[Annotated[str, Field(max_length=300)]] | None = Field(default=None, max_length=500)
    allow_external_llm: bool | None = None
    ai_web: bool | None = None          # an AI may open web pages without asking each time
    ai_images: bool | None = None       # an AI may see the pictures of the case
    ocr_langs: list[Annotated[str, Field(max_length=20)]] | None = Field(default=None, max_length=20)


class SourceCheck(_Model):
    names: list[Annotated[str, Field(max_length=100)]] | None = Field(default=None, min_length=1,
                                                                      max_length=200)


class RunOptions(_Model):
    phone_country: str | None = Field(default=None, pattern=r"^[A-Z]{2}$")

    @field_validator("phone_country")
    @classmethod
    def _known_country(cls, v: str | None) -> str | None:
        clean_options({"phone_country": v})
        return v


class RunRequest(_Model):
    input: str = Field(min_length=1, max_length=4096)
    type: str | None = Field(default=None, max_length=40)       # replaces detection
    options: RunOptions | None = None
    modules: list[Annotated[str, Field(max_length=100)]] | None = Field(default=None, max_length=200)
    level_max: Level = "passive"
    authorised: bool = False      # required for level_max=active (UI checkbox)


class PivotRequest(_Model):
    entity_id: str = Field(min_length=1, max_length=4200)
    modules: list[Annotated[str, Field(max_length=100)]] | None = Field(default=None, max_length=200)
    level_max: Level = "passive"
    authorised: bool = False


class FindingPatch(_Model):
    status: Literal["open", "confirmed", "rejected"]


class WatchCreate(_Model):
    entity_id: str = Field(min_length=1, max_length=4200)
    modules: list[Annotated[str, Field(max_length=100)]] | None = Field(default=None, max_length=200)
    every: Literal["manual", "daily", "weekly"] = "manual"


class WatchAuto(_Model):
    enabled: bool


class ChangesSeen(_Model):
    up_to: int = Field(ge=0, le=2**53)          # id of the newest change that was shown


class ExportRequest(_Model):
    format: Literal["archive", "csv", "graphml", "stix", "geojson"]


class CaseDelete(_Model):
    confirm: str = Field(max_length=64)


class NoteRequest(_Model):
    text: str = Field(min_length=1, max_length=20_000)


class EntityCreate(_Model):
    type: str = Field(max_length=40)
    value: str = Field(min_length=1, max_length=4096)
    note: str = Field(default="", max_length=20_000)
    source_url: str = Field(default="", max_length=4096)


class GuideTick(_Model):
    done: bool


class ReportOptions(_Model):
    """What the report holds (contract G3); a key that is left out keeps the value of the draft."""
    title: str = Field(default="", max_length=120)
    author: str = Field(default="", max_length=120)
    summary: str = Field(default="", max_length=100_000)
    sections: list[ReportSection] = Field(default_factory=list, max_length=7)
    appendix: list[Literal["values", "log"]] = Field(default_factory=list, max_length=2)
    mask: list[Literal["phones", "emails", "names"]] = Field(default_factory=list, max_length=3)
    tz: str = Field(default="UTC", pattern=TZ_RE)


class ReportRequest(_Model):
    format: Literal["html", "md", "json"] = "html"
    options: ReportOptions | None = None


class ApproveRequest(_Model):
    confirm: str = Field(min_length=16, max_length=200)
    authorised: bool = False
    case: str | None = Field(default=None, max_length=64)


class DenyRequest(_Model):
    case: str | None = Field(default=None, max_length=64)


class ProviderPatch(_Model):
    model: str | None = Field(default=None, max_length=200)
    enabled: bool | None = None


class KeyRequest(_Model):
    key: str = Field(min_length=1, max_length=4096)


class SourceKeyRequest(_Model):
    value: str = Field(min_length=1, max_length=4096)


class ChatMessage(_Model):
    role: Literal["user", "assistant"]
    content: str = Field(max_length=32_000)


class ChatRequest(_Model):
    case: str = Field(max_length=64)
    provider: str = Field(max_length=32)
    messages: list[ChatMessage] = Field(min_length=1, max_length=200)


class NetRequest(_Model):
    mode: Literal["direct", "tor", "tor-strict"]
    confirm: bool = False


class Prefs(_Model):
    lang: Literal["en", "ko"] = "en"
    theme: Literal["dark", "light"] = "dark"
    reduceMotion: bool = False  # noqa: N815 - JSON field names shared with the frontend
    tz: str | None = Field(default=None, pattern=TZ_RE)      # IANA name; None: nothing chosen yet
    ceilings: dict[Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")], Level] = Field(
        default_factory=dict, max_length=1000)
    lastCase: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")  # noqa: N815
    phoneCountry: str | None = Field(default=None, pattern=r"^[A-Z]{2}$")  # noqa: N815


def prefs_path() -> Path:
    return user_config_dir() / "studio.json"


def load_prefs() -> Prefs:
    p = prefs_path()
    try:
        if p.is_file() and not p.is_symlink() and p.stat().st_size < 256_000:
            saved = json.loads(p.read_bytes())
            if saved.pop("utc", False):         # 0.9.0 and older: "UTC" or the time zone of the system
                saved.setdefault("tz", "UTC")
            # a setting of another version does not take the rest with it
            return Prefs.model_validate({k: v for k, v in saved.items() if k in Prefs.model_fields})
    except (OSError, ValueError, AttributeError):
        log.warning("ignoring unreadable %s", p)
    return Prefs()


class ExchangeRequest(_Model):
    code: str = Field(min_length=16, max_length=200)


# --------------------------------------------------------------------------- app state
class Studio:
    def __init__(self, auth: Auth, *, registry: Mapping[str, Any] | None = None,
                 native_confirm: str = "active") -> None:
        if native_confirm not in ("active", "always", "never"):
            raise ValueError("native_confirm must be active|always|never")
        self.auth = auth
        self.registry = registry
        self.native_confirm = native_confirm
        self.host: str | None = None
        self.runs = RunManager()
        self.source_checks = RunManager()
        self.importing = asyncio.Lock()
        self.system = system.SystemCache()
        self.thumbs = Thumbnails()
        self._nonces: dict[str, tuple[str, float]] = {}
        self._nonce_lock = threading.Lock()

    # cases ----------------------------------------------------------------------
    def open_case(self, name: str) -> Case:
        if self.registry is not None:
            return Case.open(api.cases_root(), name, registry=self.registry)
        return api.open_case(name)

    @contextlib.contextmanager
    def case(self, name: str) -> Iterator[Case]:
        c = self.open_case(name)
        try:
            yield c
        finally:
            c.close()

    # approval confirm nonces ----------------------------------------------------
    def nonce_for(self, approval_id: str) -> str:
        """Confirm nonce for an approval card. Re-used while valid, so polling does not restart
        the server-side arm delay; single use on approve."""
        now = time.monotonic()
        with self._nonce_lock:
            for k, (_, t) in list(self._nonces.items()):
                if now - t > NONCE_TTL:
                    del self._nonces[k]
            cur = self._nonces.get(approval_id)
            if cur is None:
                cur = (secrets.token_urlsafe(24), now)
                self._nonces[approval_id] = cur
            return cur[0]

    def consume_nonce(self, approval_id: str, value: str) -> str | None:
        """None if ok, else the reason. Single use; the nonce is gone afterwards either way."""
        now = time.monotonic()
        with self._nonce_lock:
            cur = self._nonces.pop(approval_id, None)
        if cur is None:
            return "no confirmation pending for this approval; reload it"
        expected, issued = cur
        if not hmac.compare_digest(expected.encode(), value.encode()):
            return "confirmation does not match"
        if now - issued < ARM_DELAY:
            return "approved too quickly after it was shown; review it and try again"
        if now - issued > NONCE_TTL:
            return "confirmation expired; reload the approval"
        return None


def _err(status: int, detail: str) -> HTTPException:
    return HTTPException(status_code=status, detail=detail)


class CodedError(HTTPException):
    """An error with a stable ``code``, for which the frontend has words of its own."""

    def __init__(self, status: int, detail: str, code: str, **more: str) -> None:
        super().__init__(status_code=status, detail=detail)
        self.more = {"code": code, **more}


#: What SQLite says when the disk is full, the file cannot be read or written, or permission is refused.
_NOT_NOW = {sqlite3.SQLITE_FULL, sqlite3.SQLITE_IOERR, sqlite3.SQLITE_CANTOPEN, sqlite3.SQLITE_READONLY,
            sqlite3.SQLITE_PERM, sqlite3.SQLITE_AUTH}
_BROKEN = {sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB}


def _unavailable() -> CodedError:
    return CodedError(503, "the case cannot be opened now: disk full or no permission", CaseUnavailable.code)


def _database_error(e: sqlite3.Error) -> HTTPException:
    """Only a file that SQLite calls broken is damaged (contract 1.0.0, E4): a user who reads that word
    replaces good work with a backup."""
    code = (getattr(e, "sqlite_errorcode", None) or 0) & 0xFF
    if code in _BROKEN:
        return _err(409, "the database of this case is damaged")
    if code in _NOT_NOW:
        return _unavailable()
    if code in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED) or "locked" in str(e):
        return _err(503, "the case is busy; try again")
    return _err(500, "the database of this case gave an error")


@contextlib.contextmanager
def _mapped_errors() -> Iterator[None]:
    try:
        yield
    except HTTPException:
        raise
    except (CaseNotFound, FileNotFoundError) as e:
        raise _err(404, str(e)[:300]) from e
    except InvalidCaseName as e:
        raise _err(400, str(e)[:300]) from e
    except PermissionError as e:
        if e.errno is not None:                 # refused by the system, not by a rule of ours
            raise _unavailable() from e
        raise _err(403, str(e)[:300]) from e
    except FileExistsError as e:
        raise _err(409, str(e)[:300]) from e
    except CaseBusy as e:
        raise CodedError(409, str(e)[:300], CaseBusy.code) from e
    except CaseDamaged as e:
        raise _err(409, "the database of this case is damaged") from e
    except CaseUnavailable as e:
        raise _unavailable() from e
    except sqlite3.Error as e:
        raise _database_error(e) from e
    except OSError as e:
        if e.errno in (errno.ENOSPC, errno.EDQUOT):
            raise CodedError(507, "not enough free disk space", "no_space") from e
        if e.errno in (errno.EROFS, errno.EIO):
            raise _unavailable() from e
        raise
    except MaskTimeout as e:
        raise CodedError(503, "hiding took too long; no file was written", MaskTimeout.code) from e
    except LookupError as e:
        raise _err(404, str(e)[:300]) from e
    except (ValueError, TypeError, InvalidEntity) as e:
        raise _err(400, str(e)[:300]) from e


def _entity_for_target(raw: Any) -> Entity | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    ent = entity_from_id(raw)
    if ent is not None:
        return ent
    cands = api.detect(raw[:4096])
    if not cands:
        return None
    try:
        return Entity(type=cands[0]["type"], value=cands[0]["value"])
    except InvalidEntity:
        return None


def approval_view(studio: Studio, case: Case, ap: dict[str, Any]) -> dict[str, Any]:
    """Approval record + what the card needs: level, target, backend scope check, nonce."""
    args = ap.get("args") if isinstance(ap.get("args"), dict) else {}
    level = str(args.get("level") or args.get("level_max") or "active")
    two_levels = "level" in args and args.get("level_max", args["level"]) != args["level"]
    if two_levels or level not in LEVEL_ORDER \
            or level == "passive" and not isinstance(args.get("dns_name"), str):
        level = "active"        # the gateway asks for "passive" only to send one name to DNS (C7)
    target_raw = next((args[k] for k in TARGET_KEYS if isinstance(args.get(k), str)), None)
    ent = _entity_for_target(target_raw)
    scope = case.settings.get("scope") or []
    scope_ok: bool | None = None
    if ent is not None:
        try:
            scope_ok = bool(scope) and in_scope(ent, scope)
        except ValueError:
            scope_ok = False
    view = {**ap, "case": case.name, "level": level, "malformed": two_levels,
            "target": {"raw": target_raw, "type": ent.type if ent else None,
                       "value": ent.value if ent else None, "in_scope": scope_ok},
            "scope": list(scope)}
    if ap.get("status") == "pending":
        view["confirm"] = studio.nonce_for(str(ap["id"]))
    return view


LEVEL_WORDS = {"en": {"passive": "Indirect", "direct": "Contacts target", "active": "Scans target"},
               "ko": {"passive": "간접 수집", "direct": "대상에 접속", "active": "대상을 스캔"}}
CONFIRM_TEXT = {
    "en": ("OSINT Studio: approve a request", "Approve",
           "Approve this request?\n\nCase: {case}\nLevel: {level}\nRequested by: {actor}\nTool: {tool}\n"
           "Target: {target}\n{dns}Reason (from the AI, unverified): {reason}\nNumber: {id}",
           "Name sent to outside DNS servers: {name}\n"),
    "ko": ("OSINT Studio: 요청 승인", "승인",
           "이 요청을 승인할까요?\n\n케이스: {case}\n수준: {level}\n요청한 쪽: {actor}\n도구: {tool}\n"
           "대상: {target}\n{dns}이유 (AI 제공, 검증되지 않음): {reason}\n번호: {id}",
           "외부 DNS 서버로 보낼 이름: {name}\n"),
}


def _native_confirm(text: str) -> bool | None:
    from ..core.confirm import confirm_dialog, has_display
    if not (has_display() and shutil.which("zenity")):
        return None
    title, ok, *_ = CONFIRM_TEXT[load_prefs().lang]
    return confirm_dialog(title, text, ok_label=ok)


def _ai(module: str) -> Any:
    try:
        return importlib.import_module(f"osint_os.ai.{module}")
    except ImportError as e:
        raise _err(503, "AI layer not installed") from e


def found_at(raw: str) -> str:
    """The address an investigator found something at: http(s), a real host, no user name or password."""
    url = raw.strip()
    try:
        u = urlsplit(url)
        if u.username is not None or u.password is not None or "\\" in url \
                or any(c.isspace() or not c.isprintable() for c in url) or url != url.translate(INVISIBLE):
            raise ValueError("not a plain web address")
        normalize("url", url)
    except ValueError as e:                     # InvalidEntity too; its text repeats the input
        raise CodedError(422, "not a plain http(s) address without a password", "bad_source_url") from e
    return url


def upload_name(raw: str) -> str:
    """Safe file name for an added file. Letters of any script stay (the investigator must
    recognise it); separators, control/format characters and leading dots or dashes do not."""
    base = unicodedata.normalize("NFC", mask_sensitive(raw)).replace("\\", "/").rsplit("/", 1)[-1]
    base = "".join(c if c.isalnum() or c in " ._-()+,=@#" or unicodedata.category(c).startswith("M")
                   else "_" for c in base)
    base = " ".join(base.split()).lstrip(".-_ ").rstrip(". ")
    stem, dot, ext = base.rpartition(".")
    if not dot or not 0 < len(ext) <= 10:
        stem, ext = base, ""
    while len(stem.encode()) > 150:
        stem = stem[:-1]
    return (f"{stem}.{ext}" if ext else stem) or "file"


def _link_unique(tmp: str, root: Path, name: str) -> Path:
    """Give ``tmp`` its final name without ever replacing an existing file."""
    stem, dot, ext = name.rpartition(".")
    if not dot:
        stem, ext = name, ""
    for i in range(1, MAX_CASE_FILES + 2):
        target = root / (name if i == 1 else f"{stem} ({i}){dot}{ext}")
        try:
            os.link(tmp, target, follow_symlinks=False)
            return target
        except FileExistsError:
            continue
    raise _err(409, "too many files with this name")


@asynccontextmanager
async def received_file(request: Request, root: Path,
                        prefix: str = ".tmp-") -> AsyncIterator[tuple[str, int, str]]:
    """Stream the raw request body into a private file (0600) in ``root``: (path, size, sha256).
    The file is gone afterwards, whatever happens."""
    declared = request.headers.get("content-length", "")
    if not declared.isdigit() or int(declared) == 0:
        raise CodedError(400, "the file is empty", "empty")
    if shutil.disk_usage(root).free < int(declared) + UPLOAD_RESERVE:
        raise CodedError(507, "not enough free disk space for this file", "no_space")
    with private_umask():
        fd, tmp = tempfile.mkstemp(dir=root, prefix=prefix)
    digest, size = hashlib.sha256(), 0
    try:
        with os.fdopen(fd, "wb") as fh:
            pieces = request.stream()
            while True:
                try:
                    chunk = await asyncio.wait_for(anext(pieces), UPLOAD_IDLE)
                except StopAsyncIteration:
                    break
                except TimeoutError as e:
                    raise CodedError(408, "the upload stalled", "cut_off") from e
                size += len(chunk)
                digest.update(chunk)
                await asyncio.to_thread(fh.write, chunk)
            fh.flush()
            await asyncio.to_thread(os.fsync, fh.fileno())
        if size != int(declared):
            raise CodedError(400, "the upload was cut off", "cut_off")
        yield tmp, size, digest.hexdigest()
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)


async def save_upload(request: Request, root: Path, name: str) -> tuple[Path, int, str]:
    """Stream the raw request body into ``root`` (0600, no overwrite): (path, size, sha256)."""
    ensure_private_dir(root)
    if sum(1 for _ in root.iterdir()) >= MAX_CASE_FILES:
        raise _err(409, f"a case can hold at most {MAX_CASE_FILES} added files")
    async with received_file(request, root) as (tmp, size, sha):
        return _link_unique(tmp, root, name), size, sha


def drop_stale_imports(root: Path) -> None:
    """Archives that a killed Studio could not delete. Only our own prefix, never a directory."""
    with contextlib.suppress(OSError):
        for p in root.glob(IMPORT_PREFIX + "*"):
            if time.time() - p.lstat().st_mtime > IMPORT_STALE:
                p.unlink()


def refused_settings(case: Case) -> list[str]:
    """Settings of this case that are off and that the AI program beside it was refused for a short time ago.
    The chat of Studio asks by itself, and a refusal from before the investigator last decided does not
    count."""
    open_ = {k for k in REFUSED if not case.settings[k]}
    found, since = [], time.time() - REFUSED_FOR
    for row in reversed(case.audit(limit=1000) if open_ else []):
        if not open_ or row["ts"] < since:
            break
        if row["action"] == "case.update_settings" and row["result"] == "ok":
            open_ -= row["params"].keys()
        elif row["action"] == "ai.tool" and row["actor"].startswith("mcp:"):
            code = row["params"].get("code")
            hit = {k for k in open_ if (code == f"{k}_off" if code else
                                        row["result"].startswith("denied: ") and REFUSED[k] in row["result"])}
            open_ -= hit
            found += hit
    return sorted(found)


# --------------------------------------------------------------------------- app factory
def create_app(auth: Auth, *, host: str | None = None, registry: Mapping[str, Any] | None = None,
               native_confirm: str = "active", static_dir: Path = STATIC_DIR,
               max_body: int = MAX_BODY, max_upload: int = MAX_UPLOAD) -> FastAPI:
    studio = Studio(auth, registry=registry, native_confirm=native_confirm)
    studio.host = host

    @asynccontextmanager
    async def lifespan(_: FastAPI):  # type: ignore[no-untyped-def]
        drop_stale_imports(api.cases_root())
        yield
        await studio.runs.shutdown()
        await studio.source_checks.shutdown()

    app = FastAPI(title="OSINT Studio", version=__version__, docs_url=None, redoc_url=None,
                  openapi_url=None, lifespan=lifespan)
    app.state.studio = studio

    def require_auth(request: Request) -> str:
        if auth.check_bearer(request.headers.get("authorization")):
            return "bearer"
        if auth.check_cookie(parse_cookie(request.headers.get("cookie"), COOKIE_NAME)):
            # cookie-authenticated state changes need a custom header (forces a CORS
            # preflight for any cross-origin attacker, which we never answer)
            if request.method not in ("GET", "HEAD") and request.headers.get(CSRF_HEADER) != "1":
                raise _err(403, "missing CSRF header")
            return "cookie"
        raise _err(401, "authentication required")

    authed = [Depends(require_auth)]

    # -------------------------------------------------------------- session bootstrap
    @app.post("/api/session/bootstrap")
    def bootstrap(request: Request) -> dict[str, str]:
        if not auth.check_bearer(request.headers.get("authorization")):
            raise _err(401, "bearer token required")
        try:
            return {"code": auth.new_code()}
        except PermissionError as e:
            raise _err(429, str(e)) from e

    @app.post("/auth/exchange")
    def exchange(body: ExchangeRequest, request: Request) -> Response:
        if request.headers.get("origin") != f"http://{studio.host}":
            raise _err(403, "origin required")
        session = auth.exchange(body.code)
        if session is None:
            raise _err(401, "invalid or expired code")
        resp = Response(status_code=204)
        resp.set_cookie(COOKIE_NAME, session, httponly=True, samesite="strict", path="/", secure=False)
        return resp

    # -------------------------------------------------------------- health / system
    @app.get("/api/health", dependencies=authed)
    def health() -> dict[str, Any]:
        return {"ok": True, "version": __version__, "live": system.is_live()}

    @app.get("/api/system", dependencies=authed)
    def get_system(refresh: bool = False) -> dict[str, Any]:
        return studio.system.get(refresh)

    @app.get("/api/system/net", dependencies=authed)
    def get_net() -> dict[str, Any]:
        """The network mode by itself: it is there long before the self-test is done."""
        return system.net_mode()

    @app.post("/api/system/net", dependencies=authed)
    def set_net(body: NetRequest) -> dict[str, Any]:
        if not body.confirm:
            raise _err(400, "confirm required")
        if studio.runs.active():
            raise _err(409, "stop running investigations before changing the network mode")
        if studio.source_checks.active():
            raise _err(409, "stop the source check before changing the network mode")
        try:        # the lock also knows of a check that was started in a terminal, and keeps new ones out
            with _mapped_errors(), source_check.no_check():
                res = system.set_net_mode(body.mode)
        except source_check.CheckRunning as e:
            raise CodedError(409, "wait for the source check to end before changing the network mode",
                             "check_running") from e
        studio.system.invalidate()
        return res

    @app.get("/api/prefs", dependencies=authed)
    def get_prefs() -> dict[str, Any]:
        return load_prefs().model_dump()

    @app.put("/api/prefs", dependencies=authed)
    def put_prefs(body: Prefs) -> dict[str, Any]:
        write_private(prefs_path(), body.model_dump_json().encode())
        return body.model_dump()

    # -------------------------------------------------------------- discovery
    @app.get("/api/detect", dependencies=authed)
    def detect(q: str = Query(max_length=4096)) -> list[dict[str, Any]]:
        return api.detect(q)

    @app.get("/api/suggest", dependencies=authed)
    def suggest(q: str = Query(max_length=4096), category: str | None = Query(None, max_length=100),
                limit: int = Query(15, ge=1, le=50)) -> list[dict[str, Any]]:
        return api.suggest(q, limit=limit, category=category)

    @app.get("/api/modules", dependencies=authed)
    def modules() -> list[dict[str, Any]]:
        if registry is not None:
            return [{**cls.info(), "available": True, "missing": []}
                    for _, cls in sorted(registry.items())]
        return api.list_modules()

    @app.get("/api/guides", dependencies=authed)
    def list_guides(lang: Literal["en", "ko"] = "en") -> list[dict[str, Any]]:
        return [guides.localized(g, lang) for g in guides.load()]

    @app.get("/api/catalog", dependencies=authed)
    def browse_catalog(q: str = Query("", max_length=catalog.MAX_QUERY),
                       group: str | None = Query(None, max_length=20), free: bool = False,
                       no_signup: bool = False, kind: str | None = Query(None, max_length=20),
                       types: str = Query("", max_length=400), offset: int = Query(0, ge=0, le=100_000),
                       limit: int = Query(60, ge=1, le=200)) -> dict[str, Any]:
        wanted = [t for t in types.split(",") if t]
        if group not in (None, *catalog.GROUPS) or kind not in (None, *catalog.KINDS) \
                or not ENTITY_TYPES.issuperset(wanted):
            raise _err(422, "unknown group, kind or type")
        try:
            return catalog.browse(q, group, free, no_signup, kind, wanted or None, offset, limit)
        except (OSError, ValueError) as e:
            raise _err(503, "the tool list cannot be read") from e

    # -------------------------------------------------------------- cases
    def _case_row(c: dict[str, Any]) -> dict[str, Any]:
        with studio.case(c["name"]) as case:
            s = case.settings
            runs = case.store.runs()
            return {**c, "title": s.get("title") or c["name"], "scope": s["scope"],
                    "allow_external_llm": s["allow_external_llm"], "ai_web": s["ai_web"],
                    "ai_web_search": s["ai_web_search"], "ai_web_search_openai": s["ai_web_search_openai"],
                    "ai_images": s["ai_images"], "runs": len(runs),
                    "imported": s.get("imported"),
                    "updated": max([c["created"]] + [r["started"] for r in runs]),
                    "pending_approvals": len(case.approvals("pending"))}

    def _usable_cases() -> list[str]:
        return [c["name"] for c in api.list_cases()]

    def _in_every_case(ask: Callable[[Case], Any]) -> list[Any]:
        """The answers that are not empty; a case that cannot be read never hides the others."""
        out = []
        for name in _usable_cases():
            with contextlib.suppress(CaseNotFound, CaseDamaged, CaseUnavailable, sqlite3.Error, OSError):
                with studio.case(name) as case:
                    out.append(ask(case))
        return [x for x in out if x]

    @app.get("/api/cases", dependencies=authed)
    def list_cases() -> list[dict[str, Any]]:
        with _mapped_errors():
            out = []
            for c in api.list_cases(include_damaged=True):
                state = "damaged" if c.get("damaged") else "unavailable" if c.get("unavailable") else ""
                if not state:
                    try:
                        with _mapped_errors():
                            out.append(_case_row(c))
                        continue
                    except HTTPException as e:              # one case never hides the others
                        log.warning("case %s: %s", c["name"], e.detail)
                        if e.status_code == 404:
                            continue
                        state = "damaged" if e.status_code == 409 else "unavailable"
                out.append({"name": c["name"], "title": c.get("title") or c["name"], state: True})
            return out

    @app.post("/api/cases", dependencies=authed, status_code=201)
    def create_case(body: CaseCreate) -> dict[str, Any]:
        with _mapped_errors():
            case = api.create_case(body.name, title=body.title or "", description=body.description,
                                   scope=body.scope, allow_external_llm=body.allow_external_llm)
            try:
                case.audit_event(ACTOR, "case.create.gui", {"name": case.name})
                if on := {k: True for k in ("ai_web", "ai_images") if getattr(body, k)}:
                    case.update_settings(actor=ACTOR, **on)
                return {"name": case.name, **case.settings}
            finally:
                case.close()

    def _imported_before(sha256: str) -> list[str]:
        """Titles of the cases that came from this very file."""
        return _in_every_case(lambda case: case.settings.get("title") or case.name if (
            case.settings.get("imported") or {}).get("sha256") == sha256 else None)

    def _import(archive: str, sha256: str) -> dict[str, Any]:
        before = _imported_before(sha256)
        # its own folder name, or a generated one when a case has that already: the title tells them apart
        for name in (None, *generated_names()):
            try:
                with api.import_case(Path(archive), name=name, actor=ACTOR) as case:
                    return {"name": case.name, "imported": case.settings.get("imported"), "before": before}
            except FileExistsError:
                continue
        raise FileExistsError("no free case name left for today")

    @app.post("/api/cases/import", dependencies=authed, status_code=201)
    async def import_case(request: Request) -> dict[str, Any]:
        """A case archive of ours as the raw body. It is hostile input: core.importer checks it."""
        from ..core.importer import ImportRefused

        with _mapped_errors():
            root = ensure_private_dir(api.cases_root())
            async with received_file(request, root, IMPORT_PREFIX) as (tmp, _size, sha256):
                async with studio.importing:        # one at a time, but nobody waits for another's upload
                    try:
                        return await asyncio.to_thread(_import, tmp, sha256)
                    except ImportRefused as e:
                        raise CodedError(422, str(e)[:300], str(e.code)[:40]) from e
                    except CaseDamaged:
                        raise
                    except RuntimeError as e:                 # no zstd on this computer
                        raise _err(503, str(e)[:300]) from e
                    except OSError as e:
                        if e.errno in (errno.ENOSPC, errno.EDQUOT):
                            raise CodedError(507, "not enough free disk space", "no_space") from e
                        raise

    def _case_info(case: Case) -> dict[str, Any]:
        st = case.store
        return {"name": case.name, "path": str(case.path), **case.settings,
                "counts": {t: st.count(t) for t in ("entities", "relations", "evidence", "runs", "notes")},
                "pending_approvals": len(case.approvals("pending"))}

    @app.get("/api/cases/{name}", dependencies=authed)
    def get_case(name: str) -> dict[str, Any]:
        with _mapped_errors(), studio.case(name) as case:
            return _case_info(case)

    @app.patch("/api/cases/{name}", dependencies=authed)
    def patch_case(name: str, body: CasePatch) -> dict[str, Any]:
        kw = body.model_dump(exclude_none=True)
        if body.ocr_langs is not None:
            try:
                ocr_langs.clean(body.ocr_langs)
            except ValueError as e:
                raise CodedError(422, str(e)[:300], "bad_ocr_langs") from e
        with _mapped_errors(), studio.case(name) as case:
            if kw:
                case.update_settings(actor=ACTOR, **kw)
            return _case_info(case)

    @app.delete("/api/cases/{name}", dependencies=authed, status_code=204)
    def delete_case(name: str, body: CaseDelete) -> Response:
        """The whole folder. ``confirm`` is the name again: a request by mistake deletes nothing."""
        if body.confirm != name:
            raise CodedError(422, "the name does not match", "bad_confirm")
        with _mapped_errors():
            api.delete_case(name, actor=ACTOR)
        studio.thumbs.forget()
        return Response(status_code=204)

    @app.get("/api/cases/{name}/graph", dependencies=authed)
    def graph(name: str) -> dict[str, Any]:
        with _mapped_errors(), studio.case(name) as case:
            return case.graph(roles=True)

    @app.get("/api/cases/{name}/entities", dependencies=authed)
    def entities(name: str, type: str | None = Query(None, max_length=40),
                 q: str | None = Query(None, max_length=1000),
                 limit: int = Query(1000, ge=1, le=10_000),
                 offset: int = Query(0, ge=0, le=10_000_000)) -> list[dict[str, Any]]:
        with _mapped_errors(), studio.case(name) as case:
            return case.entities(type=type, q=q, limit=limit, offset=offset)

    @app.get("/api/cases/{name}/entities/count", dependencies=authed)
    def count_entities(name: str, type: str | None = Query(None, max_length=40),
                       q: str | None = Query(None, max_length=1000)) -> dict[str, int]:
        with _mapped_errors(), studio.case(name) as case:
            return {"total": case.count_entities(q=q, type=type)}

    @app.post("/api/cases/{name}/entities", dependencies=authed, status_code=201)
    def add_entity(name: str, body: EntityCreate) -> dict[str, Any]:
        """Something the investigator found elsewhere (G2). Nothing is looked up."""
        if body.type not in ENTITY_TYPES:
            raise _err(422, "unknown input type")
        source = found_at(body.source_url) if body.source_url.strip() else ""
        with _mapped_errors(), studio.case(name) as case:
            try:
                if body.type in ("file", "image"):          # a name alone has no content: /files
                    raise InvalidEntity("a file has to be added")
                ent = resolve_input(body.value, type=body.type, allow_local_files=True)
            except InvalidEntity as e:
                raise CodedError(422, "the value does not fit the chosen type", "bad_value",
                                 type=body.type) from e
            ent.trust = "analyst"
            ent.sources = ["input"]
            if source:
                ent.attrs["source_url"] = source
            case.store.seed_entity(ent)
            case.audit_event(ACTOR, "entity.add", {"entity_id": ent.id,
                                                    "source_url": mask_sensitive(source)[:1000]})
            note = "\n".join(x for x in (body.note.strip(), source) if x)
            if note:
                case.add_note(ent.id, note, ACTOR)
            return {"id": ent.id}

    @app.get("/api/cases/{name}/guides", dependencies=authed)
    def guide_ticks(name: str) -> dict[str, Any]:
        with _mapped_errors(), studio.case(name) as case:
            return guides.all_progress(case)

    @app.put("/api/cases/{name}/guides/{guide}/{step}", dependencies=authed, status_code=204)
    def tick_guide(name: str, guide: str, step: str, body: GuideTick) -> Response:
        if not GUIDE_RE.fullmatch(guide) or not GUIDE_RE.fullmatch(step):
            raise _err(400, "invalid guide or step")
        with _mapped_errors(), studio.case(name) as case:
            guides.set_step(case, guide, step, body.done, ACTOR)
        return Response(status_code=204)

    @app.get("/api/cases/{name}/entities/{entity_id:path}", dependencies=authed)
    def entity(name: str, entity_id: str) -> dict[str, Any]:
        with _mapped_errors(), studio.case(name) as case:
            ent = case.entity(entity_id[:4200])
            if ent is None:
                raise _err(404, "entity not found (it may have been merged)")
            return ent

    @app.delete("/api/cases/{name}/entities/{entity_id:path}", dependencies=authed)
    def remove_entity(name: str, entity_id: str) -> dict[str, Any]:
        with _mapped_errors(), studio.case(name) as case:
            removed = case.remove_entity(entity_id[:4200], actor=ACTOR)
        studio.thumbs.forget()
        return {"removed": removed}

    @app.post("/api/cases/{name}/notes/{entity_id:path}", dependencies=authed, status_code=201)
    def add_note(name: str, entity_id: str, body: NoteRequest) -> dict[str, Any]:
        with _mapped_errors(), studio.case(name) as case:
            case.add_note(entity_id[:4200], body.text, ACTOR)
            return {"ok": True}

    @app.get("/api/cases/{name}/ai-notes", dependencies=authed)
    def ai_notes(name: str, limit: int = Query(500, ge=1, le=2000)) -> dict[str, Any]:
        """What an AI wrote into the case, the newest first. ``someone_else``: the items that an AI here (not
        the sender of an imported case) last judged to be somebody else. ``refused``: ``refused_settings``."""
        with _mapped_errors(), studio.case(name) as case:
            notes = case.store.notes()
            refused = refused_settings(case)
            summary = case.ai_summary()
        by_ai = [n for n in notes if n["actor"].removeprefix(IMPORTED).startswith(("ai:", "mcp:"))]
        keep = ("id", "entity_id", "ts", "actor")
        return {"total": len(by_ai),
                "items": [{**{k: n[k] for k in keep}, "text": n["text"][:MAX_AI_NOTE]}
                          for n in by_ai[::-1][:limit]],
                "someone_else": [k for k, v in verdicts(notes).items() if v == "someone_else"],
                "refused": refused, "summary_at": summary["ts"] if summary else 0}

    @app.get("/api/cases/{name}/ai-summary", dependencies=authed)
    def get_ai_summary(name: str, earlier: bool = False) -> dict[str, Any]:
        """Where an AI says the investigation stands, in pieces that hold no markup (core/ai_summary.py). Of
        the ones that it has replaced only who and when; their texts with ``earlier``."""
        with _mapped_errors(), studio.case(name) as case:
            now = case.ai_summary(earlier=True)

        def shown(s: dict[str, Any]) -> dict[str, Any]:
            return {k: s[k] for k in ("actor", "ts", "sources")} | {"blocks": ai_summary.blocks(s["text"])}

        def named(s: dict[str, Any]) -> dict[str, Any]:
            return shown(s) if earlier else {k: s[k] for k in ("actor", "ts")}
        return {"summary": shown(now) if now else None,
                "earlier": [named(x) for x in now["earlier"]] if now else []}

    @app.delete("/api/cases/{name}/ai-summary", dependencies=authed, status_code=204)
    def remove_ai_summary(name: str) -> Response:
        with _mapped_errors(), studio.case(name) as case:
            case.remove_ai_summary(actor=ACTOR)
        return Response(status_code=204)

    @app.get("/api/cases/{name}/findings", dependencies=authed)
    def get_findings(name: str) -> list[dict[str, Any]]:
        with _mapped_errors(), studio.case(name) as case:
            return findings(case)

    @app.put("/api/cases/{name}/findings/{finding_id}", dependencies=authed)
    def put_finding(name: str, finding_id: str, body: FindingPatch) -> dict[str, Any]:
        if not FINDING_RE.fullmatch(finding_id):
            raise _err(400, "invalid finding id")
        with _mapped_errors(), studio.case(name) as case:
            set_status(case, finding_id, body.status, ACTOR)
            return {"id": finding_id, "status": body.status}

    @app.get("/api/cases/{name}/thumbnails/{entity_id:path}", dependencies=authed)
    async def thumbnail(name: str, entity_id: str) -> Response:
        """Preview of a picture in <case>/files, decoded and re-encoded in the sandbox."""
        def find() -> tuple[Path, Any]:
            with studio.case(name) as case:
                ent = case.entity(entity_id[:4200])
                if ent and (frame := case.frame_path(ent)):
                    return frame.parent, str(frame)
                return case.path / "files", (
                    ent["attrs"].get("path") if ent and ent["type"] in ("image", "file") else None)

        with _mapped_errors():
            root, raw = await asyncio.to_thread(find)
            if not isinstance(raw, str):
                raise NoThumbnail("no preview")
            try:
                png = await studio.thumbs.get(root, raw)
            except (OSError, RuntimeError) as e:        # no ffmpeg, no bubblewrap, disk full
                raise _err(404, "no preview") from e
        return Response(png, media_type="image/png")

    @app.get("/api/cases/{name}/evidence", dependencies=authed)
    def evidence(name: str) -> list[dict[str, Any]]:
        with _mapped_errors(), studio.case(name) as case:
            return case.evidence()

    def _evidence_file(case: Case, sha256: str) -> Path:
        if not SHA_RE.fullmatch(sha256):
            raise _err(400, "invalid sha256")
        root = (case.path / "evidence").resolve()
        path = case.evidence_path(sha256)
        if path.is_symlink() or not path.resolve().is_relative_to(root):
            raise _err(400, "invalid evidence path")
        return path

    @app.get("/api/cases/{name}/evidence/{sha256}", dependencies=authed)
    def evidence_download(name: str, sha256: str) -> FileResponse:
        with _mapped_errors(), studio.case(name) as case:
            path = _evidence_file(case, sha256)
            case.audit_event(ACTOR, "evidence.download", {"sha256": sha256})
        return FileResponse(path, media_type="application/octet-stream",
                            filename=f"{sha256}.bin", content_disposition_type="attachment")

    @app.get("/api/cases/{name}/evidence/{sha256}/preview", dependencies=authed)
    async def evidence_preview(name: str, sha256: str) -> Response:
        """A JPEG or PNG of the evidence, decoded and re-encoded in the sandbox; never the file itself."""
        def find() -> Path:
            with studio.case(name) as case:
                path = _evidence_file(case, sha256).resolve()
                if case.store.get_evidence(sha256.lower()) is None or not case.files.unchanged(sha256):
                    raise NoThumbnail("not the evidence that was saved")
                return path

        with _mapped_errors():
            path = await asyncio.to_thread(find)
            try:
                png = await studio.thumbs.get(path.parent, str(path), box=PREVIEW)
            except (OSError, RuntimeError) as e:        # no ffmpeg, no bubblewrap, disk full
                raise _err(404, "no preview") from e
        return Response(png, media_type="image/png")

    @app.get("/api/cases/{name}/evidence/{sha256}/verify", dependencies=authed)
    def evidence_verify(name: str, sha256: str) -> dict[str, Any]:
        with _mapped_errors(), studio.case(name) as case:
            _evidence_file(case, sha256)
            return {"sha256": sha256, "ok": case.files.verify(sha256)}

    @app.get("/api/cases/{name}/timeline", dependencies=authed)
    def timeline(name: str) -> list[dict[str, Any]]:
        with _mapped_errors(), studio.case(name) as case:
            return case.timeline()

    @app.get("/api/cases/{name}/audit", dependencies=authed)
    def audit(name: str, limit: int = Query(500, ge=1, le=10_000)) -> dict[str, Any]:
        with _mapped_errors(), studio.case(name) as case:
            ok, message = case.verify_audit()
            return {"verify": {"ok": ok, "message": message}, "count": case.store.count("audit"),
                    "entries": case.audit(limit=limit)}

    # -------------------------------------------------------------- runs (SSE)
    async def _start(name: str, make_gen: Callable[[Case], Any], level: str,
                     authorised: bool, type_: str | None = None) -> dict[str, Any]:
        if level == "active" and not authorised:
            raise _err(400, "level 'active' needs the 'I am authorised to test this target' confirmation")
        with _mapped_errors():
            case = await asyncio.to_thread(studio.open_case, name)
        try:
            with _mapped_errors():
                try:
                    st = await studio.runs.start(name, make_gen(case), case.close)
                except InvalidEntity as e:
                    raise CodedError(422, "the value does not fit the chosen type", "bad_value",
                                     type=type_ or "") from e
        except OverflowError as e:
            raise _err(429, str(e)) from e
        return {"run_id": st.run_id}

    @app.post("/api/cases/{name}/files", dependencies=authed, status_code=201)
    async def add_file(
        name: str, request: Request,
        filename: Annotated[str, Query(alias="name", min_length=1, max_length=1000)],
    ) -> dict[str, Any]:
        """Copy a file of the investigator into the case (raw body). Returns the run input."""
        def folder() -> Path:
            with studio.case(name) as case:
                return case.path / "files"

        def note(file: str, size: int, sha: str) -> None:
            with studio.case(name) as case:
                case.audit_event(ACTOR, "file.add", {"file": file, "size": size, "sha256": sha})

        with _mapped_errors():
            renamed = sensitive_kind(filename) != ""        # upload_name stars such a number out
            root = await asyncio.to_thread(folder)
            path, size, sha = await save_upload(request, root, upload_name(filename))
            await asyncio.to_thread(note, path.name, size, sha)
            ent = await asyncio.to_thread(local_file_entity, str(path))
            return {"input": str(path), "name": path.name, "size": size, "sha256": sha,
                    "type": ent.type if ent else "file", "renamed": renamed}

    @app.post("/api/cases/{name}/runs", dependencies=authed, status_code=202)
    async def start_run(name: str, body: RunRequest) -> dict[str, Any]:
        if body.type is not None and body.type not in ENTITY_TYPES:
            raise _err(422, "unknown input type")
        options = body.options.model_dump(exclude_none=True) if body.options else None
        return await _start(name, lambda c: c.run(body.input, type=body.type, options=options,
                                                  modules=body.modules or None,
                                                  level_max=body.level_max, actor=ACTOR,
                                                  allow_local_files=True),
                            body.level_max, body.authorised, body.type)

    @app.post("/api/cases/{name}/pivot", dependencies=authed, status_code=202)
    async def pivot(name: str, body: PivotRequest) -> dict[str, Any]:
        return await _start(name, lambda c: c.pivot(body.entity_id, modules=body.modules or None,
                                                    level_max=body.level_max, actor=ACTOR,
                                                    allow_local_files=True),
                            body.level_max, body.authorised)

    @app.get("/api/cases/{name}/runs", dependencies=authed)
    def runs(name: str) -> dict[str, Any]:
        with _mapped_errors(), studio.case(name) as case:
            history = case.store.runs()[-200:]
            checks = case.watch_checks()
            for run in history:
                if run["id"] in checks:
                    run["watch"] = checks[run["id"]]
            return {"live": studio.runs.list(name), "history": history}

    def _state(manager: RunManager, name: str, run_id: str, missing: str) -> RunState:
        if not RUN_RE.fullmatch(run_id):
            raise _err(400, "invalid run id")
        st = manager.get(name, run_id)
        if st is None:
            raise _err(404, missing)
        return st

    def _run_state(name: str, run_id: str) -> RunState:
        return _state(studio.runs, name, run_id, "run not found (finished runs are in the timeline)")

    def _events(st: RunState, request: Request) -> StreamingResponse:
        last = request.headers.get("last-event-id", "0")
        last_id = int(last) if last.isdigit() and len(last) < 12 else 0
        return StreamingResponse(st.stream(last_id), media_type="text/event-stream",
                                 headers={"X-Accel-Buffering": "no"})

    @app.get("/api/cases/{name}/runs/{run_id}/events", dependencies=authed)
    async def run_events(name: str, run_id: str, request: Request) -> StreamingResponse:
        return _events(_run_state(name, run_id), request)

    @app.post("/api/cases/{name}/runs/{run_id}/cancel", dependencies=authed)
    async def cancel_run(name: str, run_id: str) -> dict[str, Any]:
        st = _run_state(name, run_id)
        if st.task is not None and not st.task.done():
            st.task.cancel()
        return {"ok": True}

    # -------------------------------------------------------------- reports
    @contextlib.contextmanager
    def _report_options() -> Iterator[None]:
        try:
            yield
        except ValueError as e:                 # its text may hold the summary
            raise CodedError(422, "the report cannot be made with these settings", "bad_options") from e

    @app.post("/api/cases/{name}/report", dependencies=authed)
    def report(name: str, body: ReportRequest, lang: Literal["en", "ko"] = "en") -> dict[str, Any]:
        with _mapped_errors(), studio.case(name) as case:
            given = body.options.model_dump(exclude_unset=True) if body.options else {}
            with _report_options():
                options = case.report_draft() | given
                path = case.report(body.format, lang=lang, options=options)
            case.audit_event(ACTOR, "report.request", {"format": body.format, "file": path.name,
                                                       "mask": options["mask"]})
            data = path.read_bytes()
            return {"path": str(path), "url": f"/api/cases/{name}/reports/{path.name}",
                    "name": path.name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                    "masked": options["mask"]}

    @app.get("/api/cases/{name}/report/draft", dependencies=authed)
    def report_draft(name: str) -> dict[str, Any]:
        with _mapped_errors(), studio.case(name) as case:
            return case.report_draft()

    @app.put("/api/cases/{name}/report/draft", dependencies=authed, status_code=204)
    def save_report_draft(name: str, body: ReportOptions) -> Response:
        with _mapped_errors(), studio.case(name) as case:
            with _report_options():
                case.save_report_draft(body.model_dump(exclude_unset=True))
        return Response(status_code=204)

    @app.get("/api/cases/{name}/reports", dependencies=authed)
    def reports(name: str) -> list[dict[str, Any]]:
        with _mapped_errors(), studio.case(name) as case:
            root = case.path / "reports"
            return [{"name": p.name, "size": p.stat().st_size, "mtime": p.stat().st_mtime}
                    for p in sorted(root.iterdir()) if p.is_file() and not p.is_symlink()
                    and REPORT_RE.fullmatch(p.name)] if root.is_dir() else []

    def _download(name: str, folder: str, filename: str, save_as: str = "") -> FileResponse:
        if not REPORT_RE.fullmatch(filename):
            raise _err(400, "invalid file name")
        with _mapped_errors(), studio.case(name) as case:
            root = (case.path / folder).resolve()
            path = case.path / folder / filename
            if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(root):
                raise _err(404, "no such file")
        return FileResponse(path, media_type="application/octet-stream", filename=save_as or filename,
                            content_disposition_type="attachment")

    @app.get("/api/cases/{name}/reports/{filename}", dependencies=authed)
    def report_download(name: str, filename: str) -> FileResponse:
        return _download(name, "reports", filename)

    @app.get("/api/cases/{name}/reports/{filename}/view", dependencies=authed)
    def report_view(name: str, filename: str) -> FileResponse:
        """The report as a page for the frame in Studio; GuardMiddleware adds FRAME_CSP to this path."""
        media = VIEW_TYPES.get(Path(filename).suffix)
        if media is None:
            raise _err(404, "this format is not shown")
        file = _download(name, "reports", filename)
        return FileResponse(file.path, media_type=media, content_disposition_type="inline")

    # -------------------------------------------------------------- the guides of the system, offline
    def _doc_file(name: str, lang: str) -> Path | None:
        """In the language of Studio, else in the other one."""
        if name not in DOC_NAMES:
            return None
        files = (DOCS / f"{name}.{x}.html" for x in (lang, "en" if lang == "ko" else "ko"))
        return next((f for f in files if f.is_file()), None)

    @app.get("/api/docs", dependencies=authed)
    def docs(lang: Literal["en", "ko"] = "en") -> list[str]:
        """Those that are on this computer."""
        return [name for name in DOC_NAMES if _doc_file(name, lang)]

    @app.get("/api/docs/{name}/view", dependencies=authed)
    def doc_view(name: str, lang: Literal["en", "ko"] = "en") -> FileResponse:
        file = _doc_file(name, lang)
        if file is None:
            raise _err(404, "no such document")
        return FileResponse(file, media_type=VIEW_TYPES[".html"], content_disposition_type="inline")

    # -------------------------------------------------------------- exports (contract E3)
    def _export_title(case: Case, filename: str) -> str:
        """Name of the copy that is saved: the title of the case instead of the name of its folder."""
        title = re.sub(r"[/\\]", "_", str(case.settings.get("title") or case.name))[:60]
        return upload_name(title + ".x")[:-2].rstrip() + "-" + filename.removeprefix(f"{case.name}-")

    @app.post("/api/cases/{name}/exports", dependencies=authed, status_code=201)
    def export(name: str, body: ExportRequest) -> dict[str, Any]:
        with _mapped_errors(), studio.case(name) as case:
            root = ensure_private_dir(case.path / "exports", within=case.path)
            stamp = f"{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{secrets.token_hex(2)}"
            out = root / f"{case.name}-{stamp}.{EXPORT_SUFFIX[body.format]}"
            try:
                path = case.export(out) if body.format == "archive" else case.export_data(body.format, out)
            except CaseDamaged:
                raise
            except RuntimeError as e:                     # no zstd on this computer
                raise _err(503, str(e)[:300]) from e
            case.audit_event(ACTOR, "export.request", {"format": body.format, "file": path.name})
            made: dict[str, Any] = {"name": _export_title(case, path.name), "size": path.stat().st_size,
                                    "path": str(path),
                                    "url": f"/api/cases/{name}/exports/{path.name}"}
            if body.format == "archive":        # a backup that cannot be read back must not look like one
                from ..core.importer import problem
                made["import_problem"] = problem(path) or (
                    {"code": "upload_too_large", "message": "too large to be imported in Studio"}
                    if made["size"] > max_upload else None)
            return made

    @app.get("/api/cases/{name}/exports/{filename}", dependencies=authed)
    def export_download(name: str, filename: str) -> FileResponse:
        if not REPORT_RE.fullmatch(filename):
            raise _err(400, "invalid file name")
        with _mapped_errors(), studio.case(name) as case:
            title = _export_title(case, filename)
        return _download(name, "exports", filename, title)

    # -------------------------------------------------------------- watches (contract E1, E2)
    @app.get("/api/cases/{name}/watches", dependencies=authed)
    def watches(name: str) -> list[dict[str, Any]]:
        with _mapped_errors(), studio.case(name) as case:
            return case.watches()

    @app.get("/api/cases/{name}/watches/sources", dependencies=authed)
    def watch_sources(name: str,
                      entity_id: str = Query(min_length=1, max_length=4200)) -> list[dict[str, Any]]:
        with _mapped_errors(), studio.case(name) as case:
            return case.watch_sources(entity_id)

    @app.get("/api/cases/{name}/gone", dependencies=authed)
    def gone(name: str) -> dict[str, dict[str, Any]]:
        with _mapped_errors(), studio.case(name) as case:
            return case.gone()

    @app.post("/api/cases/{name}/watches", dependencies=authed, status_code=201)
    def add_watch(name: str, body: WatchCreate) -> dict[str, Any]:
        with _mapped_errors(), studio.case(name) as case:
            return case.add_watch(body.entity_id, modules=body.modules or None, every=body.every, actor=ACTOR)

    @app.delete("/api/cases/{name}/watches/{watch_id}", dependencies=authed, status_code=204)
    def remove_watch(name: str, watch_id: WatchId) -> Response:
        with _mapped_errors(), studio.case(name) as case:
            if not case.remove_watch(watch_id, actor=ACTOR):
                raise _err(404, "no such watch")
        return Response(status_code=204)

    @app.post("/api/cases/{name}/watches/{watch_id}/run", dependencies=authed, status_code=202)
    async def run_watch(name: str, watch_id: WatchId) -> dict[str, Any]:
        return await _start(name, lambda c: c.run_watch(watch_id, actor=ACTOR), "passive", False)

    @app.get("/api/cases/{name}/changes", dependencies=authed)
    def changes(name: str, since: float = Query(0.0, ge=0, allow_inf_nan=False),
                limit: int = Query(500, ge=1, le=5000)) -> list[dict[str, Any]]:
        with _mapped_errors(), studio.case(name) as case:
            return case.changes(since=since, limit=limit)

    @app.post("/api/cases/{name}/changes/seen", dependencies=authed, status_code=204)
    def changes_seen(name: str, body: ChangesSeen) -> Response:
        with _mapped_errors(), studio.case(name) as case:
            case.mark_changes_seen(body.up_to)
        return Response(status_code=204)

    def _scheduled() -> dict[str, int]:
        """What the automatic check would look at: it covers every case, not only the open one."""
        items = _in_every_case(lambda c: len({w["entity_id"] for w in c.watches() if w["every"] != "manual"}))
        return {"cases": len(items), "items": sum(items)}

    def _auto(work: Callable[[Any], dict[str, Any]]) -> dict[str, Any]:
        from ..core import watch
        try:
            return {**work(watch), "scheduled": _scheduled()}
        except (RuntimeError, OSError) as e:
            raise CodedError(503, str(e)[:300] or "not available", "unavailable") from e

    @app.get("/api/watch/auto", dependencies=authed)
    def watch_auto() -> dict[str, Any]:
        return _auto(lambda w: w.auto_status())

    @app.put("/api/watch/auto", dependencies=authed)
    def set_watch_auto(body: WatchAuto) -> dict[str, Any]:
        def work(w: Any) -> dict[str, Any]:
            w.auto_set(body.enabled)
            return w.auto_status()
        return _auto(work)

    # -------------------------------------------------------------- approvals (human path)
    def _find_approval(approval_id: str, case_name: str | None) -> tuple[Case, dict[str, Any]]:
        if not APPROVAL_RE.fullmatch(approval_id):
            raise _err(400, "invalid approval id")
        for n in [case_name] if case_name else _case_names():
            try:
                with _mapped_errors():
                    c = studio.open_case(n)
            except HTTPException:
                if case_name:
                    raise
                continue
            ap = c.get_approval(approval_id)
            if ap is not None:
                return c, ap
            c.close()
        raise _err(404, "approval not found")

    no_approvals: dict[str, tuple[Any, ...]] = {}       # case -> _database_state when nothing was waiting

    def _case_names() -> list[str]:
        """Folders that look like a case, without opening one: the window asks every few seconds."""
        root = api.cases_root()
        out = []
        for p in sorted(root.iterdir()) if root.is_dir() else ():
            with contextlib.suppress(InvalidCaseName, OSError):
                validate_name(p.name)
                if not p.is_symlink() and (p / "case.db").is_file():
                    out.append(p.name)
        for gone in no_approvals.keys() - set(out):
            no_approvals.pop(gone, None)
        return out

    def _database_state(name: str) -> tuple[Any, ...] | None:
        """Changes with every write to the case. None: written a moment ago, and the clock of the file system
        is too coarse to tell the next write from the last one."""
        state: list[tuple[int, int, int]] = []
        for file in ("case.db", "case.db-wal"):
            try:
                st = (api.cases_root() / name / file).stat()
            except FileNotFoundError:
                continue
            except OSError:
                return None
            if abs(time.time() - st.st_mtime) < 2:
                return None
            state.append((st.st_ino, st.st_size, st.st_mtime_ns))
        return tuple(state)

    @app.get("/api/approvals", dependencies=authed)
    def approvals(case: str | None = Query(None, max_length=64),
                  status: Literal["pending", "approved", "denied"] | None = "pending",
                  ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for n in [case] if case else _case_names():
            state = _database_state(n) if status == "pending" else None
            if state is not None and no_approvals.get(n) == state:
                continue
            try:
                with _mapped_errors(), studio.case(n) as c:
                    found = [approval_view(studio, c, ap) for ap in c.approvals(status)]
            except HTTPException:
                if case:
                    raise
                continue                                    # one case never hides the others
            out.extend(found)
            if state is not None and not found:
                no_approvals[n] = state
        return sorted(out, key=lambda a: a.get("created") or 0)

    @app.post("/api/approvals/{approval_id}/approve", dependencies=authed)
    def approve(approval_id: str, body: ApproveRequest) -> dict[str, Any]:
        case, ap = _find_approval(approval_id, body.case)
        with case:
            reason = studio.consume_nonce(approval_id, body.confirm)
            if ap["status"] != "pending":
                raise _err(409, f"approval is already {ap['status']}")
            view = approval_view(studio, case, ap)

            def refuse(why: str, status: int = 409) -> HTTPException:
                case.audit_event(ACTOR, "approval.resolve", {"id": approval_id}, f"refused: {why}"[:200])
                return _err(status, why)

            if reason:
                raise refuse(reason)
            if view["malformed"]:
                raise refuse("the request names two different levels; deny it")
            level, target = view["level"], view["target"]
            if target["in_scope"] is False and level != "passive":
                raise refuse("target is not in the case scope; add it to the scope first")
            if level == "active":
                if target["in_scope"] is not True:
                    raise refuse("ACTIVE needs a target inside the case scope")
                if not body.authorised:
                    raise refuse("ACTIVE needs the 'I am authorised to test this target' confirmation", 400)
            if studio.native_confirm == "always" or (studio.native_confirm == "active" and level == "active"):
                lang = load_prefs().lang
                _, _, question, dns = CONFIRM_TEXT[lang]
                text = question.format(
                    case=case.name, level=f"{LEVEL_WORDS[lang][level]} ({level.upper()})", id=approval_id,
                    actor=ap["actor"], tool=ap["tool"], target=target["raw"], reason=ap["reason"][:300],
                    dns=dns.format(name=ap["args"].get("dns_name")) if level == "passive" else "")
                answer = _native_confirm(text)
                if answer is None:
                    raise refuse("this approval needs the desktop confirmation dialog (zenity), "
                                 "which is not available")
                if not answer:
                    raise refuse("cancelled in the system dialog")
            with _mapped_errors():
                return case.resolve_approval(approval_id, True, ACTOR)

    @app.post("/api/approvals/{approval_id}/deny", dependencies=authed)
    def deny(approval_id: str, body: DenyRequest) -> dict[str, Any]:
        case, ap = _find_approval(approval_id, body.case)
        with case:
            if ap["status"] != "pending":
                raise _err(409, f"approval is already {ap['status']}")
            with _mapped_errors():
                res = case.resolve_approval(approval_id, False, ACTOR)
            studio.consume_nonce(approval_id, "")
            return res

    # -------------------------------------------------------------- AI (delegates to osint_os.ai)
    def _provider(p: str) -> str:
        if not PROVIDER_RE.fullmatch(p):
            raise _err(400, "invalid provider id")
        return p

    @app.get("/api/ai/providers", dependencies=authed)
    def ai_providers() -> list[dict[str, Any]]:
        mod = _ai("providers")
        # whitelist the fields we forward: never anything that could carry a key
        keep = ("id", "name", "configured", "enabled", "model", "local", "web_search")
        return [{k: p.get(k) for k in keep} for p in mod.list_providers()]

    @app.put("/api/ai/providers/{provider}", dependencies=authed)
    def ai_set_provider(provider: str, body: ProviderPatch) -> dict[str, Any]:
        mod = _ai("providers")
        with _mapped_errors():
            res = mod.set_provider(_provider(provider), model=body.model, enabled=body.enabled)
        keep = ("id", "name", "configured", "enabled", "model", "local", "web_search")
        return {k: res.get(k) for k in keep}

    @app.post("/api/ai/keys/{provider}", dependencies=authed, status_code=204)
    def ai_store_key(provider: str, body: KeyRequest) -> Response:
        mod = _ai("providers")
        with _mapped_errors():
            mod.store_key(_provider(provider), body.key)
        return Response(status_code=204)

    @app.delete("/api/ai/keys/{provider}", dependencies=authed, status_code=204)
    def ai_delete_key(provider: str) -> Response:
        mod = _ai("providers")
        with _mapped_errors():
            mod.delete_key(_provider(provider))
        return Response(status_code=204)

    # -------------------------------------------------------------- source check (contract S1)
    @app.get("/api/ocr/languages", dependencies=authed)
    def ocr_languages() -> list[dict[str, Any]]:
        return ocr_langs.languages()

    @app.get("/api/sources", dependencies=authed)
    def list_sources() -> dict[str, Any]:
        live = [r["run_id"] for r in studio.source_checks.list() if not r["done"]]
        return {**source_check.last(registry), "running": live[0] if live else None}

    @app.post("/api/sources/check", dependencies=authed, status_code=202)
    async def check_sources(body: SourceCheck | None = None) -> dict[str, str]:
        gen = source_check.check(body.names if body else None, actor=ACTOR, registry=registry)
        try:
            with _mapped_errors():
                st = await studio.source_checks.start("", gen, lambda: None, last="sources_finished")
        except source_check.CheckRunning as e:
            raise CodedError(409, str(e), "check_running") from e
        return {"id": st.run_id}

    @app.get("/api/sources/check/{check_id}/events", dependencies=authed)
    async def source_events(check_id: str, request: Request) -> StreamingResponse:
        return _events(_state(studio.source_checks, "", check_id, "source check not found"), request)

    @app.delete("/api/sources/check", dependencies=authed, status_code=204)
    async def stop_source_check() -> Response:
        await studio.source_checks.shutdown()       # waits for the end, so that a new one can start at once
        return Response(status_code=204)

    # -------------------------------------------------------------- collection-source API keys
    # Write-only: values go to the OS keyring through core.secrets_store and are never returned,
    # logged or echoed in error messages (exception texts from the store are not forwarded).
    def _source_store() -> Any:
        try:
            from ..core import secrets_store as store
        except ImportError as e:
            raise _err(503, "source key store not available") from e
        if not all(hasattr(store, a) for a in ("SOURCE_KEYS", "store_secret", "delete_secret",
                                                 "has_secret")):
            raise _err(503, "source key store not available")
        return store

    def _source_name(store: Any, name: str) -> str:
        if not SOURCE_KEY_RE.fullmatch(name):
            raise _err(400, "invalid source key name")
        if name not in store.SOURCE_KEYS:
            raise _err(404, "unknown source key")
        return name

    _KEYRING_FAILED = "could not access the OS keyring (is it unlocked?)"

    @app.get("/api/sources/keys", dependencies=authed)
    def source_keys() -> list[dict[str, Any]]:
        store = _source_store()
        avail = getattr(store, "keyring_available", None)
        keyring = bool(avail()) if callable(avail) else True
        out: list[dict[str, Any]] = []
        for name, desc in sorted(store.SOURCE_KEYS.items()):
            if not isinstance(name, str) or not SOURCE_KEY_RE.fullmatch(name):
                continue
            try:
                state: bool | None = bool(store.has_secret(name)) if keyring else None
            except (RuntimeError, OSError, ValueError):
                state = None                       # keyring locked/unavailable: "unknown"
            out.append({"name": name, "description": str(desc)[:300], "set": state})
        return out

    @app.put("/api/sources/keys/{name}", dependencies=authed, status_code=204)
    def source_key_store(name: str, body: SourceKeyRequest) -> Response:
        store = _source_store()
        name = _source_name(store, name)
        try:
            store.store_secret(name, body.value)
        except ValueError:
            raise _err(400, "key rejected: it must be a single non-empty line of at most "
                            "4096 bytes") from None
        except (RuntimeError, OSError):
            raise _err(503, _KEYRING_FAILED) from None
        log.info("source key stored: %s", name)          # name only, never the value
        return Response(status_code=204)

    @app.delete("/api/sources/keys/{name}", dependencies=authed, status_code=204)
    def source_key_delete(name: str) -> Response:
        store = _source_store()
        name = _source_name(store, name)
        try:
            store.delete_secret(name)
        except ValueError:
            raise _err(400, "invalid source key name") from None
        except (RuntimeError, OSError):
            raise _err(503, _KEYRING_FAILED) from None
        log.info("source key removed: %s", name)
        return Response(status_code=204)

    @app.post("/api/ai/chat", dependencies=authed)
    async def ai_chat(body: ChatRequest) -> StreamingResponse:
        chat = _ai("chat")
        provider = _provider(body.provider)
        with _mapped_errors():
            (await asyncio.to_thread(studio.open_case, body.case)).close()      # 404 early for unknown cases
            session = chat.ChatSession(body.case, provider, actor=f"ai:{provider}")
        messages = [m.model_dump() for m in body.messages]
        return StreamingResponse(sse_relay(session.stream(messages)), media_type="text/event-stream",
                                 headers={"X-Accel-Buffering": "no"})

    @app.exception_handler(HTTPException)
    async def http_error(_: Request, exc: HTTPException) -> JSONResponse:
        more = exc.more if isinstance(exc, CodedError) else {}
        return JSONResponse({"detail": exc.detail, **more}, status_code=exc.status_code)

    @app.exception_handler(RequestValidationError)
    async def validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
        # FastAPI's default 422 body echoes the offending input (it could be an API key or a
        # collected value): keep only where and why, never what.
        detail = [{"type": str(e.get("type", ""))[:80],
                   "loc": [str(x)[:80] for x in e.get("loc", ())][:10],
                   "msg": str(e.get("msg", ""))[:300]} for e in exc.errors()[:20]]
        return JSONResponse({"detail": detail}, status_code=422)

    @app.api_route("/api/{rest:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
                   dependencies=authed)
    def api_404(rest: str) -> None:
        raise _err(404, "not found")

    # -------------------------------------------------------------- static frontend
    if (static_dir / "index.html").is_file():
        @app.get("/auth")
        def auth_page() -> FileResponse:
            return FileResponse(static_dir / "auth.html", media_type="text/html")

        app.mount("/", StaticFiles(directory=static_dir, html=True), name="static")

    return GuardMiddleware(app, allowed_host=lambda: studio.host, max_body=max_body,
                           upload_path=UPLOAD_PATH, max_upload=max_upload,
                           frame_path=VIEW_PATH)  # type: ignore[return-value]


# --------------------------------------------------------------------------- entry point
def bind_socket(port: int) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", port))       # loopback only, never 0.0.0.0
    sock.listen(64)
    sock.set_inheritable(False)
    return sock


def http_config(app: Any) -> Any:
    import uvicorn

    from .connections import QuietProtocol
    return uvicorn.Config(app, log_level="warning", access_log=False, server_header=False,
                          date_header=False, proxy_headers=False, http=QuietProtocol,
                          ws="none", lifespan="on", limit_concurrency=64, timeout_keep_alive=5,
                          timeout_graceful_shutdown=3)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="osint-studio-server")
    p.add_argument("--port", type=int, default=0)
    p.add_argument("--token-fd", type=int, required=True,
                   help="inherited pipe fd carrying the hex session token (never argv/env)")
    p.add_argument("--native-confirm", choices=["active", "always"], default="active",
                   help="when approvals also need the zenity dialog (can only be made stricter)")
    a = p.parse_args(argv)
    if not 0 <= a.port <= 65535:
        p.error("invalid port")
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    try:
        token = read_token_fd(a.token_fd)
    except (OSError, ValueError, UnicodeDecodeError) as e:
        print(f"osint-studio-server: cannot read token: {e}", file=sys.stderr)
        return 2
    import uvicorn

    sock = bind_socket(a.port)
    port = sock.getsockname()[1]
    app = create_app(Auth(token), host=f"127.0.0.1:{port}", native_confirm=a.native_confirm)
    del token
    server = uvicorn.Server(http_config(app))
    print(port, flush=True)
    os.umask(0o077)
    asyncio.run(server.serve(sockets=[sock]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
