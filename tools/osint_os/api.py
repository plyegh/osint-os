"""Python API used by the CLI, the Studio backend and the AI gateway (docs/contracts/api.md).

Nothing outside osint_os.core / osint_os.api touches the case database directly.
"""
from __future__ import annotations

import contextlib
import logging
import pathlib
import re
from typing import Any

from .config import user_config_dir
from .core.case import Case, may_have_db, validate_name
from .core.case import cases_root as _cases_root
from .core.detect import detect as _detect
from .core.errors import CaseBusy, CaseDamaged, CaseNotFound, CaseUnavailable, InvalidCaseName, SensitiveInput
from .core.module import RunEvent
from .core.places import near_value
from .core.registry import default_registry, missing_bins, unavailable_reason

__all__ = ["Case", "CaseBusy", "CaseDamaged", "CaseNotFound", "CaseUnavailable", "InvalidCaseName",
           "RunEvent", "SensitiveInput", "cases_root", "create_case", "delete_case", "detect", "import_case",
           "list_cases", "list_modules", "open_case", "suggest"]

log = logging.getLogger(__name__)


def detect(text: str) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = [*_detect(text)]
    for c in found:
        if c["type"] == "geo" and (town := near_value(c["value"])):
            c["near"] = town
    return found


def list_modules() -> list[dict[str, Any]]:
    out = []
    registry = default_registry()
    for name in sorted(registry):
        cls = registry[name]
        missing = missing_bins(cls)
        # "reason" is "" when available, e.g. "not installed: missing binary maigret" otherwise.
        # Required API keys are not checked here (one keyring lookup per module); a run reports
        # them as a skip with the same wording.
        out.append({**cls.info(), "available": not missing, "missing": missing,
                    "reason": unavailable_reason(missing)})
    return out


#: what every text could be when it is nothing else
_NAMES = frozenset({"keyword", "person", "organization", "username"})
_COMPANY = re.compile(r"주식회사|유한회사|㈜|\(주\)")


def _for_question(text: str) -> list[dict[str, Any]] | None:
    """Catalog items for words that say what is asked for (a fake shop, a phone number), as on the tools page;
    None when it can be a name. Of a sentence that is not understood only what has all of its words."""
    from .catalog import browse, search
    if _COMPANY.search(text):
        return None
    found = browse(text, limit=200)
    if found["types"] or found["none"]:
        return list(found["items"])
    words = len(text.split())
    return search(text, limit=200) if words > 3 or words == 3 and text.islower() else None


def suggest(text_or_type: str, *, limit: int = 15, category: str | None = None) -> list[dict[str, Any]]:
    """Catalog items ranked for the detected input type (delegates to osint_os.catalog)."""
    try:
        from .catalog import suggest_for_types  # type: ignore[attr-defined]
    except ImportError:
        log.warning("catalog not available (osint_os.catalog.suggest_for_types missing)")
        return []
    from .core.entities import ENTITY_TYPES
    t = text_or_type.strip()
    types = [t] if t in ENTITY_TYPES else [c["type"] for c in _detect(t)]
    if not types:
        return []
    if t not in ENTITY_TYPES and _NAMES.issuperset(types) and (found := _for_question(t)) is not None:
        return [x for x in found if not category or x["category"].lower() == category.strip().lower()][:limit]
    return list(suggest_for_types(types, limit=limit, category=category))


def cases_root() -> pathlib.Path:
    return _cases_root()


def list_cases(*, include_damaged: bool = False) -> list[dict[str, Any]]:
    """All cases that can be read. One that cannot never hides the others: it is logged, or listed when the
    caller asks for it, with ``"damaged": True`` or, when nothing is known to be broken (no permission, disk
    full, another program), with ``"unavailable": True``."""
    root = cases_root()
    if not root.is_dir():
        return []
    from .core.removal import sweep, tidy
    sweep(root)
    tidy(root)
    out = []
    for p in sorted(root.iterdir()):
        try:
            validate_name(p.name)
        except InvalidCaseName:
            continue
        if p.is_symlink() or not may_have_db(p):
            continue
        try:
            with Case.open(root, p.name) as c:
                s = c.settings
                out.append({"name": c.name, "title": s["title"], "path": str(c.path), "created": s["created"],
                            "entities": c.store.count("entities"), "description": s["description"],
                            "description_by": s["description_by"]})
        except CaseNotFound:
            continue                    # deleted since the list was made
        except Exception as e:  # noqa: BLE001 - whatever it is, the others are shown
            log.warning("case %s cannot be read: %s", p.name, e)
            if include_damaged:
                out.append({"name": p.name, "title": "", "path": str(p), "created": 0.0, "entities": 0,
                            "description": "", "error": (str(e) or type(e).__name__)[:300],
                            "damaged" if isinstance(e, CaseDamaged) else "unavailable": True})
    return out


def create_case(name: str | None = None, *, title: str = "", description: str = "",
                scope: list[str] | None = None, allow_external_llm: bool = False,
                actor: str = "system") -> Case:
    return Case.create(cases_root(), name, title=title, description=description, scope=scope,
                       allow_external_llm=allow_external_llm, actor=actor)


def import_case(path: str | pathlib.Path, *, name: str | None = None, actor: str) -> Case:
    """A new case from an archive of ``Case.export``. Raises ``core.importer.ImportRefused`` (a
    ValueError with ``code``) for a bad archive, FileExistsError when the name is taken."""
    from .core.importer import import_case as take_over
    root = cases_root()
    return Case.open(root, take_over(root, pathlib.Path(path), name=name, actor=actor))


def open_case(name: str) -> Case:
    return Case.open(cases_root(), name)


def delete_case(name: str, *, actor: str) -> None:
    """The folder of the case with everything in it, for good, and its lines in the log of the AI gateway.
    Raises CaseNotFound, CaseBusy (``code`` ``run_active``) and PermissionError for anyone but the
    investigator (``cli``, ``gui``)."""
    from .core.removal import delete_case as remove
    remove(cases_root(), name, actor)
    from .ai.policy import GatewayLog
    GatewayLog().forget(name)
    current = user_config_dir() / "current-case"
    with contextlib.suppress(OSError, UnicodeError):
        if current.read_text(encoding="utf-8").strip() == name:
            current.unlink()
