"""Python API used by the CLI, the Studio backend and the AI gateway (docs/contracts/api.md).

Nothing outside osint_os.core / osint_os.api touches the case database directly.
"""
from __future__ import annotations

import logging
import pathlib
from typing import Any

from .core.case import Case, validate_name
from .core.case import cases_root as _cases_root
from .core.detect import detect as _detect
from .core.errors import CaseNotFound, InvalidCaseName
from .core.module import RunEvent
from .core.runtime import default_registry, missing_bins, unavailable_reason

__all__ = ["Case", "CaseNotFound", "InvalidCaseName", "RunEvent", "cases_root", "create_case",
           "detect", "list_cases", "list_modules", "open_case", "suggest"]

log = logging.getLogger(__name__)


def detect(text: str) -> list[dict[str, Any]]:
    return _detect(text)


def list_modules() -> list[dict[str, Any]]:
    out = []
    registry = default_registry()
    for name in sorted(registry):
        cls = registry[name]
        missing = missing_bins(cls)
        # "reason" is "" when available, e.g. "not installed: missing binary sherlock" otherwise.
        # Required API keys are not checked here (one keyring lookup per module); a run reports
        # them as a skip with the same wording.
        out.append({**cls.info(), "available": not missing, "missing": missing,
                    "reason": unavailable_reason(missing)})
    return out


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
    return list(suggest_for_types(types, limit=limit, category=category))


def cases_root() -> pathlib.Path:
    return _cases_root()


def list_cases() -> list[dict[str, Any]]:
    root = cases_root()
    if not root.is_dir():
        return []
    out = []
    for p in sorted(root.iterdir()):
        try:
            validate_name(p.name)
        except InvalidCaseName:
            continue
        if p.is_symlink() or not (p / "case.db").is_file():
            continue
        with Case.open(root, p.name) as c:
            s = c.settings
            out.append({"name": c.name, "path": str(c.path), "created": s["created"],
                        "entities": c.store.count("entities"), "description": s["description"]})
    return out


def create_case(name: str, *, description: str = "", scope: list[str] | None = None,
                allow_external_llm: bool = False) -> Case:
    return Case.create(cases_root(), name, description=description, scope=scope,
                       allow_external_llm=allow_external_llm)


def open_case(name: str) -> Case:
    return Case.open(cases_root(), name)
