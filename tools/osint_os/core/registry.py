"""Registry lookups that need no network code."""
from __future__ import annotations

from collections.abc import Mapping

from .entities import LEVEL_ORDER, Entity, InvalidEntity, Level
from .module import Module
from .sandbox import find_binary


def default_registry() -> Mapping[str, type[Module]]:
    from ..modules import REGISTRY
    return REGISTRY


def missing_bins(cls: type[Module]) -> list[str]:
    """Binaries in ``Module.requires_bins`` that the sandbox's resolver cannot find."""
    return [b for b in cls.requires_bins if find_binary(b) is None]


def local_only(cls: type[Module]) -> bool:
    """Whether a check works on this computer only. The programs of the media modules run without network;
    ``infra.asn`` asks by DNS."""
    return (cls.level == "passive" and not cls.hosts and not cls.resolves_target and cls.name != "infra.asn"
            and (not cls.requires_bins or cls.category == "media"))


def unavailable_reason(missing: list[str], no_keys: list[str] | None = None) -> str:
    """User-facing reason a module cannot run ("" if it can)."""
    parts = []
    if missing:
        parts.append(f"not installed: missing binary {', '.join(missing)}")
    if no_keys:
        parts.append(f"no API key: {', '.join(no_keys)} (set it with `osint keys set NAME`)")
    return "; ".join(parts)


def check_level(level_max: str) -> Level:
    if level_max not in LEVEL_ORDER:
        raise ValueError(f"unknown level {level_max!r} (passive|direct|active)")
    return level_max  # type: ignore[return-value]


def entity_from_id(entity_id: str) -> Entity | None:
    type_, _, value = entity_id.partition(":")
    if not value or value.startswith("sha256-"):
        return None
    try:
        ent = Entity(type=type_, value=value)
    except InvalidEntity:
        return None
    return ent if ent.id == entity_id else None
