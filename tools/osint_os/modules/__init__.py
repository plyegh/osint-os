"""Module registry — contract (①): REGISTRY maps module name -> Module subclass.

Each category package (infra, person, media) exposes `MODULES: list[type[Module]]`.
"""
from __future__ import annotations

import importlib
import logging

from ..core.module import Module

REGISTRY: dict[str, type[Module]] = {}

for _cat in ("infra", "person", "media"):
    try:
        _pkg = importlib.import_module(f"{__name__}.{_cat}")
    except Exception:  # a broken category must not take the engine down
        logging.getLogger(__name__).exception("failed to load module category %s", _cat)
        continue
    for _m in getattr(_pkg, "MODULES", []):
        REGISTRY[_m.name] = _m
