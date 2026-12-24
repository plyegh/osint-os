"""Every entity type that input detection can return must be handled by a registered module."""
from __future__ import annotations

import inspect
import re
import warnings

from osint_os.core import detect as detect_mod
from osint_os.core.detect import detect
from osint_os.modules import REGISTRY

# Types detect() can return that no module accepts yet. Module agents are adding them; the
# integrator removes entries as modules land (a stale entry only warns, so landing a module
# never breaks this test). Goal: empty.
_PENDING_TYPES: frozenset[str] = frozenset()

# One sample per detect() branch, so the source scan below cannot silently miss a type.
_SAMPLES = {
    "url": "https://example.com/a", "email": "a@example.com", "ip": "93.184.215.14",
    "netblock": "203.0.113.0/24", "asn": "AS15169", "crypto_address": "0x" + "ab" * 20,
    "aircraft": "icao:71be10", "vessel": "IMO 9074729",
    "hash": "d41d8cd98f00b204e9800998ecf8427e", "geo": "48.8584, 2.2945",
    "phone": "+1 415 555 0100", "domain": "example.com", "username": "octocat",
    "keyword": "some words", "person": "홍길동", "organization": "(주)카카오",
}


def detectable_types() -> set[str]:
    src = inspect.getsource(detect_mod)
    return set(re.findall(r"""_try\(\s*["']([a-z_]+)["']""", src))


def test_samples_cover_every_detect_branch() -> None:
    types = detectable_types()
    assert types == set(_SAMPLES), "update _SAMPLES for new detect() types"
    for t, sample in _SAMPLES.items():
        assert t in {c["type"] for c in detect(sample)}, (t, sample)


def test_every_detectable_type_has_a_module() -> None:
    covered: set[str] = set()
    for cls in REGISTRY.values():
        covered |= set(cls.input_types)
    uncovered = detectable_types() - covered
    assert not (uncovered - _PENDING_TYPES), (
        f"no registered module accepts {sorted(uncovered - _PENDING_TYPES)}")
    stale = _PENDING_TYPES & covered
    if stale:
        warnings.warn(f"_PENDING_TYPES entries now covered, remove them: {sorted(stale)}",
                      stacklevel=1)
