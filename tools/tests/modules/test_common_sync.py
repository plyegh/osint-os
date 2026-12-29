"""The category-local _common.py copies must stay byte-identical to the canonical infra copy."""

from __future__ import annotations

from pathlib import Path

import osint_os.modules as mods


def test_common_copies_identical():
    root = Path(mods.__file__).parent
    canon = (root / "infra" / "_common.py").read_bytes()
    for cat in ("person", "media"):
        assert (root / cat / "_common.py").read_bytes() == canon, f"{cat}/_common.py drifted from infra"


def test_registry_metadata_is_complete():
    from osint_os.core.entities import ENTITY_TYPES
    from osint_os.modules import REGISTRY

    assert len(REGISTRY) >= 20
    for name, m in REGISTRY.items():
        assert name == m.name and name.split(".")[0] == m.category
        assert m.input_types and m.input_types <= ENTITY_TYPES and m.output_types <= ENTITY_TYPES
        assert m.level in ("passive", "direct", "active") and 0 < m.rate_per_host <= 1.0
        assert all(h and h == h.lower() and "/" not in h for h in m.hosts)
        wide = {h for h in m.hosts if "*" in h}                 # one host for each user, nothing wider
        assert wide == ({"*.github.io"} if name == "person.github_site" else set())
        assert all(r == r.lower() for r in m.catalog_refs)
        info = m.info()
        assert info["name"] == name
