#!/usr/bin/env python3
"""Backend for the offline e2e smoke test (gui/scripts/e2e-smoke.cjs). Dev/test only, not shipped.

    OSINT_CASES_DIR=<tmp> XDG_CONFIG_HOME=<tmp> \
        tools/.venv/bin/python -I gui/scripts/e2e_backend.py --port 0 --token-fd 3

Seeds a small fixture case (no network) and replaces the collection-source key store with an
in-memory fake so the test never touches the user's real keyring; then runs the real Studio
server entry point (token through the inherited fd, 127.0.0.1 only, port printed on stdout).
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

FAKE_SOURCE_KEYS = {
    "github": "GitHub API token (code and user search)",
    "urlscan": "urlscan.io API key",
    "otx": "AlienVault OTX API key",
}


def _refuse_real_dirs() -> None:
    for var in ("OSINT_CASES_DIR", "XDG_CONFIG_HOME"):
        val = os.environ.get(var, "")
        if not val or not Path(val).is_dir():
            raise SystemExit(f"e2e_backend: {var} must point at an existing temp directory")


def seed() -> None:
    from osint_os import api
    from osint_os.core.entities import Entity, Relation

    case = api.create_case("e2e-fixture", description="offline e2e fixture <b>not bold</b>",
                           scope=["example.com"])
    try:
        st = case.store
        st.upsert_entity(Entity("domain", "example.com", trust="analyst", sources=["input"]))
        st.upsert_entity(Entity("ip", "203.0.113.7", sources=["infra.dns"]))
        st.upsert_relation(Relation("domain:example.com", "ip:203.0.113.7", "resolves_to"))
    finally:
        case.close()


def install_fake_store() -> None:
    from osint_os.core import secrets_store

    vault: dict[str, str] = {}

    def store_secret(name: str, value: str) -> None:
        if name not in FAKE_SOURCE_KEYS:
            raise ValueError("unknown secret name")
        if not value or len(value) > 4096 or any(c.isspace() for c in value):
            raise ValueError("malformed value")
        vault[name] = value

    def delete_secret(name: str) -> bool:
        return vault.pop(name, None) is not None

    def has_secret(name: str) -> bool:
        return name in vault

    secrets_store.SOURCE_KEYS = dict(FAKE_SOURCE_KEYS)   # type: ignore[attr-defined]
    secrets_store.store_secret = store_secret            # type: ignore[attr-defined]
    secrets_store.delete_secret = delete_secret          # type: ignore[attr-defined]
    secrets_store.has_secret = has_secret                # type: ignore[attr-defined]
    secrets_store.keyring_available = lambda: True       # type: ignore[attr-defined]


def main() -> int:
    _refuse_real_dirs()
    seed()
    install_fake_store()
    from osint_os.studio import server

    return server.main(sys.argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())
