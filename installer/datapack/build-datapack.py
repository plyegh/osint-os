#!/usr/bin/env python3
"""Assemble an OSINT OS data pack (role 9; run by .github/workflows/datapack.yml).

    build-datapack.py --out DIR --catalog catalog.json --cipher387-commit SHA \
        [--maigret-data data.json --maigret-meta db_meta.json] [--version N] [--date YYYY-MM-DD]

Writes DIR/catalog.json, DIR/maigret-data.json (if given) and DIR/manifest.json. The manifest
is what gets signed (detached OpenPGP signature, manifest.json.sig); the OS side
(/usr/lib/osint-os/osint-update --data) checks the signature with gpgv, refuses versions that
are not newer than the installed one, and checks every file's size + SHA-256 against it.

The maigret DB must match the commit + sha256 pinned in installer/datapack/sources.json and
its min_maigret_version must not exceed the maigret version in installer/tools.lock.json.
Pure stdlib; inputs are parsed as JSON with size caps and never executed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MAX = {"catalog": 32 * 1024**2, "maigret-db": 64 * 1024**2}
VER_RE = re.compile(r"^[0-9]+(\.[0-9]+){0,3}$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")


class PackError(Exception):
    pass


def _sha(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _json(p: Path, cap: int) -> object:
    size = p.stat().st_size
    if size > cap:
        raise PackError(f"{p.name}: {size} bytes over the {cap} byte cap")
    return json.loads(p.read_bytes())


def _ver(s: str) -> tuple[int, ...]:
    return tuple(int(x) for x in s.split("."))


def build(out: Path, catalog: Path, cipher_commit: str, maigret_data: Path | None,
          maigret_meta: Path | None, version: int, date: str, sources_path: Path,
          tools_lock: Path) -> dict:
    if not re.fullmatch(r"[0-9a-f]{40}", cipher_commit):
        raise PackError("cipher387 commit must be a full 40-hex SHA")
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", date):
        raise PackError("bad date")
    if version <= 0:
        raise PackError("version must be a positive integer")
    sources = json.loads(sources_path.read_text(encoding="utf-8"))
    out.mkdir(parents=True, exist_ok=True)

    cat = _json(catalog, MAX["catalog"])
    if not isinstance(cat, dict) or not isinstance(cat.get("items"), list) or not cat["items"]:
        raise PackError("catalog.json has no items")
    if (cat.get("source") or {}).get("commit") != cipher_commit:
        raise PackError("catalog.json was not built from the recorded cipher387 commit")
    files = []
    shutil.copyfile(catalog, out / "catalog.json")
    files.append({"role": "catalog", "name": "catalog.json", "sha256": _sha(out / "catalog.json"),
                  "size": (out / "catalog.json").stat().st_size, "items": len(cat["items"])})
    src = {"cipher387": {"repo": sources["cipher387"]["repo"], "commit": cipher_commit,
                         "readme_sha256": (cat.get("source") or {}).get("readme_sha256"),
                         "license": sources["cipher387"]["license"]}}

    if maigret_data is not None:
        pin = sources["maigret"]
        if (not SHA_RE.fullmatch(pin.get("data_sha256", ""))
                or not re.fullmatch(r"[0-9a-f]{40}", pin.get("commit", ""))):
            raise PackError("sources.json: maigret pin is incomplete")
        got = _sha(maigret_data)
        if got != pin["data_sha256"]:
            raise PackError(f"maigret data.json sha256 {got} != pinned {pin['data_sha256']}")
        db = _json(maigret_data, MAX["maigret-db"])
        if not isinstance(db, dict) or not isinstance(db.get("sites"), dict) or not db["sites"]:
            raise PackError("maigret data.json has no sites")
        if maigret_meta is None:
            raise PackError("--maigret-meta is required with --maigret-data")
        if _sha(maigret_meta) != pin.get("db_meta_sha256"):
            raise PackError("maigret db_meta.json does not match the pinned sha256")
        meta = _json(maigret_meta, 65536)
        min_v = meta.get("min_maigret_version") if isinstance(meta, dict) else None
        if not isinstance(min_v, str) or not VER_RE.fullmatch(min_v):
            raise PackError("db_meta.json: bad min_maigret_version")
        if meta.get("data_sha256") not in (None, got):
            raise PackError("db_meta.json data_sha256 does not describe this data.json")
        lock = json.loads(tools_lock.read_text(encoding="utf-8"))
        shipped = [t.get("version") for t in lock["tools"] if t.get("name") == "maigret"]
        if not shipped or _ver(shipped[0]) < _ver(min_v):
            raise PackError(f"maigret DB needs maigret >= {min_v}, tools.lock.json pins {shipped}")
        shutil.copyfile(maigret_data, out / "maigret-data.json")
        files.append({"role": "maigret-db", "name": "maigret-data.json", "sha256": got,
                      "size": (out / "maigret-data.json").stat().st_size, "sites": len(db["sites"])})
        src["maigret"] = {"repo": pin["repo"], "commit": pin["commit"], "data_sha256": got,
                          "min_maigret_version": min_v, "license": pin["license"]}

    manifest = {
        "schema": 1,
        "kind": "osint-os-datapack",
        "version": version,
        "date": date,
        "tag": "datapack-" + date.replace("-", ""),
        "created": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": files,
        "sources": src,
        "notice": "Catalog text is derived from the cipher387 README (GPL-3.0); maigret site data (MIT). "
                  "Both are untrusted upstream data.",
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1, ensure_ascii=False) + "\n",
                                       encoding="utf-8")
    return manifest


def main(argv: list[str] | None = None) -> int:
    now = datetime.now(UTC)
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--catalog", required=True, type=Path)
    ap.add_argument("--cipher387-commit", required=True)
    ap.add_argument("--maigret-data", type=Path)
    ap.add_argument("--maigret-meta", type=Path)
    # monotonic: UTC minute of the build as an integer (YYYYMMDDHHMM)
    ap.add_argument("--version", type=int, default=int(now.strftime("%Y%m%d%H%M")))
    ap.add_argument("--date", default=now.strftime("%Y-%m-%d"))
    ap.add_argument("--sources", type=Path, default=ROOT / "installer" / "datapack" / "sources.json")
    ap.add_argument("--tools-lock", type=Path, default=ROOT / "installer" / "tools.lock.json")
    a = ap.parse_args(argv)
    try:
        m = build(a.out, a.catalog, a.cipher387_commit, a.maigret_data, a.maigret_meta, a.version,
                  a.date, a.sources, a.tools_lock)
    except (PackError, OSError, ValueError, KeyError) as e:
        print(f"build-datapack: {e}", file=sys.stderr)
        return 1
    print(json.dumps({"tag": m["tag"], "version": m["version"],
                      "files": [f["name"] for f in m["files"]]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
