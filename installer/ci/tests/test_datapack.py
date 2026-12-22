"""Signed data packs (role 9): installer/datapack/build-datapack.py + `osint-update --data`.

A throwaway OpenPGP key is generated per test session in a temp GNUPGHOME (skipped when gpg is
missing); a local https server plays the GitHub release list + downloads.
"""
from __future__ import annotations

import fcntl
import hashlib
import importlib.util
import json
import os
import pathlib
import shutil
import subprocess  # nosec B404

import pytest
from harness_installer import OSINT_UPDATE, REPO, base_env, needs_nonroot, run

BUILDER = REPO / "installer" / "datapack" / "build-datapack.py"
CIPHER = "a" * 40
MCOMMIT = "b" * 40

gpg_missing = shutil.which("gpg") is None or shutil.which("gpgv") is None


def _load_builder():
    spec = importlib.util.spec_from_file_location("build_datapack", BUILDER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


bd = _load_builder()


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# ---- inputs --------------------------------------------------------------------------------
def make_inputs(d: pathlib.Path, min_ver: str = "0.5.0", sites: int = 3) -> dict:
    d.mkdir(parents=True, exist_ok=True)
    cat = {"source": {"commit": CIPHER, "readme_sha256": "c" * 64},
           "items": [{"id": "x", "name": "X", "url": "https://x.example/"}]}
    (d / "catalog.json").write_text(json.dumps(cat), encoding="utf-8")
    db = json.dumps({"sites": {f"s{i}": {"url": "https://s.example/{username}"} for i in range(sites)},
                     "engines": {}, "tags": []}).encode()
    (d / "data.json").write_bytes(db)
    meta = json.dumps({"version": 1, "min_maigret_version": min_ver, "data_sha256": _sha(db)}).encode()
    (d / "db_meta.json").write_bytes(meta)
    (d / "sources.json").write_text(json.dumps({
        "schema": 1,
        "cipher387": {"repo": "https://github.com/cipher387/osint_stuff_tool_collection",
                      "license": "GPL-3.0"},
        "maigret": {"repo": "soxoj/maigret", "commit": MCOMMIT, "data_sha256": _sha(db),
                    "db_meta_sha256": _sha(meta), "license": "MIT"}}), encoding="utf-8")
    (d / "tools.lock.json").write_text(json.dumps(
        {"schema": 1, "tools": [{"name": "maigret", "version": "0.6.7"}]}), encoding="utf-8")
    return {"catalog": d / "catalog.json", "data": d / "data.json", "meta": d / "db_meta.json",
            "sources": d / "sources.json", "lock": d / "tools.lock.json"}


def build_pack(out: pathlib.Path, inp: dict, version: int, date: str) -> dict:
    return bd.build(out, inp["catalog"], CIPHER, inp["data"], inp["meta"], version, date,
                    inp["sources"], inp["lock"])


# ---- builder ---------------------------------------------------------------------------------
def test_builder_manifest(tmp_path):
    inp = make_inputs(tmp_path / "in")
    m = build_pack(tmp_path / "out", inp, 202612220101, "2026-12-22")
    assert m["tag"] == "datapack-20261222" and m["version"] == 202612220101
    names = {f["role"]: f for f in m["files"]}
    assert names["catalog"]["sha256"] == _sha((tmp_path / "out/catalog.json").read_bytes())
    assert names["maigret-db"]["sha256"] == _sha((tmp_path / "out/maigret-data.json").read_bytes())
    assert m["sources"]["maigret"]["commit"] == MCOMMIT
    assert json.loads((tmp_path / "out/manifest.json").read_text()) == m


def test_builder_refuses_unpinned_maigret_db(tmp_path):
    inp = make_inputs(tmp_path / "in")
    inp["data"].write_bytes(inp["data"].read_bytes() + b" ")
    with pytest.raises(bd.PackError, match="pinned"):
        build_pack(tmp_path / "out", inp, 1, "2026-12-22")


def test_builder_refuses_incompatible_maigret_db(tmp_path):
    inp = make_inputs(tmp_path / "in", min_ver="9.0")
    with pytest.raises(bd.PackError, match="needs maigret >= 9.0"):
        build_pack(tmp_path / "out", inp, 1, "2026-12-22")


def test_builder_refuses_catalog_from_other_commit(tmp_path):
    inp = make_inputs(tmp_path / "in")
    with pytest.raises(bd.PackError, match="cipher387 commit"):
        bd.build(tmp_path / "out", inp["catalog"], "d" * 40, None, None, 1, "2026-12-22",
                 inp["sources"], inp["lock"])


def test_repo_sources_pin_is_complete():
    s = json.loads((REPO / "installer/datapack/sources.json").read_text(encoding="utf-8"))
    assert len(s["maigret"]["commit"]) == 40 and len(s["maigret"]["data_sha256"]) == 64
    assert len(s["maigret"]["db_meta_sha256"]) == 64


# ---- OS side: osint-update --data -------------------------------------------------------------
class Signer:
    def __init__(self, home: pathlib.Path):
        self.home = home
        home.mkdir(mode=0o700)
        self.env = {"GNUPGHOME": str(home), "PATH": "/usr/bin:/bin", "LANG": "C"}
        self._gpg("--quick-gen-key", "OSINT OS datapack TEST <test@example.invalid>", "ed25519", "sign", "1d")

    def _gpg(self, *args: str, out: pathlib.Path | None = None) -> bytes:
        r = subprocess.run(["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "", *args],  # nosec
                           env=self.env, capture_output=True, check=True, timeout=120)
        return r.stdout

    def export(self, dest: pathlib.Path):
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(self._gpg("--export"))

    def sign(self, f: pathlib.Path) -> bytes:
        sig = f.with_name(f.name + ".sig")
        sig.unlink(missing_ok=True)
        self._gpg("--detach-sign", "-o", str(sig), str(f))
        return sig.read_bytes()


@pytest.fixture(scope="module")
def signer(tmp_path_factory):
    if gpg_missing:
        pytest.skip("gpg/gpgv not installed")
    base = pathlib.Path(tmp_path_factory.mktemp("gpg"))
    return Signer(base / "home")


@pytest.fixture(scope="module")
def other_signer(tmp_path_factory):
    if gpg_missing:
        pytest.skip("gpg/gpgv not installed")
    return Signer(pathlib.Path(tmp_path_factory.mktemp("gpg2")) / "home")


class Env:
    def __init__(self, tmp: pathlib.Path, server, signer: Signer):
        self.tmp, self.server, self.signer = tmp, server, signer
        self.root = tmp / "root"
        for d in ("run", "var/lib/osint-os", "etc/osint-os"):
            (self.root / d).mkdir(parents=True, exist_ok=True)
        (self.root / "etc/osint-os/tools.lock.json").write_text(json.dumps(
            {"schema": 1, "tools": [{"name": "maigret", "version": "0.6.7"}]}), encoding="utf-8")
        self.keyring = self.root / "usr/share/osint-os/keys/datapack.gpg"
        signer.export(self.keyring)
        self.releases: list[dict] = []
        self.n = 0

    def publish(self, version: int, date: str, *, min_ver="0.5.0", tamper=None, signer=None, sites=3):
        self.n += 1
        out = self.tmp / f"pack{self.n}"
        inp = make_inputs(self.tmp / f"in{self.n}", min_ver=min_ver, sites=sites)
        m = build_pack(out, inp, version, date)
        sig = (signer or self.signer).sign(out / "manifest.json")
        tag = m["tag"]
        r = self.server.routes
        for n in ("catalog.json", "maigret-data.json", "manifest.json"):
            r[f"/download/{tag}/{n}"] = (out / n).read_bytes()
        r[f"/download/{tag}/manifest.json.sig"] = sig
        if tamper:
            tamper(r, tag)
        self.releases = [x for x in self.releases if x["tag_name"] != tag]
        self.releases.insert(0, {"tag_name": tag, "draft": False, "prerelease": False})
        self.releases.insert(1, {"tag_name": "v0.1.0", "draft": False, "prerelease": False})
        r["/releases"] = json.dumps(self.releases).encode()
        return m

    def update(self, *args: str, **extra):
        env = base_env(self.root, self.server.cert, OSINT_OS_TEST_DATAPACK_URL=self.server.base, **extra)
        return run(OSINT_UPDATE, ["--data", *args], env)

    @property
    def current(self) -> pathlib.Path:
        return self.root / "var/lib/osint-os/datapack/current"


@pytest.fixture
def dp(tmp_path, https_server, signer):
    if os.geteuid() == 0:
        pytest.skip("test mode of osint-update is refused for root")
    return Env(tmp_path, https_server, signer)


@needs_nonroot
def test_install_then_up_to_date_then_newer(dp):
    dp.publish(202612220000, "2026-12-22")
    r = dp.update()
    assert r.returncode == 0, r.stderr + r.stdout
    assert "signature: good" in r.stdout
    assert os.readlink(dp.current) == "packs/202612220000"
    m = json.loads((dp.current / "manifest.json").read_text())
    assert _sha((dp.current / "catalog/catalog.json").read_bytes()) == m["files"][0]["sha256"]
    assert (dp.current / "maigret/data.json").is_file()
    assert (dp.current / "manifest.json.sig").is_file()
    r = dp.update()
    assert r.returncode == 0 and "already installed" in r.stdout
    dp.publish(202612290000, "2026-12-29", sites=5)
    r = dp.update()
    assert r.returncode == 0, r.stderr
    assert os.readlink(dp.current) == "packs/202612290000"
    packs = sorted(p.name for p in (dp.root / "var/lib/osint-os/datapack/packs").iterdir())
    assert packs == ["202612220000", "202612290000"]          # previous kept for one generation
    assert not (dp.root / "var/lib/osint-os/datapack/.current.new").exists()


@needs_nonroot
def test_check_does_not_install(dp):
    dp.publish(202612220000, "2026-12-22")
    r = dp.update("--check")
    assert r.returncode == 0 and "is available" in r.stdout
    assert not dp.current.exists()


@needs_nonroot
def test_rollback_refused(dp):
    dp.publish(202612290000, "2026-12-29")
    assert dp.update().returncode == 0
    dp.releases = []
    dp.publish(202612220000, "2026-12-30")      # newer tag date, but LOWER version
    r = dp.update()
    assert r.returncode == 2 and "rollback refused" in r.stderr
    assert os.readlink(dp.current) == "packs/202612290000"


@needs_nonroot
def test_tampered_manifest_refused(dp):
    def tamper(routes, tag):
        m = json.loads(routes[f"/download/{tag}/manifest.json"])
        m["files"][0]["sha256"] = "0" * 64
        routes[f"/download/{tag}/manifest.json"] = json.dumps(m).encode()
    dp.publish(202612220000, "2026-12-22", tamper=tamper)
    r = dp.update()
    assert r.returncode == 2 and "BAD or unknown signature" in r.stderr
    assert not dp.current.exists()


@needs_nonroot
def test_wrong_key_refused(dp, other_signer):
    dp.publish(202612220000, "2026-12-22", signer=other_signer)
    r = dp.update()
    assert r.returncode == 2 and "signature" in r.stderr
    assert not dp.current.exists()


@needs_nonroot
def test_file_hash_mismatch_refused_current_intact(dp):
    dp.publish(202612220000, "2026-12-22")
    assert dp.update().returncode == 0

    def tamper(routes, tag):
        b = bytearray(routes[f"/download/{tag}/catalog.json"])
        b[-2] ^= 1
        routes[f"/download/{tag}/catalog.json"] = bytes(b)
    dp.publish(202612290000, "2026-12-29", tamper=tamper)
    r = dp.update()
    assert r.returncode == 2 and "SHA-256 mismatch" in r.stderr
    assert os.readlink(dp.current) == "packs/202612220000"
    assert not (dp.root / "var/lib/osint-os/datapack/packs/202612290000").exists()


@needs_nonroot
def test_oversized_file_refused(dp):
    def tamper(routes, tag):
        routes[f"/download/{tag}/catalog.json"] += b" " * 4096
    dp.publish(202612220000, "2026-12-22", tamper=tamper)
    r = dp.update()
    assert r.returncode == 2 and not dp.current.exists()


@needs_nonroot
def test_incompatible_maigret_db_skipped(dp):
    (dp.root / "etc/osint-os/tools.lock.json").write_text(json.dumps(
        {"schema": 1, "tools": [{"name": "maigret", "version": "0.4.0"}]}), encoding="utf-8")
    dp.publish(202612220000, "2026-12-22")
    r = dp.update()
    assert r.returncode == 0, r.stderr
    assert "skip maigret-db" in r.stderr
    assert (dp.current / "catalog/catalog.json").is_file()
    assert not (dp.current / "maigret").exists()


@needs_nonroot
def test_missing_key_refused_before_network(dp):
    dp.keyring.unlink()
    r = dp.update()
    assert r.returncode == 2 and "no data-pack signing key" in r.stderr


@needs_nonroot
def test_offline_clean_failure(dp):
    env = base_env(dp.root, dp.server.cert, OSINT_OS_TEST_DATAPACK_URL="https://127.0.0.1:9")
    r = run(OSINT_UPDATE, ["--data"], env)
    assert r.returncode == 2 and "could not fetch the release list" in r.stderr
    assert not dp.current.exists()


@needs_nonroot
def test_concurrent_update_refused(dp):
    dp.publish(202612220000, "2026-12-22")
    with (dp.root / "run/osint-os-datapack.lock").open("w") as f:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        r = dp.update()
    assert r.returncode == 2 and "in progress" in r.stderr


@needs_nonroot
def test_test_mode_url_restricted(dp):
    env = base_env(dp.root, None, OSINT_OS_TEST_DATAPACK_URL="https://evil.example")
    r = run(OSINT_UPDATE, ["--data"], env)
    assert r.returncode == 2 and "must be https://127.0.0.1" in r.stderr
    env = base_env(dp.root, None, OSINT_OS_TEST_DATAPACK_URL=dp.server.base)
    r = run(OSINT_UPDATE, ["--check"], env)                  # test mode only with --data
    assert r.returncode == 2 and "only available with --data" in r.stderr


@pytest.mark.skipif(os.geteuid() != 0, reason="checks the root refusal")
@pytest.mark.parametrize("script", ["install-tool", "osint-update"])
def test_test_mode_refused_for_root(tmp_path, script):
    path = OSINT_UPDATE.parent / script
    r = run(path, ["--data"] if script == "osint-update" else ["--verify"], base_env(tmp_path))
    assert r.returncode == 2 and "refused for root" in r.stderr
