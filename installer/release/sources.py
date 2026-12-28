#!/usr/bin/env python3
"""The source packages that belong to a release (role 9; docs/SOURCES.md).

    sources.py index   --out DIR --keyring FILE [--suite NAME] ARCH...
    sources.py collect --lbc DIR --packages FILE --index DIR... --out FILE
    sources.py plan    --version X.Y.Z --index DIR... --out DIR [--probe] COLLECTED...
    sources.py pack    --plan FILE --chunk NN --out DIR

index    saves the signed source index of the Kali archive. The build does this before and after it makes
         the ISO: Kali drops a version from its index at once when a newer one comes, but keeps the files
         for some days.
collect  lists the source package and version of everything on the ISO, out of live-build's work directory:
         installed packages, packages and udebs in the pools, the installer's initrd, the boot loaders, and
         what was compiled into them (Built-Using, Static-Built-Using).
plan     finds every one of them in the indexes, or, when Kali no longer has a version that came from Debian
         unchanged, in Debian's archive of all versions (snapshot.debian.org). Adds the source archives of
         the Python packages (their hashes are in installer/locks), and divides all into parts below GitHub's
         limit. Ends with 1 and a list when something is missing and
         installer/release/source-exceptions.txt does not allow it.
pack     downloads one part and writes osint-os-<version>-sources-NN.tar. The same plan gives the same
         bytes.

Nothing is believed without a check: InRelease is signed by the key pinned in os/live-build-config.lock, it
has the hash of the index, the index has the hash of each file. What Debian's archive has comes over https from
Debian's own host, and its .dsc has the hash of each file. These files are only passed on, never built, and
the index of the release says which they are. Only the standard library and gpgv; nothing downloaded is run.
"""

from __future__ import annotations

import argparse
import datetime
import gzip
import hashlib
import json
import os
import re
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import NamedTuple

REPO = Path(__file__).resolve().parents[2]
MIRROR = os.environ.get("OSINT_SOURCES_MIRROR", "https://kali.download/kali")
SNAPSHOT = os.environ.get("OSINT_SOURCES_SNAPSHOT", "https://snapshot.debian.org")
PYPI = os.environ.get("OSINT_SOURCES_PYPI", "https://pypi.org/simple")
COMPONENTS = ("main", "contrib", "non-free", "non-free-firmware")
MAX_PART = 19 * 2**30 // 10  # 1.9 GiB; GitHub takes files below 2 GiB
MAX_INDEX = 400_000_000
TRIES = 5
PAUSE = float(os.environ.get("PAUSE", "20"))
AGENT = {"User-Agent": "source-archiver"}

NAME = re.compile(r"[a-z0-9][a-z0-9+.-]+")
VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+:~-]*")
FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_~%-]*")
SHA256 = re.compile(r"[0-9a-f]{64}")
# what the ISO starts with comes from these packages; they are installed only while the ISO is made
BOOT_DEB = re.compile(r"(grub|shim|syslinux|isolinux|memtest86)")
BOOT_FILES = {
    "boot/grub/grub.cfg": "grub2",
    "EFI/boot/mmx64.efi": "shim",
    "isolinux/isolinux.bin": "syslinux",
    "live/memtest": "memtest86+",
}
INITRDS = ("install/initrd.gz", "install/gtk/initrd.gz")
STATIC = "static-built-using"


class Problem(SystemExit):
    def __init__(self, text: str):
        super().__init__(f"sources: {text}")


class File(NamedTuple):
    name: str
    size: int
    sha256: str
    url: str


def log(text: str) -> None:
    print(f"[sources] {text}", file=sys.stderr, flush=True)


# ------------------------------------------------------------------ download
class HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith("https://"):
            raise Problem(f"{req.full_url} leads to {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def request(url: str, method: str = "GET", accept: str = "*/*"):
    if not url.startswith("https://"):
        raise Problem(f"not https: {url}")
    req = urllib.request.Request(url, method=method, headers=AGENT | {"Accept": accept})
    return urllib.request.build_opener(HttpsOnly).open(req, timeout=60)  # nosec B310 - https only, see above


def again(what: str, action):
    """The result of action(); a network error is tried again, a 404 is not."""
    for n in range(1, TRIES + 1):
        try:
            return action()
        except (OSError, EOFError) as e:  # URLError, HTTPError, time-outs and resets are OSErrors
            if (isinstance(e, urllib.error.HTTPError) and e.code in (403, 404, 410)) or n == TRIES:
                raise Problem(f"{what}: {e}") from e
            log(f"{what}: {e}; again")
            time.sleep(PAUSE * n)


def get(url: str, limit: int = MAX_INDEX, accept: str = "*/*") -> bytes:
    def once() -> bytes:
        with request(url, accept=accept) as r:
            data = r.read(limit + 1)
            length = r.headers.get("Content-Length")
        if len(data) > limit:
            raise Problem(f"{url} is too large")
        if length and int(length) != len(data):
            raise OSError("cut off")
        return data

    return again(url, once)


def fetch(file: File, target: Path) -> None:
    """Download to target; size and SHA-256 must be right."""

    def once() -> None:
        digest, size = hashlib.sha256(), 0
        with request(file.url) as r, target.open("wb") as out:
            while block := r.read(1 << 20):
                size += len(block)
                if size > file.size:
                    break
                digest.update(block)
                out.write(block)
        if size != file.size or digest.hexdigest() != file.sha256:
            raise OSError("wrong size or hash")

    again(file.url, once)


# ------------------------------------------------------------------ signed index
def pinned_key() -> str:
    text = (REPO / "os/live-build-config.lock").read_text(encoding="utf-8")
    found = re.findall(r"^KALI_KEY_FPR=([0-9A-F]{40})$", text, re.M)
    if len(found) != 1:
        raise Problem("no KALI_KEY_FPR in os/live-build-config.lock")
    return found[0]


def signed(keyring: Path, file: Path) -> bytes:
    """The text in an inline-signed file, if the pinned key has signed it."""
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp, "text")
        cmd = ["gpgv", "--status-fd", "1", "--keyring", str(keyring.resolve()), "--output", str(out)]
        r = subprocess.run(  # nosec B603 B607 - fixed argv
            [*cmd, str(file.resolve())], capture_output=True, text=True, check=False
        )
        primary = re.findall(r"^\[GNUPG:\] VALIDSIG .* ([0-9A-F]{40})$", r.stdout, re.M)
        if r.returncode != 0 or primary != [pinned_key()]:
            raise Problem(f"{file} is not signed by the pinned Kali key: {r.stderr.strip()}")
        return out.read_bytes()


def sha_table(release: str) -> dict[str, str]:
    """File name -> SHA-256, of a Release file."""
    part = re.split(r"\n(?=\S)", release.split("\nSHA256:", 1)[1], maxsplit=1)[0]
    return {p[2]: p[0] for p in map(str.split, part.splitlines()) if len(p) == 3}


def paragraphs(text: str) -> Iterator[dict[str, str]]:
    for block in re.split(r"\n\s*\n", text):
        fields: dict[str, str] = {}
        key = ""
        for line in block.splitlines():
            if line[:1] in " \t" and key:
                fields[key] += "\n" + line.strip()
            elif ":" in line:
                key, value = line.split(":", 1)
                fields[key] = value.strip()
        if fields:
            yield fields


class Index:
    """One saved state of a suite. It was an artifact in between: all is checked again."""

    def __init__(self, path: Path):
        self.path = path
        self.suite = (path / "suite").read_text(encoding="utf-8").strip()
        self.keyring = path / "keyring.gpg"
        self.table = sha_table(signed(self.keyring, path / "InRelease").decode())

    def read(self, saved: str, name: str) -> str:
        data = (self.path / saved).read_bytes()
        if hashlib.sha256(data).hexdigest() != self.table.get(name):
            raise Problem(f"{self.path / saved} is not the {name} of its InRelease")
        with gzip.open(self.path / saved) as f:
            text = f.read(MAX_INDEX + 1)
        if len(text) > MAX_INDEX:
            raise Problem(f"{saved} is too large")
        return text.decode("utf-8")

    def sources(self) -> Iterator[tuple[str, str, list[File]]]:
        for component in COMPONENTS:
            for p in paragraphs(self.read(f"Sources-{component}.gz", f"{component}/source/Sources.gz")):
                files = []
                folder = p.get("Directory", "")
                for line in p.get("Checksums-Sha256", "").splitlines():
                    if not line:
                        continue
                    sha, size, name = line.split()
                    if not (
                        SHA256.fullmatch(sha) and FILE.fullmatch(name) and re.fullmatch(r"\d{1,12}", size)
                    ):
                        raise Problem(f"bad entry in the index: {line!r}")
                    if not re.fullmatch(r"pool/[a-z0-9+./-]+", folder) or ".." in folder:
                        raise Problem(f"bad directory in the index: {folder!r}")
                    url = f"{MIRROR}/{urllib.parse.quote(f'{folder}/{name}')}"
                    files.append(File(name, int(size), sha, url))
                yield p.get("Package", ""), p.get("Version", ""), files

    def udebs(self) -> Iterator[tuple[str, str, str]]:
        for f in sorted(self.path.glob("udebs-*.gz")):
            name = f"main/debian-installer/binary-{f.stem.removeprefix('udebs-')}/Packages.gz"
            for p in paragraphs(self.read(f.name, name)):
                yield p["Package"], p["Version"], p.get("Source", p["Package"])


def save_index(out: Path, keyring: Path, suite: str, arches: list[str]) -> None:
    dists = f"{MIRROR}/dists/{suite}"
    wanted = {f"Sources-{c}.gz": f"{c}/source/Sources.gz" for c in COMPONENTS}
    wanted |= {f"udebs-{a}.gz": f"main/debian-installer/binary-{a}/Packages.gz" for a in arches}
    for n in range(1, TRIES + 1):
        shutil.rmtree(out, ignore_errors=True)
        out.mkdir(parents=True)
        shutil.copyfile(keyring, out / "keyring.gpg")
        (out / "suite").write_text(suite + "\n", encoding="utf-8")
        (out / "InRelease").write_bytes(get(f"{dists}/InRelease"))
        table = Index(out).table
        for saved, name in wanted.items():
            (out / saved).write_bytes(get(f"{dists}/{name}"))
        # the archive may change between two of the downloads
        if all(hashlib.sha256((out / s).read_bytes()).hexdigest() == table.get(x) for s, x in wanted.items()):
            return
        log(f"the archive changed while it was read ({n})")
        time.sleep(PAUSE * n)
    raise Problem(f"no consistent index of {suite}")


# ------------------------------------------------------------------ what is on the ISO
def source_of(p: dict[str, str]) -> tuple[str, str]:
    m = re.fullmatch(r"(\S+)(?:\s+\((\S+)\))?", p.get("Source") or p["Package"])
    if not m:
        raise Problem(f"bad Source of {p['Package']}")
    return m[1], m[2] or p["Version"]


Rows = set[tuple[str, str, str, str]]  # source, version, origin, binary package


def add(rows: Rows, p: dict[str, str], origin: str) -> None:
    rows.add((*source_of(p), origin, p["Package"]))
    for field in ("Built-Using", "Static-Built-Using"):
        for item in filter(None, (x.strip() for x in p.get(field, "").split(","))):
            m = re.fullmatch(r"(\S+) \(= (\S+)\)", item)
            if not m:
                raise Problem(f"bad {field} of {p['Package']}: {item!r}")
            rows.add((m[1], m[2], field.lower(), p["Package"]))


def collect(lbc: Path, packages: Path, indexes: list[Index]) -> Rows:
    rows: Rows = set()
    status = (lbc / "chroot/var/lib/dpkg/status").read_text(encoding="utf-8")
    installed = [p for p in paragraphs(status) if p.get("Status", "").endswith(" installed")]
    for p in installed:
        add(rows, p, "image")
    have = {(p["Package"], p["Version"]) for p in installed}
    listed = {tuple(x.split("\t")[:2]) for x in packages.read_text(encoding="utf-8").splitlines()}
    listed = {(name.split(":")[0], version) for name, version in listed}
    if have != listed:
        raise Problem(f"{packages.name} and the image differ: {sorted(have ^ listed)[:10]}")

    pooled = 0
    # "stable" and others are links to the same directory
    for f in sorted({f.resolve() for f in (lbc / "binary/dists").glob("*/**/Packages")}):
        origin = "installer-pool" if "debian-installer" in f.parts else "pool"
        for p in paragraphs(f.read_text(encoding="utf-8")):
            add(rows, p, origin)
            pooled += 1
    files = [f for f in (lbc / "binary").glob("pool*/**/*") if f.suffix in (".deb", ".udeb")]
    if pooled != len(files) or not files:
        raise Problem(f"{len(files)} packages in the pools of the ISO, but {pooled} in their index")

    for f in sorted((lbc / "cache/packages.binary").glob("*.deb")):
        if BOOT_DEB.match(f.name):
            r = subprocess.run(  # nosec B603 B607 - fixed argv
                ["dpkg-deb", "-f", str(f)], capture_output=True, text=True, check=True
            )
            add(rows, next(paragraphs(r.stdout)), "boot")
    known = {r[0] for r in rows}
    for name, source in BOOT_FILES.items():
        if (lbc / "binary" / name).exists() and source not in known:
            raise Problem(f"{name} is on the ISO, but no package of {source} in cache/packages.binary")
    return rows | installer_rows(lbc, indexes)


def installer_rows(lbc: Path, indexes: list[Index]) -> Rows:
    """What the installer was built from: its initrds have a list of their packages, without sources."""
    sources: dict[str, dict[str, str]] = {}
    for index in indexes:
        for name, version, source in index.udebs():
            sources.setdefault(name, {})[version] = source
    rows: Rows = set()
    for name in INITRDS:
        with gzip.open(lbc / "binary" / name) as f:
            r = subprocess.run(  # nosec B603 B607 - fixed argv
                ["cpio", "-i", "--quiet", "--to-stdout", "var/lib/dpkg/status"],
                input=f.read(),
                capture_output=True,
                check=True,
            )
        own = ""
        for p in paragraphs(r.stdout.decode("utf-8")):
            if p["Package"] == "debian-installer":  # cdrom-gtk-20261221+kali1+b1
                own = re.sub(r"\+b\d+$", "", p["Version"].split("-", 2)[-1])
                continue
            known = sources.get(p["Package"])
            if not known:
                raise Problem(f"unknown udeb {p['Package']} in {name}")
            # not in the index any more: the same source, and 1.2-3+b1 was built from 1.2-3
            source = known.get(p["Version"]) or next(iter(known.values())).split()[0]
            version = re.sub(r"\+b\d+$", "", p["Version"])
            rows.add((*source_of(p | {"Source": source, "Version": version}), "installer", p["Package"]))
        if not own:
            raise Problem(f"{name} does not say which debian-installer made it")
        rows.add(("debian-installer", own, "installer", name))
    return rows


# ------------------------------------------------------------------ exceptions
class Exceptions:
    """installer/release/source-exceptions.txt; its head explains the lines."""

    def __init__(self, path: Path, today: datetime.date):
        self.own: dict[tuple[str, str], str] = {}
        self.files: dict[tuple[str, str], list[File]] = {}
        self.none: dict[tuple[str, str], str] = {}
        self.static = ""
        self.used: set[tuple[str, str]] = set()
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip() or line.startswith("#"):
                continue
            bad = Problem(f"{path.name}, line {n} is wrong: {line}")
            kind, *rest = line.split(None, 4 if line.startswith("none") else 5)
            if kind == "own" and len(rest) == 3 and (REPO / rest[2]).is_file():
                self.own[rest[0], rest[1]] = rest[2]
            elif kind == "file" and len(rest) == 5 and SHA256.fullmatch(rest[2]) and rest[3].isdigit():
                name = urllib.parse.unquote(rest[4].rsplit("/", 1)[-1])
                if not rest[4].startswith("https://") or not FILE.fullmatch(name):
                    raise bad
                self.files.setdefault((rest[0], rest[1]), []).append(
                    File(name, int(rest[3]), rest[2], rest[4])
                )
            elif kind == "none" and len(rest) == 4:
                if not re.search(r"\. Approved by \S+ \d{4}-\d\d-\d\d\.?$", rest[3]):
                    raise bad
                try:
                    until = datetime.date.fromisoformat(rest[2])
                except ValueError as e:
                    raise bad from e
                if until < today:
                    log(f"expired: {line}")
                elif rest[:2] == ["static", "*"]:
                    self.static = rest[3]
                elif "*" in rest[:2]:
                    raise bad
                else:
                    self.none[rest[0], rest[1]] = rest[3]
            else:
                raise bad
        for key, files in self.files.items():
            if sum(f.name.endswith(".dsc") for f in files) != 1 or len(files) < 2:
                raise Problem(
                    f"{path.name}: {key[0]} {key[1]} needs all its files: one .dsc and the archives"
                )


# ------------------------------------------------------------------ Python packages
def python_sources(root: Path) -> Iterator[tuple[str, str, str, File]]:
    """name, version, locks, source archive of every Python package; the locks have the hashes."""
    parse_lock = runpy.run_path(str(REPO / "installer/check-tools-lock.py"))["parse_lock"]
    tools = json.loads((root / "installer/tools.lock.json").read_text(encoding="utf-8"))["tools"]
    locks = ["osint-os"]
    for t in tools:
        if t.get("preinstalled"):
            if t.get("kind") != "python" or t.get("source") != "pypi":
                raise Problem(f"{t['name']}: do not know where its source is")
            locks.append(t["name"])
    pins: dict[tuple[str, str], tuple[set[str], set[str]]] = {}
    for lock in locks:
        for name, (version, hashes) in parse_lock(root / "installer/locks" / f"{lock}.txt").items():
            hashes_, where = pins.setdefault((name, version), (set(), set()))
            hashes_ |= hashes
            where.add(lock)

    def ask(item) -> tuple[str, str, str, File]:
        (name, version), (hashes, where) = item
        page = json.loads(get(f"{PYPI}/{name}/", accept="application/vnd.pypi.simple.v1+json"))
        for f in page["files"]:
            sha = f["hashes"].get("sha256", "")
            if (
                sha in hashes
                and f["filename"].endswith((".tar.gz", ".zip"))
                and FILE.fullmatch(f["filename"])
            ):
                return (
                    name,
                    version,
                    "+".join(sorted(where)),
                    File(f["filename"], int(f["size"]), sha, f["url"]),
                )
        raise Problem(f"no source archive of the Python package {name} {version} with a hash of the lock")

    with ThreadPoolExecutor(8) as pool:
        yield from pool.map(ask, sorted(pins.items()))


# ------------------------------------------------------------------ Debian's archive of all versions
def from_debian(source: str, version: str) -> list[File] | None:
    """The files of a version that Kali took from Debian and no longer has; None if Debian never had it."""
    if "kali" in version:
        return None
    what = f"{source} {version} in Debian's archive"
    package = f"{urllib.parse.quote(source)}/{urllib.parse.quote(version, safe='')}"
    address = f"{SNAPSHOT}/mr/package/{package}/srcfiles?fileinfo=1"
    try:
        info = json.loads(get(address, 10_000_000))["fileinfo"]
    except Problem as e:
        if isinstance(e.__cause__, urllib.error.HTTPError) and e.__cause__.code == 404:
            return None
        raise
    where: dict[str, tuple[str, int]] = {}
    for sha1, places in info.items():
        for place in places:
            if not re.fullmatch(r"[0-9a-f]{40}", sha1) or not FILE.fullmatch(place["name"]):
                raise Problem(f"{what}: bad entry")
            where[place["name"]] = (f"{SNAPSHOT}/file/{sha1}", int(place["size"]))
    dsc = [name for name in where if name.endswith(".dsc")]
    if len(dsc) != 1:
        raise Problem(f"{what}: {len(dsc)} .dsc files")
    url, size = where[dsc[0]]
    data = get(url, 1_000_000)
    if len(data) != size or hashlib.sha1(data, usedforsecurity=False).hexdigest() != url.rsplit("/", 1)[1]:
        raise Problem(f"{what}: the .dsc is another file")
    text = re.sub(r"(?s)\A-----BEGIN PGP SIGNED MESSAGE-----\n.*?\n\n", "", data.decode("utf-8"))
    fields = next(paragraphs(text.split("\n-----BEGIN PGP SIGNATURE-----")[0]))
    if (fields.get("Source"), fields.get("Version")) != (source, version):
        raise Problem(f"{what}: the .dsc is of {fields.get('Source')} {fields.get('Version')}")
    files = [File(dsc[0], size, hashlib.sha256(data).hexdigest(), url)]
    for line in filter(None, fields.get("Checksums-Sha256", "").splitlines()):
        sha, length, name = line.split()
        if not SHA256.fullmatch(sha) or name not in where or where[name][1] != int(length):
            raise Problem(f"{what}: {name} does not fit its .dsc")
        files.append(File(name, int(length), sha, where[name][0]))
    if len(files) < 2:
        raise Problem(f"{what}: not complete")
    return files


# ------------------------------------------------------------------ plan
def tar_size(name: str, size: int) -> int:
    return 512 + (1024 if len(name) > 100 else 0) + -(-size // 512) * 512


def divide(entries: list[dict]) -> list[list[dict]]:
    """Largest first into the first part with room. A package stays in one part."""
    parts: list[tuple[int, list[dict]]] = []
    for e in sorted(entries, key=lambda e: (-e["room"], e["dir"])):
        if e["room"] > MAX_PART - 2**21:
            raise Problem(f"{e['dir']} alone is larger than one part")
        for i, (size, members) in enumerate(parts):
            if size + e["room"] <= MAX_PART - 2**21:  # 2 MiB for the list and the end of the tar
                members.append(e)
                parts[i] = (size + e["room"], members)
                break
        else:
            parts.append((e["room"], [e]))
    return [sorted(members, key=lambda e: e["dir"]) for _, members in parts]


def probe(files: list[File]) -> list[str]:
    def ask(f: File) -> str:
        def once() -> str:
            with request(f.url, "HEAD") as r:
                size = r.headers.get("Content-Length")
            return "" if size == str(f.size) else f"{f.url}: {size} bytes, not {f.size}"

        try:
            return again(f.url, once)
        except Problem as e:
            return str(e)

    with ThreadPoolExecutor(16) as pool:
        return [x for x in pool.map(ask, files) if x]


def plan(
    version: str,
    collected: list[Path],
    indexes: list[Index],
    exceptions: Exceptions,
    out: Path,
    ask_server: bool,
) -> None:
    want: dict[tuple[str, str], dict[str, set[str]]] = {}
    for path in collected:
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith("#"):
                continue
            source, ver, origin, binary = line.split("\t")
            if not (NAME.fullmatch(source) and VERSION.fullmatch(ver)):
                raise Problem(f"{path.name}: bad line {line!r}")
            seen = want.setdefault((source, ver), {"origin": set(), "binary": set()})
            seen["origin"].add(origin)
            seen["binary"].add(binary)
    if not want:
        raise Problem("no list of packages")
    found: dict[tuple[str, str], tuple[str, list[File]]] = {}
    for index in indexes:
        for source, ver, files in index.sources():
            key = (source, ver)
            if key not in want or key in found:
                continue
            if not any(f.name.endswith(".dsc") for f in files) or len(files) < 2:
                raise Problem(f"{source} {ver}: not complete in the index of {index.suite}")
            found[key] = (index.suite, files)

    known = found.keys() | exceptions.files.keys() | exceptions.own.keys() | exceptions.none.keys()
    if exceptions.static:
        known |= {key for key, seen in want.items() if seen["origin"] == {STATIC}}
    ask = sorted(want.keys() - known)
    with ThreadPoolExecutor(4) as pool:  # few at a time: it is a public service
        for key, files in zip(ask, pool.map(lambda key: from_debian(*key), ask), strict=True):
            if files:
                found[key] = ("snapshot.debian.org", files)

    entries, rows, missing = [], [], []
    for key, seen in sorted(want.items()):
        source, ver = key
        origin = ",".join(sorted(seen["origin"]))
        if key in found or key in exceptions.files:
            where, files = found.get(key) or ("exception file", exceptions.files[key])
            entries.append(
                {
                    "dir": f"{source}_{ver.replace(':', '%3a')}",
                    "row": [source, ver, origin, where],
                    "files": files,
                }
            )
        elif key in exceptions.own:
            rows.append([source, ver, origin, "this repository", "-", exceptions.own[key], "-", "-", "-"])
        elif key in exceptions.none or (exceptions.static and seen["origin"] == {STATIC}):
            why = exceptions.none.get(key) or exceptions.static
            rows.append([source, ver, origin, "NOT INCLUDED", "-", why, "-", "-", "-"])
        else:
            missing.append(f"{source}\t{ver}\t{origin}\t{','.join(sorted(seen['binary'])[:4])}")
    for name, ver, locks, file in python_sources(REPO):
        entries.append(
            {"dir": f"python/{name}_{ver}", "row": [f"python:{name}", ver, locks, "PyPI"], "files": [file]}
        )

    sizes = {f.sha256: f.size for e in entries for f in e["files"]}
    n = sum(len(e["files"]) for e in entries)
    log(f"{len(want)} source packages wanted, {len(entries)} with files ({n}, {sum(sizes.values())} bytes),")
    log(f"{len(rows)} by exception, {len(missing)} missing; suites: {[i.suite for i in indexes]}")
    out.mkdir(parents=True, exist_ok=True)
    (out / "missing.tsv").write_text("".join(x + "\n" for x in missing), encoding="utf-8")
    if missing:
        only = sum(x.split("\t")[2] == STATIC for x in missing)
        print("\n".join(missing), file=sys.stderr)
        raise Problem(
            f"{len(missing)} sources are missing ({only} of them only compiled in, {STATIC}), see above. "
            "Build again, or complete installer/release/source-exceptions.txt"
        )
    if ask_server and (gone := probe([f for e in entries for f in e["files"]])):
        raise Problem("not on the server:\n" + "\n".join(gone))

    base = f"osint-os-{version}-sources"
    for e in entries:
        names = [f.name for f in e["files"]]
        if len(set(names)) != len(names):
            raise Problem(f"{e['dir']}: a file name twice")
        e["room"] = sum(tar_size(f"{base}/{e['dir']}/{f.name}", f.size) for f in e["files"])
    parts = {f"{i:02}": part for i, part in enumerate(divide(entries), 1)}
    for number, part in parts.items():
        for e in part:
            rows += [
                [*e["row"], f"{base}-{number}.tar", f"{e['dir']}/{f.name}", str(f.size), f.sha256, f.url]
                for f in e["files"]
            ]
    head = "# source\tversion\tfound as\tfrom\tarchive\tfile or reason\tsize\tsha256\taddress\n"
    text = head + "".join("\t".join(r) + "\n" for r in sorted(rows))
    (out / f"{base}.index.tsv").write_text(text, encoding="utf-8")
    plain = {
        number: [{"dir": e["dir"], "files": [f._asdict() for f in e["files"]]} for e in part]
        for number, part in parts.items()
    }
    data = {"version": version, "parts": plain}
    (out / "plan.json").write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(list(parts)))


# ------------------------------------------------------------------ pack
def pack(plan_file: Path, number: str, out: Path) -> Path:
    data = json.loads(plan_file.read_text(encoding="utf-8"))
    base = f"osint-os-{data['version']}-sources"
    out.mkdir(parents=True, exist_ok=True)
    target = out / f"{base}-{number}.tar"
    listing = []
    with (
        tarfile.open(target, "w", format=tarfile.GNU_FORMAT) as tar,
        tempfile.TemporaryDirectory(dir=out) as tmp,
    ):

        def member(name: str, path: Path) -> None:
            info = tarfile.TarInfo(f"{base}/{name}")
            info.size, info.mode, info.mtime = path.stat().st_size, 0o644, 0
            with path.open("rb") as f:
                tar.addfile(info, f)

        held = Path(tmp, "file")
        for e in data["parts"][number]:
            for f in (File(**f) for f in e["files"]):
                name = f"{e['dir']}/{f.name}"
                fetch(f, held)
                member(name, held)
                listing.append(f"{f.sha256}  {name}\n")
                held.unlink()
        held.write_text("".join(listing), encoding="utf-8")
        member(f"SHA256SUMS-{number}", held)
    if target.stat().st_size > MAX_PART:
        raise Problem(f"{target.name} is too large")
    for kind in ("sha256", "sha512"):
        with target.open("rb") as f:
            line = f"{hashlib.file_digest(f, kind).hexdigest()}  {target.name}\n"
        (out / f"{kind.upper()}SUMS").write_text(line, encoding="utf-8")
    log(f"{target.name}: {len(listing)} files, {target.stat().st_size} bytes")
    return target


def main(argv: list[str]) -> None:
    top = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = top.add_subparsers(dest="command", required=True)
    p = sub.add_parser("index")
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--keyring", type=Path, required=True)
    p.add_argument("--suite", default="kali-rolling", choices=["kali-rolling", "kali-last-snapshot"])
    p.add_argument("arch", nargs="*")
    p = sub.add_parser("collect")
    for name in ("--lbc", "--packages", "--out"):
        p.add_argument(name, type=Path, required=True)
    p.add_argument("--index", type=Path, action="append", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--version", required=True)
    p.add_argument("--index", type=Path, action="append", required=True)
    p.add_argument("--exceptions", type=Path, default=REPO / "installer/release/source-exceptions.txt")
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--probe", action="store_true", help="also ask the server for every file")
    p.add_argument("collected", type=Path, nargs="+")
    p = sub.add_parser("pack")
    p.add_argument("--plan", type=Path, required=True)
    p.add_argument("--chunk", required=True)
    p.add_argument("--out", type=Path, required=True)
    a = top.parse_args(argv)
    if a.command == "index":
        save_index(a.out, a.keyring, a.suite, a.arch)
    elif a.command == "collect":
        rows = collect(a.lbc, a.packages, [Index(i) for i in a.index])
        head = "# source\tversion\tfound as\tpackage\n"
        a.out.write_text(head + "".join("\t".join(r) + "\n" for r in sorted(rows)), encoding="utf-8")
        log(f"{a.out.name}: {len({r[:2] for r in rows})} source packages")
    elif a.command == "plan":
        if not re.fullmatch(r"\d+(\.\d+){2}(-[a-z0-9.]+)?", a.version):
            raise Problem(f"bad version {a.version}")
        today = datetime.datetime.now(datetime.UTC).date()
        indexes = [Index(i) for i in a.index]
        plan(a.version, a.collected, indexes, Exceptions(a.exceptions, today), a.out, a.probe)
    else:
        pack(a.plan, a.chunk, a.out)


if __name__ == "__main__":
    main(sys.argv[1:])
