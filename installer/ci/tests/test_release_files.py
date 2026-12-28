"""Sources and text of a release: installer/release/ (role 9). Offline: a made-up archive, a throwaway key."""

import datetime
import gzip
import hashlib
import importlib.util
import json
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
TODAY = datetime.date(2026, 12, 28)


def load(name: str):
    spec = importlib.util.spec_from_file_location(f"release_{name}", REPO / f"installer/release/{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


src, page = load("sources"), load("page")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# -------------------------------------------------- a small archive
class Archive:
    """Answers for sources.request, and an InRelease signed by a new key."""

    def __init__(self, base: Path):
        self.home = base / "gpg"
        self.home.mkdir(mode=0o700)
        self.web: dict[str, bytes] = {}
        self.key = self.new_key("one")
        self.keyring = base / "keyring.gpg"
        self.keyring.write_bytes(self.gpg("--export", self.key))
        self.sources: list[str] = []
        self.udebs = "Package: tiny-udeb\nVersion: 1.0-1\nSource: tiny\n"

    def gpg(self, *args: str, data: bytes = b"") -> bytes:
        cmd = ["gpg", "--homedir", str(self.home), "--batch", "--quiet", "--pinentry-mode", "loopback"]
        return subprocess.run(
            [*cmd, "--passphrase", "", *args], input=data, capture_output=True, check=True
        ).stdout

    def new_key(self, name: str) -> str:
        self.gpg("--quick-gen-key", f"{name}@example.com", "ed25519", "sign", "never")
        out = self.gpg("--list-keys", "--with-colons", f"{name}@example.com").decode()
        return next(x.split(":")[9] for x in out.splitlines() if x.startswith("fpr"))

    def add(self, name: str, version: str, *more: str, folder: str = "pool/main/x") -> None:
        plain = version.split(":")[-1]
        lines = []
        for file in (f"{name}_{plain}.dsc", f"{name}_{plain}.tar.xz", *more):
            data = f"{name} {version} {file}".encode() * 100
            self.web[f"{src.MIRROR}/{folder}/{file.replace('+', '%2B')}"] = data
            lines.append(f"\n {sha(data)} {len(data)} {file}")
        self.sources.append(
            f"Package: {name}\nVersion: {version}\nDirectory: {folder}\nChecksums-Sha256: {''.join(lines)}\n"
        )

    def publish(self, suite: str = "kali-rolling", key: str | None = None) -> None:
        files = {f"{c}/source/Sources.gz": "" for c in src.COMPONENTS}
        files["main/source/Sources.gz"] = "\n".join(self.sources)
        files["main/debian-installer/binary-amd64/Packages.gz"] = self.udebs
        table = ""
        for name, text in files.items():
            data = gzip.compress(text.encode(), mtime=0)
            self.web[f"{src.MIRROR}/dists/{suite}/{name}"] = data
            table += f" {sha(data)} {len(data)} {name}\n"
        text = f"Origin: Kali\nSHA1:\n {'0' * 40} 1 main/source/Sources.gz\nSHA256:\n{table}"
        self.web[f"{src.MIRROR}/dists/{suite}/InRelease"] = self.gpg(
            "--local-user", key or self.key, "--clearsign", data=text.encode()
        )


class Answer:
    def __init__(self, data: bytes):
        self.data, self.headers = data, {"Content-Length": str(len(data))}

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def read(self, n: int) -> bytes:
        out, self.data = self.data[:n], self.data[n:]
        return out


@pytest.fixture
def archive(tmp_path, monkeypatch):
    for tool in ("gpg", "gpgv"):
        if not shutil.which(tool):
            pytest.skip(f"{tool} is needed")
    a = Archive(tmp_path)

    def request(url: str, method: str = "GET", accept: str = "*/*"):
        if url not in a.web and url.startswith(src.SNAPSHOT):
            raise src.urllib.error.HTTPError(url, 404, "not there", {}, None)
        if url not in a.web:
            raise OSError(f"404 {url}")
        return Answer(a.web[url])

    monkeypatch.setattr(src, "request", request)
    monkeypatch.setattr(src, "pinned_key", lambda: a.key)
    monkeypatch.setattr(src, "PAUSE", 0)
    monkeypatch.setattr(src, "python_sources", lambda _: iter(()))
    return a


def index(a: Archive, out: Path, suite: str = "kali-rolling"):
    src.save_index(out, a.keyring, suite, ["amd64"] if suite == "kali-rolling" else [])
    return src.Index(out)


def exceptions(path: Path, *lines: str):
    path.write_text("".join(x + "\n" for x in lines))
    return src.Exceptions(path, TODAY)


def plan(tmp_path: Path, indexes: list, rows: list[tuple[str, ...]], *lines: str) -> dict:
    listed = tmp_path / "x.sources.tsv"
    listed.write_text("# head\n" + "".join("\t".join(r) + "\n" for r in rows))
    allowed = exceptions(tmp_path / "exceptions.txt", *lines)
    src.plan("1.0.1", [listed], indexes, allowed, tmp_path / "plan", True)
    return json.loads((tmp_path / "plan/plan.json").read_text())


# -------------------------------------------------- the signed index
def test_an_index_needs_the_pinned_key(archive, tmp_path):
    archive.add("tiny", "1.0-1")
    archive.publish()
    assert [x[:2] for x in index(archive, tmp_path / "i").sources()] == [("tiny", "1.0-1")]
    other = archive.new_key("two")
    archive.keyring.write_bytes(archive.gpg("--export"))  # both keys: the other one is good, but not pinned
    archive.publish(key=other)
    with pytest.raises(SystemExit, match="pinned Kali key"):
        index(archive, tmp_path / "j")


def test_a_changed_index_is_refused(archive, tmp_path):
    archive.add("tiny", "1.0-1")
    archive.publish()
    i = index(archive, tmp_path / "i")
    (i.path / "Sources-main.gz").write_bytes(gzip.compress(b"Package: evil\nVersion: 1\n"))
    with pytest.raises(SystemExit, match="is not the main/source/Sources.gz"):
        list(i.sources())
    text = (i.path / "InRelease").read_text()
    (i.path / "InRelease").write_text(text.replace("Origin: Kali", "Origin: Evil"))
    with pytest.raises(SystemExit, match="pinned Kali key"):
        src.Index(i.path)


def test_an_archive_that_never_settles_is_an_error(archive, tmp_path):
    archive.publish()
    archive.web[f"{src.MIRROR}/dists/kali-rolling/main/source/Sources.gz"] = gzip.compress(b"new")
    with pytest.raises(SystemExit, match="no consistent index"):
        index(archive, tmp_path / "i")


@pytest.mark.parametrize("folder", ["pool/../../x", "/etc", "pool/main/x y"])
def test_paths_in_the_index_are_checked(archive, tmp_path, folder):
    archive.add("tiny", "1.0-1", folder=folder)
    archive.publish()
    with pytest.raises(SystemExit, match="bad directory"):
        list(index(archive, tmp_path / "i").sources())


# -------------------------------------------------- what is on the ISO
def entry(name: str, version: str, more: str = "", status: str = "install ok installed") -> str:
    return f"Package: {name}\nStatus: {status}\nVersion: {version}\n{more}\n"


@pytest.fixture
def lbc(tmp_path):
    for tool in ("cpio", "dpkg-deb"):
        if not shutil.which(tool):
            pytest.skip(f"{tool} is needed")
    d = tmp_path / "lbc"
    status = d / "chroot/var/lib/dpkg/status"
    status.parent.mkdir(parents=True)
    static = "Static-Built-Using: rust-a (= 1-1), rust-b (= 2:2-1)\n"
    status.write_text(
        entry("bash", "5.3-4+b1", "Source: bash (5.3-4)\n")
        + entry(
            "sqv",
            "1.3-1",
            f"Source: rust-sqv\nBuilt-Using: rustc (= 1.9-1)\n{static}",
        )
        + entry("gone", "1-1", status="deinstall ok config-files")
    )
    pool = d / "binary/dists/kali-rolling/main/binary-amd64/Packages"
    pool.parent.mkdir(parents=True)
    pool.write_text("Package: extra\nVersion: 3-1\n")
    (d / "binary/dists/stable").symlink_to("kali-rolling")
    (d / "binary/pool/main").mkdir(parents=True)
    (d / "binary/pool/main/extra_3-1_all.deb").write_text("")
    for name, kind in (("initrd.gz", "isolinux"), ("gtk/initrd.gz", "gtk")):
        root = tmp_path / kind
        (root / "var/lib/dpkg").mkdir(parents=True)
        (root / "var/lib/dpkg/status").write_text(
            entry("tiny-udeb", "1.0-1+b2") + entry("debian-installer", f"cdrom-{kind}-2026+kali1+b1")
        )
        files = "var\nvar/lib\nvar/lib/dpkg\nvar/lib/dpkg/status\n"
        cpio = subprocess.run(["cpio", "-o", "-H", "newc", "--quiet"], cwd=root, input=files.encode(),
                              capture_output=True, check=True)  # fmt: skip
        target = d / "binary/install" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(gzip.compress(cpio.stdout))
    deb = tmp_path / "deb"
    (deb / "DEBIAN").mkdir(parents=True)
    (deb / "DEBIAN").chmod(0o755)  # dpkg-deb insists, whatever the umask is
    (deb / "DEBIAN/control").write_text(
        "Package: grub-common\nVersion: 2-1\nSource: grub2\nArchitecture: all\n"
        "Maintainer: x <x@example.com>\nDescription: x\n"
    )
    cache = d / "cache/packages.binary"
    cache.mkdir(parents=True)
    subprocess.run(
        ["dpkg-deb", "-b", str(deb), str(cache / "grub-common_2-1_all.deb")], check=True, capture_output=True
    )
    shutil.copy(cache / "grub-common_2-1_all.deb", cache / "xorriso_1_all.deb")  # a tool, not on the ISO
    (tmp_path / "x.packages").write_text("bash\t5.3-4+b1\nsqv\t1.3-1\n")
    return d


def test_everything_on_the_iso_is_listed(archive, lbc, tmp_path):
    archive.publish()
    rows = src.collect(lbc, tmp_path / "x.packages", [index(archive, tmp_path / "i")])
    assert rows == {
        ("bash", "5.3-4", "image", "bash"),
        ("rust-sqv", "1.3-1", "image", "sqv"),
        ("rustc", "1.9-1", "built-using", "sqv"),
        ("rust-a", "1-1", "static-built-using", "sqv"),
        ("rust-b", "2:2-1", "static-built-using", "sqv"),
        ("extra", "3-1", "pool", "extra"),
        ("grub2", "2-1", "boot", "grub-common"),
        ("tiny", "1.0-1", "installer", "tiny-udeb"),
        ("debian-installer", "2026+kali1", "installer", "install/initrd.gz"),
        ("debian-installer", "2026+kali1", "installer", "install/gtk/initrd.gz"),
    }


def test_a_list_that_is_not_that_of_the_iso_is_refused(archive, lbc, tmp_path):
    archive.publish()
    i = [index(archive, tmp_path / "i")]
    (lbc / "binary/live").mkdir()
    (lbc / "binary/live/memtest").write_text("")
    with pytest.raises(SystemExit, match="no package of memtest86"):
        src.collect(lbc, tmp_path / "x.packages", i)
    (lbc / "binary/pool/main/other_1_all.deb").write_text("")
    with pytest.raises(SystemExit, match="2 packages in the pools"):
        src.collect(lbc, tmp_path / "x.packages", i)
    (tmp_path / "x.packages").write_text("bash\t5.3-4+b1\n")
    with pytest.raises(SystemExit, match="differ"):
        src.collect(lbc, tmp_path / "x.packages", i)


# -------------------------------------------------- plan and exceptions
def test_an_older_index_still_finds_what_kali_replaced(archive, tmp_path):
    archive.add("tiny", "1.0-1")
    archive.publish()
    before = index(archive, tmp_path / "before")
    archive.sources.clear()
    archive.add("tiny", "1.0-2")
    archive.publish()
    now = index(archive, tmp_path / "now")
    with pytest.raises(SystemExit, match="1 sources are missing"):
        plan(tmp_path, [now], [("tiny", "1.0-1", "image", "tiny")])
    assert (tmp_path / "plan/missing.tsv").read_text() == "tiny\t1.0-1\timage\ttiny\n"
    assert not (tmp_path / "plan/plan.json").exists()
    files = plan(tmp_path, [now, before], [("tiny", "1.0-1", "image", "tiny")])["parts"]["01"][0]["files"]
    assert [f["name"] for f in files] == ["tiny_1.0-1.dsc", "tiny_1.0-1.tar.xz"]
    del archive.web[files[1]["url"]]  # in a signed index, but not on the server
    with pytest.raises(SystemExit, match="not on the server"):
        plan(tmp_path, [now, before], [("tiny", "1.0-1", "image", "tiny")])


def debian(a: Archive, version: str, dsc: str, body: bytes = b"tar", listed: bytes = b"tar") -> None:
    """One version in Debian's archive; `listed` is what the .dsc says about `body`."""
    text = (
        "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nFormat: 3.0\n"
        f"Source: {dsc}\nVersion: {version}\n"
        f"Checksums-Sha256:\n {hashlib.sha256(listed).hexdigest()} {len(listed)} x.tar.xz\n\n"
        "-----BEGIN PGP SIGNATURE-----\n\nabc\n-----END PGP SIGNATURE-----\n"
    ).encode()
    info = {}
    for name, data in (("x.dsc", text), ("x.tar.xz", body)):
        sha1 = hashlib.sha1(data, usedforsecurity=False).hexdigest()
        info[sha1] = [{"name": name, "size": len(data)}]
        a.web[f"{src.SNAPSHOT}/file/{sha1}"] = data
    address = f"{src.SNAPSHOT}/mr/package/rust-a/{version}/srcfiles?fileinfo=1"
    a.web[address] = json.dumps({"fileinfo": info}).encode()


def test_what_kali_no_longer_has_comes_from_debian(archive, tmp_path):
    archive.publish()
    now = index(archive, tmp_path / "now")
    row = [("rust-a", "1.0-1", "static-built-using", "sqv")]
    with pytest.raises(SystemExit, match="1 sources are missing"):
        plan(tmp_path, [now], row)
    debian(archive, "1.0-1", "rust-a")
    files = plan(tmp_path, [now], row)["parts"]["01"][0]["files"]
    assert [f["name"] for f in files] == ["x.dsc", "x.tar.xz"]
    assert files[1]["sha256"] == hashlib.sha256(b"tar").hexdigest()
    assert "\tsnapshot.debian.org\t" in (tmp_path / "plan/osint-os-1.0.1-sources.index.tsv").read_text()
    debian(archive, "1.0-1", "rust-b")
    with pytest.raises(SystemExit, match="the .dsc is of rust-b"):
        plan(tmp_path, [now], row)
    debian(archive, "1.0-1", "rust-a", listed=b"other")
    with pytest.raises(SystemExit, match="does not fit its .dsc"):
        plan(tmp_path, [now], row)
    debian(archive, "1.0-1kali1", "rust-a")  # Debian cannot have it: nobody is asked
    with pytest.raises(SystemExit, match="1 sources are missing"):
        plan(tmp_path, [now], [("rust-a", "1.0-1kali1", "image", "a")])


APPROVED = "2026-12-31 not there. Approved by Somebody 2026-12-28"


def test_what_a_licence_asks_for_is_not_excused_with_the_rest(archive, tmp_path):
    archive.add("tiny", "1.0-1")
    archive.publish()
    i = [index(archive, tmp_path / "i")]
    rows = [("tiny", "1.0-1", "image", "t"), ("rust-a", "1", "static-built-using", "t")]
    plan(tmp_path, i, rows, f"none static * {APPROVED}")
    text = (tmp_path / "plan/osint-os-1.0.1-sources.index.tsv").read_text()
    assert (
        "rust-a\t1\tstatic-built-using\tNOT INCLUDED\t-\tnot there. Approved by Somebody 2026-12-28\t" in text
    )
    rows.append(("rust-a", "1", "built-using", "t"))
    with pytest.raises(SystemExit, match="1 sources are missing"):
        plan(tmp_path, i, rows, f"none static * {APPROVED}")
    plan(tmp_path, i, rows, f"none rust-a 1 {APPROVED}")
    with pytest.raises(SystemExit, match="1 sources are missing"):  # over
        plan(tmp_path, i, rows, f"none rust-a 1 {APPROVED.replace('2026-12-31', '2026-12-27')}")


@pytest.mark.parametrize(
    "line",
    [
        "none rust-a 1 2026-12-31 not there",
        "none rust-a 1 soon not there. Approved by Somebody 2026-12-28",
        f"none rust-a * {APPROVED}",
        f"none * 1 {APPROVED}",
        "own tiny 1 no/such/file",
        f"file tiny 1 {'0' * 64} 10 http://example.com/tiny_1.dsc",
        f"file tiny 1 {'0' * 64} 10 https://example.com/tiny_1.dsc",  # the archive is missing
        "skip tiny 1",
    ],
)
def test_a_bad_exception_stops_everything(tmp_path, line):
    with pytest.raises(SystemExit):
        exceptions(tmp_path / "e", line)


def test_a_file_from_elsewhere_and_our_own_package(archive, tmp_path):
    archive.publish()
    lines = ["own ours 1 VERSION"]
    for name in ("old_1.dsc", "old_1.tar.gz"):
        archive.web[f"https://example.com/{name}"] = name.encode()
        lines.append(f"file old 1 {sha(name.encode())} {len(name)} https://example.com/{name}")
    rows = [("old", "1", "built-using", "x"), ("ours", "1", "image", "ours")]
    data = plan(tmp_path, [index(archive, tmp_path / "i")], rows, *lines)
    assert [e["dir"] for e in data["parts"]["01"]] == ["old_1"]


def test_the_exceptions_of_this_repository():
    path = REPO / "installer/release/source-exceptions.txt"
    active = src.Exceptions(path, datetime.date(2000, 1, 1))
    assert active.own  # it can be read; lines that wait for the owner are comments
    assert not [x for x in path.read_text().splitlines() if x.startswith("none") and "NAME" in x]


def test_every_python_package_comes_with_its_source(monkeypatch):
    lock = src.runpy.run_path(str(REPO / "installer/check-tools-lock.py"))["parse_lock"]
    hashes = {n: h for f in ("osint-os", "maigret", "osint-codes", "osint-c2pa")
              for n, (_, h) in lock(REPO / f"installer/locks/{f}.txt").items()}  # fmt: skip

    def get(url: str, **_) -> bytes:
        name = url.rstrip("/").rsplit("/", 1)[-1]
        good = sorted(hashes[name])[0]
        files = [("evil.tar.gz", "0" * 64), (f"{name}.whl", good), (f"{name}.tar.gz", good)]
        return json.dumps(
            {
                "files": [
                    {"filename": n, "hashes": {"sha256": h}, "size": 1, "url": "https://x/" + n}
                    for n, h in files
                ]
            }
        ).encode()

    monkeypatch.setattr(src, "get", get)
    found = {name: file for name, _, _, file in src.python_sources(REPO)}
    assert found.keys() == hashes.keys() >= {"pycountry", "maigret", "zxing-cpp", "c2pa-python"}
    assert all(f.name == f"{name}.tar.gz" and f.sha256 in hashes[name] for name, f in found.items())
    hashes["pycountry"] = {"1" * 64}
    monkeypatch.setattr(src, "get", lambda url, **_: json.dumps({"files": []}).encode())
    with pytest.raises(SystemExit, match="no source archive"):
        list(src.python_sources(REPO))


# -------------------------------------------------- the archives
def test_parts_are_small_complete_and_the_same_every_time(archive, tmp_path, monkeypatch):
    monkeypatch.setattr(src, "MAX_PART", 2**21 + 40_000)
    names = [f"pkg{i}" for i in range(9)]
    for name in names:
        archive.add(name, "1:1.0+x-1", f"{name}_{'long' * 30}.orig.tar.xz")
    archive.publish()
    i = [index(archive, tmp_path / "i")]
    data = plan(tmp_path, i, [(n, "1:1.0+x-1", "image", n) for n in names])
    assert len(data["parts"]) > 1
    seen: dict[str, str] = {}
    for number in data["parts"]:
        a = src.pack(tmp_path / "plan/plan.json", number, tmp_path / "a")
        assert (
            tmp_path / "a/SHA256SUMS"
        ).read_text() == f"{sha(a.read_bytes())}  osint-os-1.0.1-sources-{number}.tar\n"
        assert a.read_bytes() == src.pack(tmp_path / "plan/plan.json", number, tmp_path / "b").read_bytes()
        assert a.stat().st_size <= src.MAX_PART
        with tarfile.open(a) as tar:
            files = {m.name: sha(tar.extractfile(m).read()) for m in tar}
        files = {k: v for k, v in files.items() if "/SHA256SUMS-" not in k}
        assert not files.keys() & seen.keys()
        seen |= files
    listed = [
        x.split("\t")
        for x in (tmp_path / "plan/osint-os-1.0.1-sources.index.tsv").read_text().splitlines()[1:]
    ]
    assert {f"osint-os-1.0.1-sources/{r[5]}": r[7] for r in listed} == seen and len(seen) == 27
    assert "osint-os-1.0.1-sources/pkg0_1%3a1.0+x-1/pkg0_1.0+x-1.dsc" in seen


def test_a_file_with_another_hash_is_not_packed(archive, tmp_path):
    archive.add("tiny", "1.0-1")
    archive.publish()
    data = plan(tmp_path, [index(archive, tmp_path / "i")], [("tiny", "1.0-1", "image", "t")])
    url = data["parts"]["01"][0]["files"][0]["url"]
    archive.web[url] = bytes(len(archive.web[url]))
    with pytest.raises(SystemExit, match="wrong size or hash"):
        src.pack(tmp_path / "plan/plan.json", "01", tmp_path / "a")
    assert not (tmp_path / "a/SHA256SUMS").exists()


def test_only_https():
    with pytest.raises(SystemExit, match="not https"):
        src.request("http://kali.download/kali")
    with pytest.raises(SystemExit, match="leads to"):
        req = src.urllib.request.Request("https://a/")
        src.HttpsOnly().redirect_request(req, None, 302, "", {}, "http://b/")


# -------------------------------------------------- the text
CHANGES = """# What changed

## 1.0.1 (2026-12-28)

One {brace} and a [guide](docs/GUIDE.md).

### Security
- faster, see [here](https://example.com/x)

## 1.0.0 (2026-12-27)

### New
- the first

## 0.9.0 (2026-12-26)

- old
"""


@pytest.fixture
def parts(tmp_path):
    p = tmp_path / "parts"
    v = "1.0.1"
    jobs = {
        "amd64": [f"osint-os-{v}-amd64.iso", f"osint-os-{v}-amd64.sources.tsv"],
        "arm64": [f"osint-os-{v}-arm64.iso", f"osint-os-{v}-arm64.sources.tsv"],
        "update": [f"osint-os-update-{v}.tar.gz", f"osint-os-update-{v}.tar.gz.sha256"],
        "sources": [f"osint-os-{v}-sources.index.tsv"],
        "source-files-01": [f"osint-os-{v}-sources-01.tar"],
        "source-files-02": [f"osint-os-{v}-sources-02.tar"],
    }
    for job, names in jobs.items():
        d = p / f"release-sums-{job}"
        d.mkdir(parents=True)
        for kind, fn in (("SHA256SUMS", hashlib.sha256), ("SHA512SUMS", hashlib.sha512)):
            (d / kind).write_text("".join(f"{fn(n.encode()).hexdigest()}  {n}\n" for n in names))
    for arch, wait in (("amd64", 1300), ("arm64", 7)):
        d = p / f"release-sums-{arch}"
        (d / f"osint-os-{v}-{arch}.size.txt").write_text("bytes=1454436352\nmb=1454.4\nlimit_mb=1545\n")
        (d / f"osint-os-{v}-{arch}.gate.txt").write_text(f"OSINT OS release gate\nBLOCK: 0  WAIT: {wait}\n")
    (p / "release-sums-update/from").write_text("1.0.0\n")
    sources = p / "release-sums-sources"
    (sources / "plan.json").write_text(
        json.dumps(
            {
                "version": v,
                "parts": {n: [{"dir": "x", "files": [{"size": 2_000_000_000}]}] for n in ("01", "02")},
            }
        )
    )
    (sources / f"osint-os-{v}-sources.index.tsv").write_text("# head\n")
    (tmp_path / "CHANGELOG.md").write_text(CHANGES)
    return p


def make(parts: Path, *more: str) -> str:
    base = parts.parent
    page.main(["--version", "1.0.1", "--repo", "o/r", "--parts", str(parts), "--out", str(base / "final"),
               "--changelog", str(base / "CHANGELOG.md"), *more])  # fmt: skip
    return (base / "final/notes.md").read_text()


def test_the_text_of_a_release(parts):
    text = make(parts)
    now, old = text.split("<details>")
    assert text.startswith("One {brace} and a [guide](https://github.com/o/r/blob/v1.0.1/docs/GUIDE.md).")
    assert "[here](https://example.com/x)" in now and "the first" not in now
    assert "### 1.0.0 (2026-12-27)" in old and "#### New" in old and old.index("1.0.0") < old.index("0.9.0")
    for part in (
        "| 1.45 GB |",
        "OSINT OS 1.0.0 already installed",
        hashlib.sha256(b"osint-os-update-1.0.1.tar.gz").hexdigest(),
        "gh attestation verify FILE --repo o/r --signer-workflow o/r/.github/workflows/build-iso.yml "
        "--source-ref refs/tags/v1.0.1",
        "1,300 for amd64 and 7 for arm64",
        "`osint-os-1.0.1-sources-*.tar` of this release (2 files, 4.0 GB",
        "for as long as the image does",
        "KALI LINUX \u2122 is a trademark of OffSec",
        "blob/v1.0.1/CHANGELOG.ko.md",
    ):
        assert part in now, part
    assert "Not included" not in now and page.COMPLETE in now
    sums = (parts.parent / "final/SHA256SUMS").read_text().splitlines()
    assert len(sums) == 9 and [x[66:] for x in sums[-2:]] == [
        f"osint-os-1.0.1-sources-0{n}.tar" for n in (1, 2)
    ]


def test_the_text_says_what_is_not_there(parts):
    f = parts / "release-sums-sources/osint-os-1.0.1-sources.index.tsv"
    f.write_text("# head\nrust-a\t1\tstatic-built-using\tNOT INCLUDED\t-\twhy\t-\t-\t-\n")
    text = make(parts, "--no-attestation")
    assert "Not included are 1 sources" in text and page.COMPLETE not in text
    assert "no proof of origin" in text and "gh attestation" not in text


@pytest.mark.parametrize("job", ["source-files-02", "sources", "arm64", "update"])
def test_nothing_without_all_files(parts, job):
    for kind in ("SHA256SUMS", "SHA512SUMS"):
        (parts / f"release-sums-{job}" / kind).unlink()
    with pytest.raises(SystemExit, match="not complete, missing: osint-os-"):
        make(parts)
    assert not (parts.parent / "final").exists()


def test_a_part_that_was_not_planned_or_counted_twice(parts):
    d = parts / "release-sums-source-files-03"
    shutil.copytree(parts / "release-sums-source-files-02", d)
    with pytest.raises(SystemExit, match="in two lists"):
        make(parts)
    for kind in ("SHA256SUMS", "SHA512SUMS"):
        (d / kind).write_text((d / kind).read_text().replace("-02.tar", "-03.tar"))
    with pytest.raises(SystemExit, match="not in the plan"):
        make(parts)


@pytest.mark.parametrize(
    ("old", "new", "why"),
    [
        ("## 1.0.1 (2026-12-28)", "## 1.0.2 (2026-12-28)", "says nothing about 1.0.1"),
        ("## 1.0.1 (2026-12-28)", "## 1.0.1", "heading in the changelog"),
        ("## 0.9.0 (", "## 1.0.0 (", "newest first"),
        (CHANGES[CHANGES.index("One") : CHANGES.index("## 1.0.0")], "\n", "says nothing about 1.0.1"),
    ],
)
def test_a_changelog_that_does_not_fit(parts, old, new, why):
    f = parts.parent / "CHANGELOG.md"
    assert old in CHANGES
    f.write_text(CHANGES.replace(old, new))
    with pytest.raises(SystemExit, match=why):
        make(parts)


def test_the_gate_must_have_passed(parts):
    f = parts / "release-sums-arm64/osint-os-1.0.1-arm64.gate.txt"
    f.write_text("BLOCK: 1  WAIT: 7\n")
    with pytest.raises(SystemExit, match="gate of arm64"):
        make(parts)


def test_a_long_history_is_cut_at_a_version(parts):
    f = parts.parent / "CHANGELOG.md"
    long = "- " + "\U0001f600" * 62_000 + "\n"
    f.write_text(CHANGES.replace("- old\n", long))
    text = make(parts)
    assert len(text) < page.LIMIT and "### 1.0.0" in text and "### 0.9.0" not in text
    assert "The rest is in [CHANGELOG.md](https://github.com/o/r/blob/v1.0.1/CHANGELOG.md)" in text
    f.write_text(CHANGES.replace("- faster", long))
    with pytest.raises(SystemExit, match="longer than"):
        make(parts)
