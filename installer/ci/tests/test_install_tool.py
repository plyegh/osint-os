"""Harness for /usr/lib/osint-os/install-tool (role 9): runs the real script against a temp root.

Covers: python kind from a local wheel dir, hash mismatch (refused, previous install intact),
offline (clean failure), partial failure (rollback), concurrent run (flock refusal), --remove,
binary kind happy path, archive attacks (traversal, absolute, escaping symlink/hardlink,
writing through a symlink, zip traversal), lock-field validation, test-mode guard.
"""
from __future__ import annotations

import fcntl
import hashlib
import io
import json
import os
import pathlib
import subprocess  # nosec B404
import sys
import tarfile
import zipfile

import pytest
from harness_installer import INSTALL_TOOL, base_env, needs_nonroot, run

pytestmark = needs_nonroot


# ---- fixtures ------------------------------------------------------------------------------
def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def make_wheel(dest: pathlib.Path, version: str = "1.0.0", msg: str = "demo ok",
               requires: tuple[str, ...] = ()) -> pathlib.Path:
    """A minimal valid pure-Python wheel with one console script (built offline)."""
    import base64

    files = {
        "demotool/__init__.py": f"def main():\n    print({msg!r})\n".encode(),
        f"demo_tool-{version}.dist-info/METADATA":
            (f"Metadata-Version: 2.1\nName: demo-tool\nVersion: {version}\n"
             + "".join(f"Requires-Dist: {r}\n" for r in requires)).encode(),
        f"demo_tool-{version}.dist-info/WHEEL":
            b"Wheel-Version: 1.0\nGenerator: osint-os-test\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        f"demo_tool-{version}.dist-info/entry_points.txt":
            b"[console_scripts]\ndemo-tool = demotool:main\n",
    }
    record = f"demo_tool-{version}.dist-info/RECORD"
    lines = []
    for n, b in files.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(b).digest()).rstrip(b"=").decode()
        lines.append(f"{n},sha256={digest},{len(b)}")
    lines.append(f"{record},,")
    files[record] = ("\n".join(lines) + "\n").encode()
    whl = dest / f"demo_tool-{version}-py3-none-any.whl"
    with zipfile.ZipFile(whl, "w") as z:
        for n, b in files.items():
            z.writestr(n, b)
    return whl


@pytest.fixture(scope="module")
def app_venv(tmp_path_factory):
    """The app venv only supplies pip (install-tool runs `<app venv>/bin/python -m pip`)."""
    d = tmp_path_factory.mktemp("appvenv") / "venv"
    r = subprocess.run([sys.executable, "-m", "venv", str(d)],  # nosec B603
                       capture_output=True, text=True, check=False)
    if r.returncode != 0 or not (d / "bin" / "python").exists():
        pytest.skip(f"cannot create a venv with pip here: {r.stderr[-200:]}")
    return d


def binary_entry(url: str, data: bytes, archive: str = "tar.gz", bin_dir: str = "binbin-1.0") -> dict:
    return {"name": "binbin", "kind": "binary", "version": "1.0", "source": "github-release",
            "status": "available", "url": url, "sha256": _sha(data), "size": len(data),
            "archive": archive, "bin_dir": bin_dir, "entrypoints": ["binbin"], "preinstalled": False,
            "reviewed": {"by": "test"}}


class Root:
    def __init__(self, path: pathlib.Path, app_venv: pathlib.Path, wheels: pathlib.Path):
        self.path = path
        self.wheels = wheels
        for d in ("etc/osint-os", "usr/share/osint-os/locks", "usr/lib/osint-os/tool-shims",
                  "opt/osint-os", "var/lib/osint-os", "usr/local/bin", "run"):
            (path / d).mkdir(parents=True, exist_ok=True)
        (path / "opt/osint-os/venv").symlink_to(app_venv)
        self.whl = make_wheel(wheels)
        self.tools = [{"name": "demo-tool", "kind": "python", "version": "1.0.0", "source": "pypi",
                       "status": "available", "requirements": "installer/locks/demo-tool.txt",
                       "entrypoints": ["demo-tool"], "preinstalled": False, "reviewed": {"by": "test"}}]
        self.write_req(_sha(self.whl.read_bytes()))
        self.save()

    def write_req(self, sha: str):
        (self.path / "usr/share/osint-os/locks/demo-tool.txt").write_text(
            f"demo-tool==1.0.0 \\\n    --hash=sha256:{sha}\n", encoding="utf-8")

    def save(self):
        (self.path / "etc/osint-os/tools.lock.json").write_text(
            json.dumps({"schema": 1, "tools": self.tools}), encoding="utf-8")

    def set_tool(self, entry: dict):
        self.tools = [t for t in self.tools if t["name"] != entry["name"]] + [entry]
        self.save()

    def tool_dir(self, name: str) -> pathlib.Path:
        return self.path / "opt/osint-os/tools" / name

    def wrapper(self, ep: str) -> pathlib.Path:
        return self.path / "usr/local/bin" / ep

    def leftovers(self) -> list[str]:
        d = self.path / "opt/osint-os/tools"
        return sorted(p.name for p in d.iterdir() if p.name.startswith(".")) if d.exists() else []


@pytest.fixture
def root(tmp_path, app_venv):
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    return Root(tmp_path / "root", app_venv, wheels)


def it(root: Root, *args: str, cacert=None, **extra):
    return run(INSTALL_TOOL, list(args), base_env(root.path, cacert, **extra))


def run_wrapper(root: Root, ep: str) -> str:
    return subprocess.run(["/bin/sh", str(root.wrapper(ep))], capture_output=True, text=True,  # nosec B603
                          check=True, timeout=60).stdout.strip()


def targz(members: list[tuple]) -> bytes:
    """members: (name, kind, payload) with kind in file|dir|sym|lnk|exe."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, kind, payload in members:
            ti = tarfile.TarInfo(name)
            if kind in ("file", "exe"):
                ti.size = len(payload)
                ti.mode = 0o4755 if kind == "exe" else 0o644      # set-uid must be stripped
                t.addfile(ti, io.BytesIO(payload))
            elif kind == "dir":
                ti.type, ti.mode = tarfile.DIRTYPE, 0o777
                t.addfile(ti)
            elif kind == "sym":
                ti.type, ti.linkname = tarfile.SYMTYPE, payload
                t.addfile(ti)
            elif kind == "lnk":
                ti.type, ti.linkname = tarfile.LNKTYPE, payload
                t.addfile(ti)
    return buf.getvalue()


GOOD_BIN = b"#!/bin/sh\necho binbin ok\n"


def good_tar(msg: bytes = GOOD_BIN) -> bytes:
    return targz([("binbin-1.0/", "dir", None), ("binbin-1.0/binbin", "exe", msg),
                  ("binbin-1.0/LICENSE", "file", b"MIT\n"), ("binbin-1.0/bin-link", "sym", "binbin"),
                  ("binbin-1.0/LICENSE.copy", "lnk", "binbin-1.0/LICENSE")])


# ---- python kind -------------------------------------------------------------------------------
def test_python_local_wheels_install_verify_remove(root):
    r = it(root, "--offline", str(root.wheels), "demo-tool")
    assert r.returncode == 0, r.stderr
    assert run_wrapper(root, "demo-tool") == "demo ok"
    assert it(root, "--verify", "demo-tool").stdout.startswith("ok")
    assert root.leftovers() == []
    r = it(root, "--remove", "demo-tool")
    assert r.returncode == 0, r.stderr
    assert not root.tool_dir("demo-tool").exists()
    assert not root.wrapper("demo-tool").exists()
    assert not (root.path / "var/lib/osint-os/manifests/tool-demo-tool.sha256").exists()


def test_python_only_omitted_packages_may_be_missing(root):
    whl = make_wheel(root.wheels, requires=("flask[async]>=3", "not.needed"))
    root.write_req(_sha(whl.read_bytes()))
    r = it(root, "--offline", str(root.wheels), "demo-tool")
    assert r.returncode != 0 and "requires flask, which is not installed" in r.stderr
    root.set_tool(root.tools[0] | {"omitted": ["flask"]})
    r = it(root, "--offline", str(root.wheels), "demo-tool")
    assert r.returncode != 0 and "requires flask" not in r.stderr and "requires not-needed" in r.stderr
    root.set_tool(root.tools[0] | {"omitted": ["flask", "not-needed"]})
    r = it(root, "--offline", str(root.wheels), "demo-tool")
    assert r.returncode == 0, r.stderr
    assert run_wrapper(root, "demo-tool") == "demo ok"


def test_our_own_program_around_a_library(root):
    """"package": the tool has our name, the lock pins the library, and the shim is the program."""
    entry = root.tools[0] | {"name": "osint-demo", "package": "demo-tool", "entrypoints": ["osint-demo"],
                             "requirements": "installer/locks/osint-demo.txt"}
    root.set_tool(entry)
    locks = root.path / "usr/share/osint-os/locks"
    (locks / "osint-demo.txt").write_text((locks / "demo-tool.txt").read_text())
    r = it(root, "--offline", str(root.wheels), "osint-demo")
    assert r.returncode != 0 and "osint-demo.py missing" in r.stderr
    assert not root.tool_dir("osint-demo").exists() and not root.wrapper("osint-demo").exists()
    (root.path / "usr/lib/osint-os/tool-shims/osint-demo.py").write_text(
        "import sys\nimport demotool\ndemotool.main()\nprint(sys.argv[1:])\n")
    r = it(root, "--offline", str(root.wheels), "osint-demo")
    assert r.returncode == 0, r.stderr
    assert run_wrapper(root, "osint-demo") == "demo ok\n['osint-demo']"
    assert it(root, "--verify", "osint-demo").stdout.startswith("ok") and root.leftovers() == []


def test_python_hash_mismatch_refused_previous_intact(root):
    assert it(root, "--offline", str(root.wheels), "demo-tool").returncode == 0
    root.write_req("0" * 64)
    r = it(root, "--offline", str(root.wheels), "demo-tool")
    assert r.returncode != 0
    assert "previous install restored" in r.stderr
    assert run_wrapper(root, "demo-tool") == "demo ok"
    v = it(root, "--verify", "demo-tool")
    assert v.returncode == 0 and v.stdout.startswith("ok"), v.stderr
    assert root.leftovers() == []


def test_python_offline_clean_failure(root):
    # no wheel dir -> PyPI; the only route out is a dead proxy (simulates "offline")
    r = it(root, "demo-tool", HTTPS_PROXY="http://127.0.0.1:9", https_proxy="http://127.0.0.1:9",
           PIP_RETRIES="0", PIP_TIMEOUT="3")
    assert r.returncode == 2
    assert "pip install failed" in r.stderr
    assert not root.tool_dir("demo-tool").exists()
    assert not root.wrapper("demo-tool").exists()
    assert root.leftovers() == []


def test_partial_failure_rolls_back(root):
    assert it(root, "--offline", str(root.wheels), "demo-tool").returncode == 0
    man = (root.path / "var/lib/osint-os/manifests/tool-demo-tool.sha256").read_text()
    # second wheel version installs fine, but an entrypoint is missing -> fails after pip
    root.tools[0]["entrypoints"] = ["demo-tool", "not-there"]
    root.save()
    make_wheel(root.wheels, "1.0.0", "demo NEW")       # same name, new content + matching hash
    root.write_req(_sha(next(root.wheels.glob("*.whl")).read_bytes()))
    r = it(root, "--offline", str(root.wheels), "demo-tool")
    assert r.returncode != 0
    assert "entrypoint not-there not found" in r.stderr
    assert "previous install restored" in r.stderr
    assert run_wrapper(root, "demo-tool") == "demo ok"
    assert not root.wrapper("not-there").exists()
    assert (root.path / "var/lib/osint-os/manifests/tool-demo-tool.sha256").read_text() == man
    assert it(root, "--verify", "demo-tool").returncode == 0
    assert root.leftovers() == []


def test_concurrent_run_refused_by_flock(root):
    lock = root.path / "run/osint-os-install-tool.lock"
    with lock.open("w") as f:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        r = it(root, "--offline", str(root.wheels), "demo-tool")
        r2 = it(root, "--remove", "demo-tool")
    assert r.returncode == 2 and "another install-tool run is in progress" in r.stderr
    assert r2.returncode == 2 and "another install-tool run is in progress" in r2.stderr
    assert not root.tool_dir("demo-tool").exists()
    # lock released -> works
    assert it(root, "--offline", str(root.wheels), "demo-tool").returncode == 0


def test_remove_refuses_preinstalled_and_unknown(root):
    assert it(root, "--offline", str(root.wheels), "demo-tool").returncode == 0
    root.tools[0]["preinstalled"] = True
    root.save()
    r = it(root, "--remove", "demo-tool")
    assert r.returncode == 2 and "not removable" in r.stderr
    assert it(root, "--remove", "nope").returncode == 2


def test_status_planned_not_installable(root):
    root.tools[0]["status"] = "planned"
    root.save()
    r = it(root, "--offline", str(root.wheels), "demo-tool")
    assert r.returncode == 2 and "not installable" in r.stderr


# ---- binary kind -------------------------------------------------------------------------------
def test_binary_happy_path(root, https_server):
    data = good_tar()
    https_server.routes["/dl/binbin-1.0.tar.gz"] = data
    root.set_tool(binary_entry(f"{https_server.base}/dl/binbin-1.0.tar.gz", data))
    r = it(root, "binbin", cacert=https_server.cert)
    assert r.returncode == 0, r.stderr
    assert "SHA-256 verified" in r.stderr
    assert run_wrapper(root, "binbin") == "binbin ok"
    exe = root.tool_dir("binbin") / "binbin-1.0" / "binbin"
    assert oct(exe.stat().st_mode & 0o7777) == "0o755"           # set-uid stripped
    assert (root.tool_dir("binbin") / "binbin-1.0" / "LICENSE.copy").read_text() == "MIT\n"
    assert os.readlink(root.tool_dir("binbin") / "binbin-1.0" / "bin-link") == "binbin"
    v = it(root, "--verify", "binbin")
    assert v.returncode == 0 and v.stdout.startswith("ok"), v.stderr
    assert root.leftovers() == []
    assert it(root, "--remove", "binbin").returncode == 0
    assert not root.wrapper("binbin").exists()


def test_binary_raw_and_zip(root, https_server):
    https_server.routes["/dl/binbin"] = GOOD_BIN
    root.set_tool(binary_entry(f"{https_server.base}/dl/binbin", GOOD_BIN, archive="raw", bin_dir="."))
    r = it(root, "binbin", cacert=https_server.cert)
    assert r.returncode == 0, r.stderr
    assert run_wrapper(root, "binbin") == "binbin ok"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        zi = zipfile.ZipInfo("pkg/binbin")
        zi.external_attr = (0o100755 << 16)
        z.writestr(zi, b"#!/bin/sh\necho zip ok\n")
    https_server.routes["/dl/binbin.zip"] = buf.getvalue()
    root.set_tool(binary_entry(f"{https_server.base}/dl/binbin.zip", buf.getvalue(),
                               archive="zip", bin_dir="pkg"))
    r = it(root, "binbin", cacert=https_server.cert)
    assert r.returncode == 0, r.stderr
    assert run_wrapper(root, "binbin") == "zip ok"


def test_binary_hash_mismatch_refused_previous_intact(root, https_server):
    data = good_tar()
    https_server.routes["/dl/binbin-1.0.tar.gz"] = data
    root.set_tool(binary_entry(f"{https_server.base}/dl/binbin-1.0.tar.gz", data))
    assert it(root, "binbin", cacert=https_server.cert).returncode == 0
    evil = good_tar(b"#!/bin/sh\necho EVIL\n")
    https_server.routes["/dl/binbin-1.0.tar.gz"] = evil.ljust(len(data), b"\0")[: len(data)]
    r = it(root, "binbin", cacert=https_server.cert)
    assert r.returncode == 2
    assert "SHA-256 mismatch" in r.stderr and "previous install restored" in r.stderr
    assert run_wrapper(root, "binbin") == "binbin ok"
    assert it(root, "--verify", "binbin").returncode == 0
    assert root.leftovers() == []


def test_binary_size_mismatch_and_oversize_refused(root, https_server):
    data = good_tar()
    https_server.routes["/dl/a.tar.gz"] = data + b"x" * 10
    root.set_tool(binary_entry(f"{https_server.base}/dl/a.tar.gz", data))
    r = it(root, "binbin", cacert=https_server.cert)
    assert r.returncode == 2 and not root.tool_dir("binbin").exists()


def test_binary_offline_clean_failure(root):
    data = good_tar()
    root.set_tool(binary_entry("https://127.0.0.1:9/dl/binbin-1.0.tar.gz", data))
    r = it(root, "binbin")
    assert r.returncode == 2 and "download failed" in r.stderr
    assert not root.tool_dir("binbin").exists() and root.leftovers() == []


def test_binary_untrusted_certificate_refused(root, https_server):
    data = good_tar()
    https_server.routes["/dl/binbin-1.0.tar.gz"] = data
    root.set_tool(binary_entry(f"{https_server.base}/dl/binbin-1.0.tar.gz", data))
    r = it(root, "binbin")                              # no test CA -> TLS verification fails
    assert r.returncode == 2 and "download failed" in r.stderr


def test_binary_offline_staged_asset(root, tmp_path):
    data = good_tar()
    stage = tmp_path / "stage"
    stage.mkdir()
    (stage / "binbin-1.0.tar.gz").write_bytes(data)
    root.set_tool(binary_entry("https://example.invalid/dl/binbin-1.0.tar.gz", data))
    r = it(root, "--offline", str(stage), "binbin")
    assert r.returncode == 0, r.stderr
    assert run_wrapper(root, "binbin") == "binbin ok"


EVIL_ARCHIVES = {
    "dotdot": [("binbin-1.0/binbin", "exe", GOOD_BIN), ("../../evil", "file", b"x")],
    "dotdot-inner": [("binbin-1.0/../../evil", "file", b"x")],
    "absolute": [("binbin-1.0/binbin", "exe", GOOD_BIN),
                 ("/tmp/osint-os-evil", "file", b"x")],  # nosec B108 - the attack under test
    "symlink-escape": [("binbin-1.0/binbin", "exe", GOOD_BIN), ("binbin-1.0/esc", "sym", "../../../../etc")],
    "symlink-absolute": [("binbin-1.0/binbin", "exe", GOOD_BIN), ("binbin-1.0/esc", "sym", "/etc/passwd")],
    "write-through-symlink": [("binbin-1.0/d", "sym", "sub"), ("binbin-1.0/sub/", "dir", None),
                              ("binbin-1.0/d/binbin", "exe", GOOD_BIN)],
    "hardlink-escape": [("binbin-1.0/binbin", "exe", GOOD_BIN), ("binbin-1.0/h", "lnk", "../../etc/passwd")],
    "hardlink-to-unknown": [("binbin-1.0/binbin", "exe", GOOD_BIN), ("binbin-1.0/h", "lnk", "etc/passwd")],
    "duplicate": [("binbin-1.0/binbin", "exe", GOOD_BIN),
                  ("binbin-1.0/binbin", "exe", b"#!/bin/sh\necho 2\n")],
}


@pytest.mark.parametrize("case", sorted(EVIL_ARCHIVES))
def test_evil_tar_refused_previous_intact(root, https_server, case):
    good = good_tar()
    https_server.routes["/dl/good.tar.gz"] = good
    root.set_tool(binary_entry(f"{https_server.base}/dl/good.tar.gz", good))
    assert it(root, "binbin", cacert=https_server.cert).returncode == 0
    evil = targz(EVIL_ARCHIVES[case])
    https_server.routes["/dl/evil.tar.gz"] = evil
    root.set_tool(binary_entry(f"{https_server.base}/dl/evil.tar.gz", evil))   # hash matches!
    r = it(root, "binbin", cacert=https_server.cert)
    assert r.returncode == 2, r.stderr
    assert "refusing archive" in r.stderr and "previous install restored" in r.stderr
    assert run_wrapper(root, "binbin") == "binbin ok"
    assert it(root, "--verify", "binbin").returncode == 0
    assert not (root.path / "evil").exists() and not (root.path.parent / "evil").exists()
    assert not pathlib.Path("/tmp/osint-os-evil").exists()      # nosec B108 - asserting absence
    assert root.leftovers() == []


def test_evil_zip_refused(root, https_server):
    for name in ("../evil", "/abs/evil", "a\\..\\evil"):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr(name, b"x")
        https_server.routes["/dl/e.zip"] = buf.getvalue()
        root.set_tool(binary_entry(f"{https_server.base}/dl/e.zip", buf.getvalue(), archive="zip"))
        r = it(root, "binbin", cacert=https_server.cert)
        assert r.returncode == 2 and "refusing archive" in r.stderr, (name, r.stderr)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        zi = zipfile.ZipInfo("binbin-1.0/link")
        zi.external_attr = (0o120777 << 16)
        z.writestr(zi, b"/etc/passwd")
    https_server.routes["/dl/e.zip"] = buf.getvalue()
    root.set_tool(binary_entry(f"{https_server.base}/dl/e.zip", buf.getvalue(), archive="zip"))
    r = it(root, "binbin", cacert=https_server.cert)
    assert r.returncode == 2 and "links/special files" in r.stderr


# ---- lock validation and guards ------------------------------------------------------------
@pytest.mark.parametrize("field,value", [
    ("url", "http://127.0.0.1/x.tar.gz"),
    ("url", "https://user@host/x"),
    ("url", "https://host/a/../b"),
    ("url", "https://host/x?y=1"),
    ("url", "https://host/x y"),
    ("sha256", "ABC"),
    ("size", "100"),
    ("size", 0),
    ("archive", "rar"),
    ("bin_dir", "../x"),
    ("bin_dir", "/usr/bin"),
])
def test_binary_lock_fields_validated(root, field, value):
    e = binary_entry("https://example.invalid/x.tar.gz", b"data")
    e[field] = value
    root.set_tool(e)
    r = it(root, "binbin")
    assert r.returncode != 0
    assert f"invalid {field}" in r.stderr or "invalid size" in r.stderr, r.stderr
    assert not root.tool_dir("binbin").exists()


def test_test_mode_needs_both_variables(root):
    env = base_env(root.path)
    del env["OSINT_OS_TEST_MODE"]
    r = run(INSTALL_TOOL, ["--verify"], env)
    assert r.returncode == 2 and "test mode needs both" in r.stderr
    env = base_env(root.path)
    env["OSINT_OS_TEST_ROOT"] = "relative/dir"
    r = run(INSTALL_TOOL, ["--verify"], env)
    assert r.returncode == 2 and "must be absolute" in r.stderr
