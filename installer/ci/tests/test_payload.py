"""What stage-payload.sh and build-update.sh put beside the wheels: guides, licence texts, changed
libraries; and the audit by Git repository (role 9). Offline."""

import hashlib
import re
import runpy
import subprocess
import sys
import zipfile
from html.parser import HTMLParser
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
HTML = runpy.run_path(str(REPO / "installer/docs-html.py"))
GIT = runpy.run_path(str(REPO / "installer/audit-git.py"))


def script(name: str, *args: object) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-I", str(REPO / "installer" / name), *map(str, args)],
        capture_output=True,
        text=True,
        check=False,
    )


# -------------------------------------------------- guides
class Tags(HTMLParser):
    def __init__(self, html: str):
        super().__init__()
        self.open, self.seen, self.links = [], set(), []
        self.feed(html)
        assert not self.open

    def handle_starttag(self, tag, attrs):
        self.seen.add(tag)
        assert not [a for a, _ in attrs if a.startswith("on") or a == "src"]
        self.links += [v for a, v in attrs if a == "href"]
        if tag != "meta":
            self.open.append(tag)

    def handle_endtag(self, tag):
        assert self.open.pop() == tag


def html(text: str, name: str = "GUIDE.md") -> str:
    page = HTML["convert"](name, text)
    Tags(page)
    return page.split("<body>\n", 1)[1].split("\n</body>")[0]


def test_the_guides_of_this_tree_can_be_converted(tmp_path):
    docs = [REPO / "docs" / name for name in HTML["PAGES"] if (REPO / "docs" / name).is_file()]
    assert docs
    for f in docs:
        page = HTML["convert"](f.name, f.read_text(encoding="utf-8"))
        assert page == HTML["convert"](f.name, f.read_text(encoding="utf-8"))
        tags = Tags(page)
        assert not tags.seen & {"script", "img", "link", "iframe", "object", "form", "base"}
        assert all(re.match(r"https://|#", x) for x in tags.links)
        assert f'<html lang="{"ko" if ".ko." in f.name else "en"}">' in page and "default-src 'none'" in page


def test_markdown_that_the_guides_use():
    assert html("# A & *b*\n\none\ntwo") == '<h1 id="a--b">A &amp; <em>b</em></h1>\n<p>one\ntwo</p>'
    assert html("1. a\n   b\n\n   ```sh\n   x <y>\n     z\n   ```\n2. **c**: `d  *e*`\n   * f\n") == (
        "<ol>\n<li>a\nb\n<pre><code>x &lt;y&gt;\n  z</code></pre></li>\n"
        "<li><strong>c</strong>: <code>d *e*</code>\n<ul>\n<li>f</li>\n</ul></li>\n</ol>"
    )
    assert html("|a|b|\n|---|:-:|\n| `x\\|y` | 2 * 3 |") == (
        "<table>\n<tr><th>a</th><th>b</th></tr>\n<tr><td><code>x|y</code></td><td>2 * 3</td></tr>\n</table>"
    )
    assert html("[설치](INSTALL.ko.md#a) [x](https://a.example) <https://a.example/?b&c>") == (
        '<p>설치 <a class="out" href="https://a.example" rel="noreferrer">x</a> '
        '<a href="https://a.example/?b&amp;c" rel="noreferrer">https://a.example/?b&amp;c</a></p>'
    )
    assert (
        html("**굵게**는 snake_case_name, \\*별\\*") == "<p><strong>굵게</strong>는 snake_case_name, *별*</p>"
    )


def test_text_never_becomes_html():
    page = html('a <script>alert(1)</script> "x" [<b>](https://a.example/"onclick=x) `<i>`')
    assert "<script" not in page and "<b>" not in page and "<i>" not in page and '"onclick' not in page


@pytest.mark.parametrize(
    "text",
    [
        "> quote",
        "a\n\n![x](y.png)",
        "<div >x</div>",
        "```\nnot closed",
        "**not closed",
        "a `b",
        "[x](javascript:a)",
        "[x](http://a.example)",
        "|a|b|\n|---|---|\n|1|",
        "a\n---",
        "[x](#nowhere)",
        "# a\n\n# a",
        "##### five",
        "[x]: https://a.example",
    ],
)
def test_unknown_markdown_stops_the_build(text):
    with pytest.raises(SystemExit):
        html(text)


def test_a_missing_guide_stops_the_build(tmp_path):
    (tmp_path / "INSTALL.md").write_text("# a\n")
    r = script("docs-html.py", tmp_path, tmp_path / "out")
    assert r.returncode and "GUIDE.ko.md" in r.stderr


# -------------------------------------------------- licences and libraries
def wheel(folder: Path, name: str, version: str, tags: str, files: dict[str, str]) -> str:
    """Returns the lock entry for this wheel."""
    folder.mkdir(exist_ok=True, parents=True)
    path = folder / f"{name}-{version}-{tags}.whl"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr(
            f"{name}-{version}.dist-info/METADATA", f"Name: {name}\nVersion: {version}\nLicense: MIT\n\n"
        )
        for file, text in files.items():
            z.writestr(file, text)
    return f"{name}=={version} \\\n    --hash=sha256:{hashlib.sha256(path.read_bytes()).hexdigest()}\n"


@pytest.fixture
def tree(tmp_path) -> Path:
    for f in (
        "LICENSE",
        "data/catalog/NOTICE.md",
        "installer/licences/third-party-data.txt",
        "tools/osint_os/modules/media/bip39/LICENSE",
    ):
        (tmp_path / "tree" / f).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "tree" / f).write_text(f)
    (tmp_path / "tree/installer/locks").mkdir()
    return tmp_path / "tree"


def test_every_wheel_brings_its_licence(tree, tmp_path):
    wheels, lock = tmp_path / "wheels", tree / "installer/locks/app.txt"
    lock.write_text(
        wheel(
            wheels,
            "one",
            "1",
            "py3-none-any",
            {
                "one-1.dist-info/licenses/LICENSE.txt": "text A\r\n",
                "one/NOTICE": "text B",
                "one/licenses.py": "code",
            },
        )
        + wheel(wheels, "two", "2", "py3-none-any", {})
    )
    r = script("licences.py", tree, wheels, tmp_path / "out", "app")
    assert r.returncode and "two-2-py3-none-any.whl has no licence text" in r.stderr
    (tree / "installer/licences/two.txt").write_text("text C\n")
    r = script("licences.py", tree, wheels, tmp_path / "out2", "app")
    assert r.returncode == 0, r.stderr
    out = {f.name: f.read_text() for f in (tmp_path / "out2").iterdir()}
    assert out.keys() == {
        "python-one.txt",
        "python-two.txt",
        "OSINT-OS-GPL-3.0-or-later.txt",
        "cipher387-catalog-NOTICE.md",
        "third-party-data.txt",
        "word-lists-bip39.txt",
    }
    assert (
        "text A\n" in out["python-one.txt"]
        and "text B" in out["python-one.txt"]
        and "code" not in out["python-one.txt"]
    )
    assert "text C" in out["python-two.txt"] and out["OSINT-OS-GPL-3.0-or-later.txt"] == "LICENSE"
    lock.write_text(lock.read_text().replace("one==1", "one==3"))
    assert "no wheel of one 3" in script("licences.py", tree, wheels, tmp_path / "out3", "app").stderr


def test_changed_libraries_are_complete_and_pinned(tmp_path):
    w, old, new = tmp_path / "w", tmp_path / "old.txt", tmp_path / "new.txt"
    same = wheel(tmp_path / "same", "same", "1", "py3-none-any", {})
    pure = wheel(w, "pure", "2", "py3-none-any", {})
    x86 = wheel(w, "fast_lib", "1", "cp314-cp314-manylinux_2_17_x86_64.manylinux2014_x86_64", {})
    arm = wheel(w, "fast_lib", "1", "cp39-abi3-manylinux_2_28_aarch64", {"x": "y"})
    old.write_text(same + "gone==1 \\\n    --hash=sha256:" + "0" * 64 + "\n" + pure.replace("==2", "==1"))
    new.write_text(same + pure + x86.rstrip("\n") + " \\\n" + arm.split("\n")[1] + "\n")
    assert script("update/libraries.py", "changed", old, new, tmp_path).returncode == 0
    req = tmp_path / "libraries.req"
    assert re.findall(r"(?m)^(\S+)==(\S+) \\$", req.read_text()) == [("pure", "2"), ("fast-lib", "1")]
    assert (tmp_path / "libraries.gone").read_text() == "gone\n"

    def check() -> str:
        return script("update/libraries.py", "check", req, w).stderr

    assert check() == ""
    arm_file = next(w.glob("*aarch64.whl"))
    data = arm_file.read_bytes()
    arm_file.write_bytes(data + b"x")
    assert "not a pinned file" in check()
    arm_file.unlink()
    assert "no wheel of fast-lib for aarch64" in check()
    # for another Python version
    for tags, fine in (
        ("cp313-cp313-manylinux_2_28_aarch64", False),
        ("cp315-abi3-manylinux_2_28_aarch64", False),
        ("cp314-cp314-musllinux_1_2_aarch64", False),
        ("cp314-cp314-manylinux_2_28_aarch64", True),
    ):
        f = w / f"fast_lib-1-{tags}.whl"
        f.write_bytes(data)
        assert (check() == "") is fine, tags
        f.unlink()


def test_nothing_changed_needs_no_wheels(tmp_path):
    lock = REPO / "installer/locks/osint-os.txt"
    (tmp_path / "w").mkdir()
    assert script("update/libraries.py", "changed", lock, lock, tmp_path).returncode == 0
    assert (tmp_path / "libraries.req").read_text() == (tmp_path / "libraries.gone").read_text() == ""
    assert script("update/libraries.py", "check", tmp_path / "libraries.req", tmp_path / "w").returncode == 0


# -------------------------------------------------- audit by Git repository
def advisory(name: str, last: str | None = None) -> dict:
    return {
        "id": name,
        "summary": "s",
        "affected": [
            {
                "ranges": [
                    {
                        "type": "GIT",
                        "events": [
                            {"introduced": "0"},
                            {"last_affected": last} if last else {"fixed": "c0ffee"},
                        ],
                    }
                ]
            }
        ],
    }


def answers(newest: str, by_version: dict[str, list[dict]]):
    def get(url: str, body: dict | None = None) -> dict:
        if body is None:
            return {
                "info": {
                    "version": newest,
                    "home_page": None,
                    "project_urls": {
                        "a": "https://github.com/Owner/Lib.git",
                        "b": "https://github.com/sponsors/x",
                        "c": "https://lib.example",
                    },
                }
            }
        assert body["package"] == {"ecosystem": "GIT", "name": "https://github.com/owner/lib"}
        return {"vulns": by_version.get(body["version"], [])}

    return get


@pytest.mark.parametrize(
    ("newest", "affected", "rc", "said"),
    [
        ("2", {"v1": [advisory("CVE-2026-1")]}, 1, "CVE-2026-1 (FIX AVAILABLE)"),
        # only "last affected": there is a fix when the newest release is not affected any more
        ("2", {"1": [advisory("CVE-2026-2", "1")]}, 1, "CVE-2026-2 (FIX AVAILABLE)"),
        (
            "2",
            {"1": [advisory("CVE-2026-2", "2")], "2": [advisory("CVE-2026-2", "2")]},
            0,
            "CVE-2026-2 (no fix yet)",
        ),
        ("1", {"1": [advisory("CVE-2026-2", "1")]}, 0, "CVE-2026-2 (no fix yet)"),
        ("2", {"1": [advisory("CVE-2026-3")]}, 0, "CVE-2026-3 (reviewed, ignored)"),
        ("2", {}, 0, "1 pins asked by Git repository\n"),
    ],
)
def test_advisories_of_a_repository(capsys, newest, affected, rc, said):
    result = GIT["ask"](("lib", "1"), answers(newest, affected))
    assert GIT["report"]([result], {("CVE-2026-3", "lib", "1")}) == rc
    assert said in capsys.readouterr().out


def test_an_error_is_not_a_clean_result(tmp_path, capsys, monkeypatch):
    def broken(*_args, **_kwargs):
        raise OSError("no network")

    monkeypatch.setattr("urllib.request.urlopen", broken)
    assert GIT["main"]([str(REPO / "installer/locks/build.txt")]) == 2
    assert "could not ask" in capsys.readouterr().err
