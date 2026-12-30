"""Shell helpers (no GTK needed) + a real backend process started exactly like the shell does."""
from __future__ import annotations

import http.client
import json
import sys
from pathlib import Path

import pytest

from osint_os.studio import shell

ORIGIN = "http://127.0.0.1:4321"


def test_token_is_256_bit_hex() -> None:
    t = shell.make_token()
    assert len(t) == 64 and int(t, 16) >= 0
    assert shell.make_token() != t


@pytest.mark.parametrize(("uri", "verdict"), [
    (f"{ORIGIN}/", "allow"),
    (f"{ORIGIN}/auth#abc", "allow"),
    (f"{ORIGIN}/api/cases/x/evidence/{'a' * 64}", "allow"),
    ("about:blank", "allow"),
    ("https://example.com/path?q=1", "external"),
    ("http://xn--e1afmkfd.com/", "external"),
    ("http://127.0.0.1:9999/", "deny"),
    ("http://localhost:4321/", "deny"),
    ("http://user@127.0.0.1:4321/", "deny"),
    ("https://user:pw@example.com/", "deny"),
    ("javascript:alert(1)", "deny"),
    ("file:///etc/passwd", "deny"),
    ("data:text/html,<script>1</script>", "deny"),
    ("ftp://example.com/", "deny"),
    ("https://example.com/\u202egpj", "deny"),
    ("https://exa mple.com/", "deny"),
    ("https://example.com/" + "a" * 9000, "deny"),
    ("", "deny"),
])
def test_navigation_policy(uri: str, verdict: str) -> None:
    assert shell.nav_decision(uri, ORIGIN) == verdict


def test_display_url_shows_punycode_and_escapes() -> None:
    text = shell.display_url("https://пример.com/x")
    assert "xn--e1afmkfd.com" in text


@pytest.mark.parametrize(("name", "expected"), [
    ("report.html", "report.html"), ("../../.bashrc", "bashrc"), ("a/b/c.bin", "c.bin"),
    ("", "download.bin"), ("..", "download.bin"), ("x y;rm -rf ~.txt", "x_y_rm_-rf__.txt"),
    ("한성 조사-1.csv.zip", "한성_조사-1.csv.zip"), ("a\u202egpj.exe", "a_gpj.exe"),
])
def test_safe_filename(name: str, expected: str) -> None:
    assert shell.safe_filename(name) == expected


def test_download_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "h"
    (home / "Downloads").mkdir(parents=True)
    monkeypatch.setenv("OSINT_CASES_DIR", str(tmp_path / "cases"))
    exports = tmp_path / "cases" / "acme" / "exports"
    exports.mkdir(parents=True)
    assert shell.download_dir(f"{ORIGIN}/api/cases/acme/evidence/{'a' * 64}", home) == exports
    assert shell.download_dir(f"{ORIGIN}/api/cases/../evil/x", home) == home / "Downloads"
    assert shell.download_dir(f"{ORIGIN}/other", home) == home / "Downloads"
    # an export already lies in that folder: saving it there again would hit the file itself
    assert shell.download_dir(f"{ORIGIN}/api/cases/acme/exports/a.csv.zip", home) == home / "Downloads"


@pytest.mark.parametrize("lang", ["en", "ko"])
def test_open_dialog_shows_archives_for_the_import(lang: str) -> None:
    many, one = shell.open_dialog(True, lang), shell.open_dialog(False, lang)
    assert "zst" not in many[3] and one[3] == ("zst",)
    assert all(a != b for a, b in zip(many, one, strict=True))


def test_backend_env_is_scrubbed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PYTHONPATH", "/tmp/evil")
    monkeypatch.setenv("LD_PRELOAD", "/tmp/evil.so")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-x")
    env = shell.backend_env()
    assert "PYTHONPATH" not in env and "LD_PRELOAD" not in env and "ANTHROPIC_API_KEY" not in env


def test_python_override_only_in_debug(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OSINT_STUDIO_PYTHON", "/tmp/evil-python")
    monkeypatch.delenv("OSINT_STUDIO_DEBUG", raising=False)
    assert shell.backend_python() == shell.VENV_PYTHON
    monkeypatch.setenv("OSINT_STUDIO_DEBUG", "1")
    assert shell.backend_python() == "/tmp/evil-python"


def _req(port: int, method: str, path: str, headers: dict[str, str] | None = None) -> tuple[int, dict, bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request(method, path, headers=headers or {})
        r = conn.getresponse()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read()
    finally:
        conn.close()


def test_real_backend_process() -> None:
    """Spawn uvicorn like the shell: token via pipe fd, port on stdout, loopback only."""
    token = shell.make_token()
    proc, port = shell.spawn_backend(token, python=sys.executable)
    try:
        st, hdrs, _ = _req(port, "GET", "/api/health")
        assert st == 401 and "content-security-policy" in hdrs and "server" not in hdrs
        st, _, body = _req(port, "GET", "/api/health", {"Authorization": f"Bearer {token}"})
        assert st == 200 and json.loads(body)["ok"] is True
        st, _, _ = _req(port, "GET", "/api/health",
                        {"Authorization": f"Bearer {token}", "Host": "evil.example"})
        assert st == 421
        code = shell.bootstrap_code(port, token)
        body = json.dumps({"code": code})
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request("POST", "/auth/exchange", body=body,
                     headers={"Origin": f"http://127.0.0.1:{port}", "Content-Type": "application/json"})
        r = conn.getresponse()
        cookie = r.getheader("set-cookie") or ""
        conn.close()
        assert r.status == 204 and "HttpOnly" in cookie and "SameSite=strict" in cookie
        sess = cookie.split(";", 1)[0]
        st, _, _ = _req(port, "GET", "/api/health", {"Cookie": sess})
        assert st == 200
        # token is not visible in the process arguments
        cmdline = Path(f"/proc/{proc.pid}/cmdline").read_bytes()
        assert token.encode() not in cmdline
        environ = Path(f"/proc/{proc.pid}/environ").read_bytes()
        assert token.encode() not in environ
    finally:
        shell.stop_backend(proc)
    assert proc.poll() is not None


def test_backend_refuses_bad_token() -> None:
    with pytest.raises(RuntimeError):
        shell.spawn_backend("tooshort", python=sys.executable)


@pytest.mark.parametrize(("uri", "place"), [
    (f"{ORIGIN}/#/investigate?case=acme&view=graph&item=person%3A%ED%95%9C",
     "#/investigate?case=acme&view=graph&item=person%3A%ED%95%9C"),
    (f"{ORIGIN}/#/settings/network", "#/settings/network"),
    (f"{ORIGIN}/", ""), (f"{ORIGIN}/auth#abc", ""), (f"{ORIGIN}/auth#/abc", ""),
    ("about:blank", ""), ("", ""),
    ("http://127.0.0.1:43210/#/cases", ""), ("https://evil.com/#/cases", ""),
    (f"{ORIGIN}@evil.com/#/cases", ""), (f"{ORIGIN}/api/cases/x#/cases", ""), (f"{ORIGIN}/#cases", ""),
    (f"{ORIGIN}/#/a b", ""), (f"{ORIGIN}/#/<script>", ""), (f"{ORIGIN}/#/a#b", ""), (f"{ORIGIN}/#/a\n", ""),
    (f"{ORIGIN}/#/\u202e", ""), (f"{ORIGIN}/#/" + "a" * 9000, ""),
])
def test_only_the_place_of_our_own_page_is_kept(uri: str, place: str) -> None:
    assert shell.kept_place(uri, ORIGIN) == place


def test_third_crash_in_two_minutes_ends_the_attempts() -> None:
    times, again = shell.after_crash([], 1000.0)
    assert (times, again) == ([1000.0], True)
    times, again = shell.after_crash(times, 1060.0)
    assert again
    assert shell.after_crash(times, 1119.9) == ([1000.0, 1060.0, 1119.9], False)
    assert shell.after_crash(times, 1120.0) == ([1060.0, 1120.0], True)        # the first is two minutes old
    assert set(shell.CRASH_TEXT["en"]) == set(shell.CRASH_TEXT["ko"])


def test_fewer_compilers_unless_the_user_says_so() -> None:
    assert shell.jit_env({}) == {"JSC_useFTLJIT": "0", "JSC_useWasm": "0"}
    assert shell.jit_env({"JSC_useFTLJIT": "1"}) == {"JSC_useWasm": "0"}


def test_the_page_needs_no_webassembly() -> None:
    scripts = list((Path(shell.__file__).parent / "static" / "assets").glob("*.js"))
    assert scripts and not [p.name for p in scripts if b"WebAssembly" in p.read_bytes()]


def test_software_rendering_by_default():
    from osint_os.studio.shell import software_rendering_env

    assert software_rendering_env({}) == {"WEBKIT_DISABLE_COMPOSITING_MODE": "1",
                                          "WEBKIT_DISABLE_DMABUF_RENDERER": "1"}
    assert software_rendering_env({"OSINT_STUDIO_GPU": "1"}) == {}
    assert software_rendering_env({"WEBKIT_DISABLE_COMPOSITING_MODE": "0"}) == {
        "WEBKIT_DISABLE_DMABUF_RENDERER": "1"}


@pytest.mark.parametrize("area", [(1920, 1040), (1280, 760), (1024, 600), (800, 480)])
def test_file_dialog_fits_the_work_area(area: tuple[int, int]) -> None:
    w, h = shell.dialog_size(*area)
    assert 0 < w < area[0] and 0 < h < area[1]


def test_file_dialog_starts_in_a_folder_that_exists(tmp_path: Path) -> None:
    (tmp_path / "Downloads").mkdir()
    assert Path(shell.open_folder(str(tmp_path / "Downloads"), tmp_path)) == tmp_path / "Downloads"
    assert Path(shell.open_folder(str(tmp_path / "gone"), tmp_path)).is_dir()
    assert Path(shell.open_folder(None, tmp_path)).is_dir()


def test_dialog_language_follows_the_studio_setting(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setenv("HOME", str(tmp_path))
    conf = shell.user_config_dir() if hasattr(shell, "user_config_dir") else tmp_path / "osint-os"
    Path(conf).mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("LANG", "en_US.UTF-8")
    (Path(conf) / "studio.json").write_text('{"lang": "ko"}')
    assert shell.ui_language() == "ko"
    (Path(conf) / "studio.json").write_text("[broken")
    assert shell.ui_language() == "en"
    assert set(shell.DIALOG_TEXT["en"]) == set(shell.DIALOG_TEXT["ko"])


def test_file_dialog_offers_what_the_modules_read() -> None:
    from osint_os.modules.media.document_text import TEXT_SUFFIXES
    from osint_os.modules.media.ocr import IMAGE_SUFFIXES
    read = {x.lstrip(".") for x in TEXT_SUFFIXES | IMAGE_SUFFIXES}
    read |= {"pdf", "eml", "hwp", "hwpx", "heic", "heif"}
    assert read - set(shell.KNOWN_FILES) <= {"pnm", "ppm", "pgm", "pbm"}


def test_a_page_opened_by_the_script_is_asked_about_too() -> None:
    """window.open reaches the "create" signal only: unhandled, a link did nothing at all."""
    src = Path(shell.__file__).read_text(encoding="utf-8")
    assert 'view.connect("create", on_create)' in src
    body = src.split("def on_create(", 1)[1].split("\n\n", 1)[0]
    assert "is_user_gesture()" in body and '== "external"' in body
    assert "return" not in body                    # no second web view


def test_an_address_that_goes_on_in_the_next_line_of_the_terminal_is_whole():
    from osint_os.studio.shell import link_at

    url = "https://claude.ai/oauth/authorize?z=abcdefghij-klmnop_qrst"
    lines = ["see:", url[:30], url[30:], "", "(https://example.org/a)."]
    for row, col in ((1, 0), (1, 29), (2, 3)):
        assert link_at(lines, row, col, 30) == url
    assert link_at(lines, 4, 5, 30) == "https://example.org/a"
    assert link_at(lines, 1, 2, 80) == url[:30]          # ends before the edge: nothing to join
    assert link_at([url[:30], " text"], 0, 2, 30) == url[:30]
    assert [link_at(lines, *at, 30) for at in ((0, 1), (3, 0), (9, 0), (2, 99), (4, 0))] == [""] * 5


def test_a_program_that_did_not_start_is_not_said_to_have_ended():
    assert shell.pane_end(0, 1) == shell.pane_end(0, 9000) == "ended"
    assert shell.pane_end(256, 5) == "nostart" and shell.pane_end(256, 9000) == "error"
    en, ko = shell.PANE_TEXT["en"], shell.PANE_TEXT["ko"]
    assert set(en) == set(ko)
    assert "below" in en["nostart"] and "아래" in ko["nostart"]      # the bar is above the text
