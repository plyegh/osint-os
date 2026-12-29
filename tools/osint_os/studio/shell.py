#!/usr/bin/python3
"""OSINT Studio desktop shell (role ⑫). Runs under the *system* python3 (Debian python3-gi +
gir1.2-webkit2-4.1) via /usr/local/bin/osint-studio. Stdlib + gi only — never imports
osint_os, so it can be executed directly from the installed package directory.

Flow (see SECURITY.md):
1. random 256-bit token → inherited pipe fd → backend ``osint_os.studio.server`` (venv python)
2. backend prints its port → shell asks ``POST /api/session/bootstrap`` (Bearer token) for a
   one-time code → WebView loads ``/auth#<code>`` → page exchanges it for an HttpOnly,
   SameSite=Strict cookie. The long-lived token never reaches the page, the URL or disk.
3. Ephemeral WebKit context (nothing persisted), sandboxed web process, no plugins/WebGL/
   media/devtools, navigation only to the backend origin, external links → native GTK
   confirmation → xdg-open (Firefox), downloads → save dialog, backend killed on exit.
"""
from __future__ import annotations

import contextlib
import http.client
import json
import os
import re
import secrets
import select
import signal
import subprocess  # nosec B404 - fixed argv lists only, no shell
import sys
import time
import urllib.parse
from pathlib import Path

APP_ID = "org.osintos.Studio"
TITLE = "OSINT Studio"
PAPER = "#0B0F14"      # the dark ground of the page and of the pane
VENV_PYTHON = "/opt/osint-os/venv/bin/python"
ICON = "/usr/share/osint-os/branding/icon-studio.svg"
NET_MODE = Path("/run/osint-os/net-mode")     # written by osint-net: direct | tor | tor-strict
XDG_OPEN = "/usr/lib/osint-os/open-url"   # validates http(s), execs firefox-esr (AppArmor osint-firefox)
PORT_TIMEOUT = 30.0
MAX_URL = 8192
_ENV_KEEP = ("HOME", "USER", "LOGNAME", "LANG", "LANGUAGE", "LC_ALL", "LC_CTYPE", "PATH", "DISPLAY",
             "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
             "XDG_CACHE_HOME", "DBUS_SESSION_BUS_ADDRESS", "OSINT_CASES_DIR", "TZ")
_CTRL = re.compile(r"[\x00-\x20\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]")
_SAFE_NAME = re.compile(r"[^\w.-]")        # letters of every script; never control or direction characters
_PLACE = re.compile(r"#/[A-Za-z0-9._~%/?&=:@+,!*'()-]*")      # what encodeURIComponent leaves, and separators
_DOWNLOAD = re.compile(r"/api/cases/[^/]{1,64}/(?:evidence|reports|exports)/[^/]{1,256}")
CLOSE_WAIT = 2          # seconds for the page to answer whether it may be closed
CRASH_LIMIT, CRASH_WINDOW = 3, 120.0
_CASE_PATH = re.compile(r"^/api/cases/([a-z0-9][a-z0-9._-]{0,63})/(?!exports/)")


# The AI pane: the unmodified Claude Code or Codex beside the case, as user osint-ai (ai/launch). The page can
# only name one of them and a case; it never gets a way to type into the pane or to read it.
ASSISTANTS = {"claude": "Claude Code", "codex": "Codex"}
OSINT = "/usr/local/bin/osint"
_CASE_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_PANE_ENV = ("HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "XDG_RUNTIME_DIR")
PANE_WIDTH = 500
START_TIME = 300                  # seconds in which a failure counts as "could not be started"
LINK_ROWS = 20                    # an address over more lines than this is not followed
_LINK = r"https?://[^\s<>\"'`(){}|\\\\^\[\]]+[^\s<>\"'`(){}|\\\\^\[\].,;:!?]"


def debug_enabled() -> bool:
    return os.environ.get("OSINT_STUDIO_DEBUG") == "1"


# --------------------------------------------------------------------------- pure helpers
def make_token() -> str:
    return secrets.token_hex(32)          # 256 bit


def backend_env() -> dict[str, str]:
    env = {k: os.environ[k] for k in _ENV_KEEP if k in os.environ}
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def backend_python() -> str:
    override = os.environ.get("OSINT_STUDIO_PYTHON")
    if override and debug_enabled():      # dev only; never honoured in normal use
        return override
    return VENV_PYTHON


def _pdeathsig() -> None:                 # runs in the child before exec
    with contextlib.suppress(Exception):
        import ctypes
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        libc.prctl(1, signal.SIGTERM)     # PR_SET_PDEATHSIG: backend dies with the shell


def spawn_backend(token: str, python: str | None = None) -> tuple[subprocess.Popen[bytes], int]:
    """Start the backend with the token on an inherited pipe; return (process, port)."""
    r, w = os.pipe()
    try:
        proc = subprocess.Popen(  # nosec B603 - fixed argv, no shell
            [python or backend_python(), "-I", "-m", "osint_os.studio.server", "--port", "0",
             "--token-fd", str(r)],
            pass_fds=(r,), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, env=backend_env(),
            close_fds=True, preexec_fn=_pdeathsig)
    finally:
        os.close(r)
    try:
        os.write(w, (token + "\n").encode("ascii"))
    finally:
        os.close(w)
    try:
        port = read_port(proc, PORT_TIMEOUT)
    except Exception:
        stop_backend(proc)
        raise
    return proc, port


def read_port(proc: subprocess.Popen[bytes], timeout: float) -> int:
    if proc.stdout is None:
        raise RuntimeError("backend stdout not captured")
    deadline = time.monotonic() + timeout
    buf = b""
    while b"\n" not in buf:
        left = deadline - time.monotonic()
        if left <= 0 or proc.poll() is not None:
            raise RuntimeError("backend did not start")
        ready, _, _ = select.select([proc.stdout], [], [], left)
        if ready:
            chunk = os.read(proc.stdout.fileno(), 64)
            if not chunk:
                raise RuntimeError("backend exited")
            buf += chunk
            if len(buf) > 64:
                raise RuntimeError("unexpected backend output")
    line = buf.split(b"\n", 1)[0].strip()
    if not line.isdigit() or not 0 < int(line) < 65536:
        raise RuntimeError("backend printed an invalid port")
    return int(line)


def stop_backend(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(3)


def bootstrap_code(port: int, token: str) -> str:
    """One-time code for /auth#<code>. Plain http.client: never goes through a proxy."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request("POST", "/api/session/bootstrap", body=b"",
                     headers={"Authorization": f"Bearer {token}", "Host": f"127.0.0.1:{port}",
                              "Content-Length": "0"})
        resp = conn.getresponse()
        data = resp.read(4096)
        if resp.status != 200:
            raise RuntimeError(f"bootstrap failed: HTTP {resp.status}")
        code = json.loads(data)["code"]
    finally:
        conn.close()
    if not isinstance(code, str) or not re.fullmatch(r"[A-Za-z0-9_-]{16,200}", code):
        raise RuntimeError("bad bootstrap code")
    return code


def assistant_request(message: str) -> tuple[str, str] | None:
    """(program, case) of a message of the page, ("", "") to close the pane, None for anything else."""
    if len(message) > 1024:
        return None
    try:
        got = json.loads(message)
    except ValueError:
        return None
    if got == {"close": True}:
        return "", ""
    if not isinstance(got, dict) or set(got) != {"open", "case"}:
        return None
    name, case = got["open"], got["case"]
    if name not in tuple(ASSISTANTS) or not isinstance(case, str) or not _CASE_NAME.fullmatch(case):
        return None
    return name, case


def pane_end(status: int, seconds: float) -> str:
    """Key of PANE_TEXT for a program that ended by itself. A start may include password and download."""
    return "ended" if status == 0 else "nostart" if seconds < START_TIME else "error"


def assistant_argv(name: str, case: str, environ: dict[str, str]) -> list[str]:
    """Fixed program, own environment: no display, no session bus, nothing else of this process."""
    env = [f"{k}={environ[k]}" for k in _PANE_ENV if k in environ]
    return ["/usr/bin/env", "-i", *env, "PATH=/usr/local/bin:/usr/bin:/bin", "TERM=xterm-256color",
            "COLORTERM=truecolor", OSINT, "ai", name, "--case", case]


def origin_of(port: int) -> str:
    return f"http://127.0.0.1:{port}"


def nav_decision(uri: str, origin: str) -> str:
    """'allow' (backend origin), 'external' (http/https elsewhere → confirm + Firefox), 'deny'."""
    if not uri or len(uri) > MAX_URL:
        return "deny"
    if uri == "about:blank":
        return "allow"
    try:
        u = urllib.parse.urlsplit(uri)
    except ValueError:
        return "deny"
    if u.scheme == "http" and f"{u.scheme}://{u.netloc}" == origin and not u.username:
        return "allow"
    if external_ok(uri):
        return "external"
    return "deny"


def is_download(uri: str, origin: str) -> bool:
    """A file of a case. Asked for as a download at once, so that the page is not taken for being left."""
    return uri.startswith(f"{origin}/") and len(uri) <= MAX_URL \
        and _DOWNLOAD.fullmatch(urllib.parse.urlsplit(uri).path) is not None


def link_at(lines: list[str], row: int, col: int, columns: int) -> str:
    """The address at this place of the terminal, or "". Programs break a long address at the edge themselves,
    so a line that reaches the edge goes on in the next one; a cut sign-in address would not work."""
    if not 0 <= row < len(lines) or not 0 <= col < len(lines[row]):
        return ""

    def goes_on(i: int) -> bool:
        return (0 <= i < len(lines) - 1 and len(lines[i]) >= columns
                and not lines[i][-1:].isspace() and bool(lines[i + 1][:1].strip()))

    first = last = row
    while goes_on(first - 1):
        first -= 1
    while goes_on(last):
        last += 1
    at = sum(len(x) for x in lines[first:row]) + col
    for m in re.finditer(_LINK, "".join(lines[first:last + 1])):
        if m.start() <= at < m.end():
            return m.group()
    return ""


def external_ok(uri: str) -> bool:
    if not uri or len(uri) > MAX_URL or _CTRL.search(uri):
        return False
    try:
        u = urllib.parse.urlsplit(uri)
    except ValueError:
        return False
    if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password:
        return False
    host = u.hostname
    # never hand loopback/backend URLs to the browser (would leak nothing, but makes no sense)
    return host not in ("127.0.0.1", "localhost", "::1")


def kept_place(uri: str, origin: str) -> str:
    """The part after ``#`` of a page of Studio itself ("" = none), opened again after a crash.
    The address comes from the page, so nothing else of it is ever used, and /auth#<code> is no place."""
    if not uri or len(uri) > MAX_URL or not uri.startswith(f"{origin}/#"):
        return ""
    place = uri[len(origin) + 1:]
    return place if _PLACE.fullmatch(place) else ""


def after_crash(earlier: list[float], now: float) -> tuple[list[float], bool]:
    """(times to remember, load the page again?): the third crash within CRASH_WINDOW seconds ends it."""
    times = [t for t in earlier if now - t < CRASH_WINDOW] + [now]
    return times, len(times) < CRASH_LIMIT


def display_url(uri: str, lang: str = "en") -> str:
    """Text for the native confirmation: visible escapes + punycode host."""
    text = LINK_TEXT[lang]
    u = urllib.parse.urlsplit(uri)
    host = u.hostname or ""
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError:
        ascii_host = host
    shown = _CTRL.sub(lambda m: f"⟨U+{ord(m.group()):04X}⟩", uri)
    extra = f"\n{text['punycode']}: {ascii_host}" if ascii_host != host else ""
    return f"{shown}\n\n{text['host']}: {host}{extra}"


def net_mode(path: Path | None = None) -> str:
    """The connection now; "unknown" when it cannot be read."""
    try:
        with open(path or NET_MODE, encoding="ascii") as fh:
            mode = fh.read(40).strip()
    except (OSError, ValueError):
        return "unknown"
    return mode if mode in ("direct", "tor", "tor-strict") else "unknown"


def link_question(uri: str, lang: str, mode: str) -> tuple[str, str]:
    """(title, text) of the question before a page is opened: Firefox never uses the Tor of Studio."""
    text = LINK_TEXT[lang]
    title, about = {"tor-strict": ("blocked", "how"), "tor": ("title", "tor")}.get(mode, ("title", "ip"))
    return text[title], f"{display_url(uri, lang)}\n\n{text[about]}"


def safe_filename(name: str, fallback: str = "download.bin") -> str:
    base = os.path.basename(str(name or "")).strip().lstrip(".")
    base = _SAFE_NAME.sub("_", base)[:120]
    return base or fallback


def download_dir(uri: str, home: Path | None = None) -> Path:
    """~/cases/<case>/exports for case downloads (if it exists), else ~/Downloads, else ~.
    A file that already is in ``exports`` goes elsewhere: there it would be its own copy."""
    home = home or Path.home()
    cases = Path(os.environ.get("OSINT_CASES_DIR") or home / "cases")
    m = _CASE_PATH.match(urllib.parse.urlsplit(uri).path)
    if m:
        d = cases / m.group(1) / "exports"
        if d.is_dir() and not d.is_symlink():
            return d
    d = home / "Downloads"
    return d if d.is_dir() else home


def dialog_size(area_width: int, area_height: int) -> tuple[int, int]:
    """File dialog size that always fits the work area of the monitor (panel excluded)."""
    return max(320, min(900, area_width - 80)), max(240, min(560, area_height - 120))


def open_dialog(multiple: bool, lang: str) -> tuple[str, str, str, tuple[str, ...]]:
    """(title, button, filter name, extensions). Studio has two pickers: "add files" takes several
    files, "import case" one archive."""
    text = DIALOG_TEXT[lang]
    if multiple:
        return text["open"], text["add"], text["known"], KNOWN_FILES
    return text["import"], text["import_ok"], text["archive"], ("zst",)


def open_folder(last: str | None, home: Path | None = None) -> str:
    """Folder the "add file" dialog starts in: the last one of this session, else ~/Downloads."""
    if last and os.path.isdir(last):
        return last
    home = home or Path.home()
    d = home / "Downloads"
    return str(d if d.is_dir() else home)


DIALOG_TEXT = {
    "en": {"open": "Add files", "add": "Add", "save": "Save copy", "save_ok": "Save", "cancel": "Cancel",
           "known": "Pictures and documents", "all": "All files", "import": "Import case",
           "import_ok": "Import", "archive": "Whole case (.tar.zst)"},
    "ko": {"open": "파일 추가", "add": "추가", "save": "사본 저장", "save_ok": "저장", "cancel": "취소",
           "known": "사진과 문서", "all": "모든 파일", "import": "케이스 가져오기",
           "import_ok": "가져오기", "archive": "케이스 전체 (.tar.zst)"},
}
CRASH_TEXT = {
    "en": {"again": "The page stopped and was opened again where you were. Text you had not sent is lost.",
           "stop": "The page stopped three times in a short while. Your cases are safe.",
           "retry": "Try again"},
    "ko": {"again": "화면이 멈춰서 보던 곳을 다시 열었어요. 보내지 않은 글은 사라졌어요.",
           "stop": "화면이 짧은 시간에 세 번 멈췄어요. 케이스는 그대로 있어요.", "retry": "다시 시도"},
}
CLOSE_TEXT = {
    "en": {"title": "Close Studio?", "text": "Text you typed has not been saved and will be lost.",
           "stay": "Go back", "close": "Close without saving"},
    "ko": {"title": "Studio를 닫을까요?", "text": "아직 저장하지 않은 글이 있어요. 닫으면 사라져요.",
           "stay": "돌아가기", "close": "저장하지 않고 닫기"},
}
LINK_TEXT = {
    "en": {"title": "Open in Firefox?", "open": "Open in Firefox", "cancel": "Cancel", "close": "Close",
           "host": "Host", "punycode": "Punycode host",
           "ip": "The site can see your real IP address.",
           "tor": "Firefox does not use Tor. If you open it, the site can see your real IP address.",
           "blocked": "Firefox cannot open pages with this connection",
           "how": "The connection is \"Tor only\": everything that does not go through Tor is blocked, "
                  "Firefox too. You can change it in the settings, under Connection."},
    "ko": {"title": "Firefox에서 열까요?", "open": "Firefox에서 열기", "cancel": "취소", "close": "닫기",
           "host": "호스트", "punycode": "퓨니코드 호스트",
           "ip": "사이트가 내 실제 IP 주소를 볼 수 있어요.",
           "tor": "Firefox는 Tor를 쓰지 않아요. 열면 사이트가 내 실제 IP 주소를 볼 수 있어요.",
           "blocked": "이 연결 방식에서는 Firefox로 페이지를 열 수 없어요",
           "how": "지금은 ‘Tor 전용’이라 Tor가 아닌 연결은 Firefox까지 모두 막아요. "
                  "설정의 연결 방식에서 바꿀 수 있어요."},
}
PANE_TEXT = {
    "en": {"head": "{name} · case {case}", "close": "Close", "ended": "{name} has ended.",
           "again": "Start again", "failed": "{name} could not be started: {why}",
           "nostart": "{name} could not be started. The reason is below.",
           "error": "{name} has stopped with an error. The reason is below."},
    "ko": {"head": "{name} · 케이스 {case}", "close": "닫기", "ended": "{name}가 끝났어요.",
           "again": "다시 시작", "failed": "{name}를 시작하지 못했어요: {why}",
           "nostart": "{name}를 시작하지 못했어요. 이유는 아래에 나와 있어요.",
           "error": "{name}가 오류로 멈췄어요. 이유는 아래에 나와 있어요."},
}
BACKEND_TEXT = {
    "en": {"close": "Close", "start": "Studio could not start: {why}",
           "stopped": "A part of Studio stopped. Your cases are safe. Please start OSINT Studio again."},
    "ko": {"close": "닫기", "start": "Studio를 시작하지 못했어요: {why}",
           "stopped": "Studio의 일부가 멈췄어요. 케이스는 그대로 있어요. OSINT Studio를 다시 시작해 주세요."},
}
KNOWN_FILES = ("jpg", "jpeg", "png", "gif", "webp", "tif", "tiff", "bmp", "heic", "heif", "avif", "pdf",
               "txt", "mbox", "csv", "tsv", "md", "json", "xml", "log", "srt", "vtt", "ics", "eml", "html",
               "htm", "doc", "docx", "odt", "hwp", "hwpx", "xls", "xlsx")


def ui_language() -> str:
    """Language chosen in Studio (its own settings file), else the desktop locale."""
    root = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    try:
        with open(root / "osint-os" / "studio.json", "rb") as fh:
            lang = json.loads(fh.read(256_000)).get("lang")
    except (OSError, ValueError, AttributeError):
        lang = (os.environ.get("LC_ALL") or os.environ.get("LANG") or "")[:2]
    return lang if lang in DIALOG_TEXT else "en"


# --------------------------------------------------------------------------- GTK / WebKit
def software_rendering_env(environ: dict[str, str]) -> dict[str, str]:
    """WebKit settings for VMs without a usable GPU (the normal case for OSINT OS).

    With WebKit's GPU paths (DMA-BUF renderer, accelerated compositing) the window stayed blank
    in the QEMU live test: Mesa's llvmpipe crashed (GTK4 dialogs segfaulted the same way). The
    Studio UI is light (2D canvas), so it always renders in software unless the user opts in
    with OSINT_STUDIO_GPU=1. Values the user set explicitly are kept.
    """
    if environ.get("OSINT_STUDIO_GPU") == "1":
        return {}
    wanted = {"WEBKIT_DISABLE_COMPOSITING_MODE": "1", "WEBKIT_DISABLE_DMABUF_RENDERER": "1"}
    return {k: v for k, v in wanted.items() if k not in environ}


def jit_env(environ: dict[str, str]) -> dict[str, str]:
    """Less machine code made from the page: JavaScriptCore without its last optimising compiler (FTL) and
    without WebAssembly (and so without its compilers BBQ and OMG); Studio uses no WebAssembly.

    ``JSC_useJIT=0`` switches all of them off. Studio works then, but two to three times slower (numbers in
    SECURITY.md), so that is left to the user: values the user set are kept."""
    return {k: "0" for k in ("JSC_useFTLJIT", "JSC_useWasm") if k not in environ}


def run_gui(argv: list[str]) -> int:  # pragma: no cover - needs a display + WebKitGTK
    # must be set before WebKit is loaded: the web/network processes inherit it
    os.environ.update(software_rendering_env(dict(os.environ)) | jit_env(dict(os.environ)))
    import gi

    gi.require_version("Gdk", "3.0")
    gi.require_version("Gtk", "3.0")
    gi.require_version("WebKit2", "4.1")
    from gi.repository import Gdk, Gio, GLib, Gtk, WebKit2
    try:                                               # an updated system may not have it yet
        gi.require_version("Vte", "2.91")
        from gi.repository import Vte
        Vte.get_major_version()                        # the library itself, not only its description
    except (ImportError, ValueError, GLib.Error, AttributeError):
        Vte = None

    debug = debug_enabled()
    state: dict[str, object] = {}

    def set_props(obj: object, **props: object) -> None:
        for k, v in props.items():
            name = k.replace("_", "-")
            if obj.find_property(name) is not None:   # type: ignore[attr-defined]
                obj.set_property(name, v)              # type: ignore[attr-defined]

    def confirm(parent: Gtk.Window, title: str, text: str, ok: str, cancel: str) -> bool:
        dlg = Gtk.MessageDialog(transient_for=parent, modal=True, message_type=Gtk.MessageType.WARNING,
                                buttons=Gtk.ButtonsType.NONE, text=title)
        dlg.format_secondary_text(text)                # plain text, no markup
        dlg.add_button(cancel, Gtk.ResponseType.CANCEL)
        dlg.add_button(ok, Gtk.ResponseType.ACCEPT)
        dlg.set_default_response(Gtk.ResponseType.CANCEL)
        res = dlg.run()
        dlg.destroy()
        return res == Gtk.ResponseType.ACCEPT

    def fatal(parent: Gtk.Window | None, text: str) -> None:
        tell(parent, TITLE, text, BACKEND_TEXT[ui_language()]["close"], Gtk.MessageType.ERROR)

    def tell(parent: Gtk.Window | None, title: str, text: str, close: str,
             kind: Gtk.MessageType = Gtk.MessageType.INFO) -> None:
        dlg = Gtk.MessageDialog(transient_for=parent, modal=True, message_type=kind,
                                buttons=Gtk.ButtonsType.NONE, text=title)
        dlg.format_secondary_text(text)                # plain text, no markup
        dlg.add_button(close, Gtk.ResponseType.CLOSE)
        dlg.run()
        dlg.destroy()

    def open_external(win: Gtk.Window, uri: str) -> None:
        if not external_ok(uri):
            return
        lang, mode = ui_language(), net_mode()
        words = LINK_TEXT[lang]
        title, text = link_question(uri, lang, mode)
        if mode == "tor-strict":
            tell(win, title, text, words["close"])
        elif confirm(win, title, text, words["open"], words["cancel"]):
            with contextlib.suppress(OSError):
                subprocess.Popen([XDG_OPEN, uri], stdin=subprocess.DEVNULL,  # nosec B603
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 start_new_session=True)

    def on_activate(app: Gtk.Application) -> None:
        if "win" in state:
            state["win"].present()                     # type: ignore[attr-defined]
            return
        token = make_token()
        try:
            proc, port = spawn_backend(token)
            code = bootstrap_code(port, token)
        except Exception as e:  # noqa: BLE001
            fatal(None, BACKEND_TEXT[ui_language()]["start"].format(why=e))
            app.quit()
            return
        state["proc"] = proc
        origin = origin_of(port)

        ctx = WebKit2.WebContext.new_ephemeral()
        with contextlib.suppress(Exception):
            ctx.set_sandbox_enabled(True)              # bubblewrap sandbox for the web process
        ctx.set_cache_model(WebKit2.CacheModel.DOCUMENT_VIEWER)
        with contextlib.suppress(Exception):
            ctx.set_spell_checking_enabled(False)
        wdm = ctx.get_website_data_manager()
        with contextlib.suppress(Exception):
            wdm.set_network_proxy_settings(WebKit2.NetworkProxyMode.NO_PROXY, None)
        with contextlib.suppress(Exception):
            wdm.set_itp_enabled(True)

        view = WebKit2.WebView(web_context=ctx)
        set_props(view.get_settings(),
                  enable_javascript=True, javascript_can_open_windows_automatically=False,
                  javascript_can_access_clipboard=False, enable_plugins=False, enable_java=False,
                  enable_webgl=False, enable_webaudio=False, enable_media_stream=False,
                  enable_mediasource=False, enable_encrypted_media=False, enable_media_capabilities=False,
                  enable_webrtc=False, enable_developer_extras=debug,
                  enable_write_console_messages_to_stdout=debug, allow_file_access_from_file_urls=False,
                  allow_universal_access_from_file_urls=False, allow_top_navigation_to_data_urls=False,
                  allow_modal_dialogs=False, enable_html5_local_storage=False, enable_html5_database=False,
                  enable_offline_web_application_cache=False, enable_page_cache=False,
                  enable_dns_prefetching=False, enable_hyperlink_auditing=False,
                  enable_back_forward_navigation_gestures=False, enable_fullscreen=False,
                  enable_xss_auditor=True, auto_load_images=True, media_playback_requires_user_gesture=True,
                  user_agent=f"OSINT-Studio/1 (WebKitGTK) {view.get_settings().get_user_agent()}")

        dark = Gdk.RGBA()
        dark.parse(PAPER)
        view.set_background_color(dark)                # not white until the page has loaded

        win = Gtk.ApplicationWindow(application=app, title=TITLE)
        display = Gdk.Display.get_default()
        area = (display.get_primary_monitor() or display.get_monitor(0)).get_workarea()
        width, height = min(1280, area.width), min(800, area.height - 32)      # 32: title bar
        win.set_default_size(width, height)
        win.set_size_request(min(1024, width), min(640, height))
        with contextlib.suppress(GLib.Error):
            win.set_icon_from_file(ICON)
        bar, bar_text = Gtk.InfoBar(no_show_all=True), Gtk.Label(wrap=True, xalign=0, visible=True)
        bar.get_content_area().add(bar_text)
        retry = bar.add_button("", Gtk.ResponseType.ACCEPT)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        box.pack_start(bar, False, False, 0)
        split = Gtk.Paned(orientation=Gtk.Orientation.HORIZONTAL, wide_handle=True)
        split.pack1(view, True, False)
        box.pack_start(split, True, True, 0)
        win.add(box)
        state["win"] = win

        pdt = WebKit2.PolicyDecisionType
        link_open = False

        def ask_link(uri: str) -> None:
            """One question at a time, after the signal handler: the dialog runs its own main loop."""
            nonlocal link_open

            def ask() -> bool:
                nonlocal link_open
                try:
                    open_external(win, uri)
                finally:
                    link_open = False
                return False
            if not link_open:
                link_open = True
                GLib.idle_add(ask)

        def on_create(_v: WebKit2.WebView, action: WebKit2.NavigationAction) -> None:
            """``window.open`` of the page, which ``decide-policy`` never sees. No web view is ever made."""
            uri = action.get_request().get_uri()
            if action.is_user_gesture() and nav_decision(uri, origin) == "external":
                ask_link(uri)

        def decide(_v: WebKit2.WebView, decision: WebKit2.PolicyDecision, kind: object) -> bool:
            if kind in (pdt.NAVIGATION_ACTION, pdt.NEW_WINDOW_ACTION):
                uri = decision.get_navigation_action().get_request().get_uri()
                verdict = nav_decision(uri, origin)
                if verdict == "allow" and kind == pdt.NAVIGATION_ACTION and is_download(uri, origin):
                    decision.download()
                    return True
                if verdict == "allow" and kind == pdt.NAVIGATION_ACTION:
                    decision.use()
                    return True
                decision.ignore()
                if verdict == "external":
                    ask_link(uri)
                return True
            if kind == pdt.RESPONSE:
                resp = decision.get_response()
                uri = resp.get_uri()
                if nav_decision(uri, origin) != "allow":
                    decision.ignore()
                    return True
                headers = resp.get_http_headers()
                cd = (headers.get_one("Content-Disposition") or "") if headers else ""
                if cd.lower().startswith("attachment") or not decision.is_mime_type_supported():
                    decision.download()
                else:
                    decision.use()
                return True
            return False

        def on_download(_ctx: WebKit2.WebContext, download: WebKit2.Download) -> None:
            uri = download.get_request().get_uri()
            if nav_decision(uri, origin) != "allow":
                download.cancel()
                return
            download.set_allow_overwrite(False)

            def decide_destination(dl: WebKit2.Download, suggested: str) -> bool:
                text = DIALOG_TEXT[ui_language()]
                chooser = file_dialog(text["save"], Gtk.FileChooserAction.SAVE, text["save_ok"],
                                      text["cancel"])
                chooser.set_do_overwrite_confirmation(True)
                chooser.set_current_folder(str(download_dir(uri)))
                chooser.set_current_name(safe_filename(suggested))
                if chooser.run() == Gtk.ResponseType.ACCEPT:
                    dl.set_destination(chooser.get_uri())
                else:
                    dl.cancel()
                chooser.destroy()
                return True

            download.connect("decide-destination", decide_destination)

        def deny_permission(_v: WebKit2.WebView, request: WebKit2.PermissionRequest) -> bool:
            request.deny()
            return True

        def file_dialog(title: str, action: Gtk.FileChooserAction, ok: str,
                        cancel: str) -> Gtk.FileChooserDialog:
            """WebKit's and GTK's own default is taller than a 1280x800 screen (ux.md B4)."""
            dlg = Gtk.FileChooserDialog(title=title, transient_for=win, modal=True, action=action)
            dlg.add_button(cancel, Gtk.ResponseType.CANCEL)
            dlg.add_button(ok, Gtk.ResponseType.ACCEPT)
            dlg.set_default_response(Gtk.ResponseType.ACCEPT)
            dlg.set_position(Gtk.WindowPosition.CENTER_ON_PARENT)
            display = Gdk.Display.get_default()
            monitor = display.get_monitor_at_window(win.get_window())
            area = monitor.get_workarea()
            width, height = dialog_size(area.width, area.height)
            dlg.set_default_size(width, height)
            # GTK restores the size of an earlier, larger dialog when it is shown: insist
            dlg.connect("map", lambda d: d.resize(width, height))
            return dlg

        def choose_files(_v: WebKit2.WebView, request: WebKit2.FileChooserRequest) -> bool:
            text = DIALOG_TEXT[ui_language()]
            multiple = request.get_select_multiple()
            title, ok, shown, extensions = open_dialog(multiple, ui_language())
            dlg = file_dialog(title, Gtk.FileChooserAction.OPEN, ok, text["cancel"])
            dlg.set_select_multiple(multiple)
            dlg.set_current_folder(open_folder(state.get("folder")))   # type: ignore[arg-type]
            known, every = Gtk.FileFilter(), Gtk.FileFilter()
            known.set_name(shown)
            for ext in extensions:
                known.add_pattern(f"*.{ext}")
                known.add_pattern(f"*.{ext.upper()}")
            every.set_name(text["all"])
            every.add_pattern("*")
            dlg.add_filter(known)
            dlg.add_filter(every)
            files = dlg.get_filenames() if dlg.run() == Gtk.ResponseType.ACCEPT else []
            state["folder"] = dlg.get_current_folder() or state.get("folder")
            dlg.destroy()
            if files:
                request.select_files(files)
            else:
                request.cancel()
            return True

        crashes: list[float] = []
        place = ""                                     # in memory only

        def on_uri(*_: object) -> None:
            nonlocal place
            place = kept_place(view.get_uri() or "", origin) or place

        def on_crash(_v: WebKit2.WebView, _reason: object) -> None:
            nonlocal crashes
            crashes, again = after_crash(crashes, time.monotonic())
            text = CRASH_TEXT[ui_language()]
            bar.set_message_type(Gtk.MessageType.INFO if again else Gtk.MessageType.ERROR)
            bar_text.set_text(text["again" if again else "stop"])
            retry.set_label(text["retry"])
            retry.set_visible(not again)
            bar.set_show_close_button(again)
            bar.show()
            if again:
                view.load_uri(f"{origin}/{place}")     # cookie survives in the ephemeral session
            else:
                retry.grab_focus()

        def on_bar(_b: Gtk.InfoBar, response: object) -> None:
            nonlocal place
            bar.hide()
            if response == Gtk.ResponseType.ACCEPT:    # the place itself may be what stops the page
                crashes.clear()
                place = ""
                view.load_uri(f"{origin}/")

        # ---- the AI pane: a terminal with the program itself, nothing between it and the investigator
        pane: dict[str, object] = {}

        def tell_page() -> None:
            now = json.dumps({"open": pane.get("name", ""), "case": pane.get("case", "")})
            with contextlib.suppress(Exception):
                view.evaluate_javascript(
                    f"window.dispatchEvent(new CustomEvent('osint-assistant', {{detail: {now}}}))",
                    -1, None, None, None, None)

        def close_pane() -> None:
            widget = pane.get("widget")
            pane.clear()
            if widget is not None:
                widget.destroy()                       # type: ignore[attr-defined]  # hangs up: it ends
                view.grab_focus()
            tell_page()

        def open_pane(name: str, case: str) -> None:
            if (pane.get("name"), pane.get("case")) == (name, case):
                pane["term"].grab_focus()              # type: ignore[attr-defined]
                return
            close_pane()
            text, title = PANE_TEXT[ui_language()], ASSISTANTS[name]
            term = Vte.Terminal(allow_hyperlink=False, audible_bell=False, scrollback_lines=5000,
                                scroll_on_output=False, scroll_on_keystroke=True)
            term.set_mouse_autohide(True)
            ink, paper = Gdk.RGBA(), Gdk.RGBA()
            ink.parse("#E6EDF3")
            paper.parse(PAPER)
            term.set_colors(ink, paper, None)
            # an address in the text (sign-in first of all): the same question as for a link of the page
            links = term.match_add_regex(Vte.Regex.new_for_match(_LINK, -1, 0x400), 0)     # PCRE2_MULTILINE
            term.match_set_cursor_name(links, "pointer")

            def on_click(_t: object, event: Gdk.EventButton) -> bool:
                if event.button != 1 or event.type != Gdk.EventType.BUTTON_PRESS or event.state & (
                        Gdk.ModifierType.SHIFT_MASK | Gdk.ModifierType.CONTROL_MASK):
                    return False
                top = int(term.get_vadjustment().get_value())
                row = top + int(event.y // term.get_char_height())
                first = max(top, row - LINK_ROWS)
                got = term.get_text_range_format(Vte.Format.TEXT, first, 0, row + LINK_ROWS,
                                                 term.get_column_count())
                uri = link_at(((got[0] if got else "") or "").split("\n"), row - first,
                              int(event.x // term.get_char_width()), term.get_column_count())
                if uri:
                    open_external(win, uri)
                return bool(uri)

            term.connect("button-press-event", on_click)

            def on_key(_t: object, event: Gdk.EventKey) -> bool:
                both = Gdk.ModifierType.CONTROL_MASK | Gdk.ModifierType.SHIFT_MASK
                if event.state & both != both:
                    return False
                key = Gdk.keyval_to_lower(event.keyval)
                if key == Gdk.KEY_c and term.get_has_selection():
                    term.copy_clipboard_format(Vte.Format.TEXT)
                elif key == Gdk.KEY_v:
                    term.paste_clipboard()
                else:
                    return False
                return True

            term.connect("key-press-event", on_key)
            head = Gtk.Box(spacing=8, margin_start=10, margin_end=4, margin_top=2, margin_bottom=2)
            label = Gtk.Label(label=text["head"].format(name=title, case=case), xalign=0,
                              ellipsize=3, single_line_mode=True)
            shut = Gtk.Button.new_from_icon_name("window-close-symbolic", Gtk.IconSize.MENU)
            shut.set_relief(Gtk.ReliefStyle.NONE)
            shut.set_tooltip_text(text["close"])
            shut.connect("clicked", lambda *_: close_pane())
            head.pack_start(label, True, True, 0)
            head.pack_end(shut, False, False, 0)
            over, over_text = Gtk.InfoBar(no_show_all=True), Gtk.Label(wrap=True, xalign=0, visible=True)
            over.get_content_area().add(over_text)
            over.add_button(text["again"], Gtk.ResponseType.ACCEPT)
            scroll = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER)
            scroll.add(term)
            body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
            for part, fill in ((head, False), (over, False), (scroll, True)):
                body.pack_start(part, fill, fill, 0)

            began = 0.0

            def ended(key: str, why: str = "") -> None:
                over_text.set_text(text[key].format(name=title, why=why))
                over.show()

            def start() -> None:
                nonlocal began
                began = time.monotonic()
                over.hide()
                term.spawn_async(Vte.PtyFlags.DEFAULT, os.path.expanduser("~"),
                                 assistant_argv(name, case, dict(os.environ)), [], GLib.SpawnFlags.DEFAULT,
                                 None, None, -1, None,
                                 lambda _t, _pid, err, *_: ended("failed", err.message) if err else None)
                term.grab_focus()

            over.connect("response", lambda *_: (term.reset(True, True), start()))
            term.connect("child-exited", lambda _t, status: ended(pane_end(status, time.monotonic() - began)))
            pane.update(name=name, case=case, term=term, widget=body)
            split.pack2(body, False, False)
            body.set_size_request(320, -1)
            body.show_all()
            split.set_position(split.get_allocated_width() - PANE_WIDTH)
            start()
            tell_page()

        def on_message(_m: object, result: WebKit2.JavascriptResult) -> None:
            got = assistant_request(result.get_js_value().to_json(0) or "")
            if got == ("", ""):
                close_pane()
            elif got:
                open_pane(*got)

        if Vte is not None:                            # without it the page shows the command instead
            manager = view.get_user_content_manager()
            manager.connect("script-message-received::assistant", on_message)
            manager.register_script_message_handler("assistant")

        bar.connect("response", on_bar)
        view.connect("notify::uri", on_uri)

        view.connect("decide-policy", decide)
        view.connect("permission-request", deny_permission)
        view.connect("run-file-chooser", choose_files)
        view.connect("create", on_create)
        view.connect("authenticate", lambda _v, req: (req.cancel(), True)[1])
        view.connect("web-process-terminated", on_crash)
        if not debug:
            view.connect("context-menu", lambda *_: True)
        ctx.connect("download-started", on_download)

        # closing: the page is asked first, it knows whether something typed is not saved (contract D7)
        asking = 0

        def on_close(*_: object) -> bool:
            nonlocal asking
            if asking:
                return True
            asking = GLib.timeout_add_seconds(CLOSE_WAIT, close_now)     # the page may hang
            view.try_close()
            return True

        def close_now(*_: object) -> bool:
            win.destroy()
            return False

        def on_script_dialog(_v: WebKit2.WebView, dialog: WebKit2.ScriptDialog) -> bool:
            nonlocal asking
            if dialog.get_dialog_type() != WebKit2.ScriptDialogType.BEFORE_UNLOAD_CONFIRM:
                return False
            if asking:
                GLib.source_remove(asking)
                asking = 0
            text = CLOSE_TEXT[ui_language()]
            dialog.confirm_set_confirmed(
                confirm(win, text["title"], text["text"], text["close"], text["stay"]))
            return True

        win.connect("delete-event", on_close)
        view.connect("close", close_now)
        view.connect("script-dialog", on_script_dialog)

        def watch_backend() -> bool:
            if proc.poll() is not None:
                fatal(win, BACKEND_TEXT[ui_language()]["stopped"])
                app.quit()
                return False
            return True

        GLib.timeout_add_seconds(2, watch_backend)
        win.connect("destroy", lambda *_: app.quit())
        view.load_uri(f"{origin}/auth#{code}")
        del token, code
        win.show_all()

    app = Gtk.Application(application_id=APP_ID, flags=Gio.ApplicationFlags.FLAGS_NONE)
    app.connect("activate", on_activate)
    for sig in (signal.SIGINT, signal.SIGTERM):
        GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, sig, lambda *_: (app.quit(), False)[1])
    try:
        return app.run(argv[:1])
    finally:
        proc = state.get("proc")
        if proc is not None:
            stop_backend(proc)                         # type: ignore[arg-type]


def main() -> int:  # pragma: no cover
    os.umask(0o077)
    return run_gui(sys.argv)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
