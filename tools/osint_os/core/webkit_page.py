"""Runs inside the sandbox of ``webrender.py`` with the system's python3: opens a page in WebKitGTK and prints
one ``frame``. Stdlib, gi and cairo only; never imports osint_os.

    python3 -I webkit_page.py <url> <product for the user agent> <max bytes> <seconds> <scroll> <picture: 0|1>

After ``seconds`` it prints what it has by then, also while WebKit or cairo is still at work.

``scroll``: go to the end of the page so many times, for lists that load more; adds ``scrolled`` and ``end``
(it did not grow any more). ``picture``: load the images of the page too and add a PNG of its top, or
``picture_error``. Without it no image is loaded.

There is no network here but the unix socket /work/net.sock, and no display: broadwayd (GTK's own, from
libgtk-3-bin) stands in for one. Both of its sockets are inside the sandbox.
"""
from __future__ import annotations

import io
import json
import os
import socket
import struct
import subprocess  # nosec B404 - one fixed argv
import sys
import threading
import time

SOCK = "/work/net.sock"
RUNTIME = "/tmp/run"            # nosec B108 - private tmpfs of the sandbox
QUIET, SETTLE = 1.0, 8.0        # done after this long without a new request, at the latest after SETTLE
LAST = 40.0                     # then the page as it is
STEP = 5.0                      # longest wait after one step
ANSWER = 6.0                    # a page whose script never ends does not answer
STOPPED = "the page stopped WebKit"
SHORT = {"url": 4000, "error": 300, "picture_error": 200}       # characters: the line stays below 64 KB
WIDTH, HEIGHT, TALLEST = 1280, 1600, 4000       # of the window; of the picture
ENV = {"XDG_RUNTIME_DIR": RUNTIME, "GDK_BACKEND": "broadway", "BROADWAY_DISPLAY": ":5", "NO_AT_BRIDGE": "1",
       "GSETTINGS_BACKEND": "memory", "GIO_USE_VFS": "local", "GTK_USE_PORTAL": "0",
       "WEBKIT_DISABLE_COMPOSITING_MODE": "1", "WEBKIT_DISABLE_DMABUF_RENDERER": "1",
       "LIBGL_ALWAYS_SOFTWARE": "1",
       # less machine code made from the page, as in OSINT Studio
       "JSC_useFTLJIT": "0", "JSC_useWasm": "0"}
# Not in it: localStorage. Many pages stop without it; it is in memory and ends with the sandbox.
OFF = ("enable-plugins", "enable-java", "enable-webgl", "enable-webaudio", "enable-media",
       "enable-media-stream", "enable-mediasource", "enable-encrypted-media", "enable-media-capabilities",
       "enable-webrtc", "enable-developer-extras", "enable-write-console-messages-to-stdout",
       "allow-file-access-from-file-urls", "allow-universal-access-from-file-urls",
       "allow-top-navigation-to-data-urls", "allow-modal-dialogs",
       "enable-html5-database", "enable-offline-web-application-cache",
       "enable-page-cache", "enable-dns-prefetching", "enable-fullscreen",
       "javascript-can-open-windows-automatically", "javascript-can-access-clipboard", "auto-load-images")


def settled(now: float, finished: float | None, last_request: float) -> bool:
    return finished is not None and (now - max(finished, last_request) >= QUIET or now - finished >= SETTLE)


def step_over(now: float, since: float, last_request: float, pending: int) -> bool:
    """Is what a step (scrolling) started done?"""
    return now - since >= STEP or pending <= 0 and now - max(since, last_request) >= QUIET


def steps(scroll: int, picture: bool) -> list[str | int]:
    """What follows when the page is loaded: "end", "html", "picture" or a position to scroll to.
    The HTML comes first, so that there is something to print if the rest goes wrong, and again after
    scrolling.
    A picture is taken from the top, after a look further down: many images load only when they come near."""
    down = ["end"] * scroll + ["html"] if scroll else []
    return ["html", *down, *([HEIGHT, TALLEST - HEIGHT, 0, "picture"] if picture else [])]


def last_steps(seconds: float) -> tuple[float, float, float]:
    """After how many seconds the page is taken as it is, no more scrolling and no look further down begins,
    so that text and picture are there before ``seconds``."""
    return min(LAST, seconds - ANSWER), seconds - 4 * STEP, seconds - 2 * STEP - 4


def next_step(todo: list[str | int], elapsed: float, grows: bool, seconds: float) -> str | int | None:
    """Takes it out of ``todo``, together with what there is no time for or no use in."""
    _, last_scroll, last_picture = last_steps(seconds)
    while todo:
        step = todo.pop(0)
        if step == "end" and (not grows or elapsed > last_scroll) or \
                isinstance(step, int) and step and elapsed > last_picture:
            continue
        return step
    return None


# In a script world of its own: the page cannot change these functions. BOX is what scrolls: the page
# itself, or in many programs of one page the largest box in it.
BOX = """const root = document.scrollingElement || document.documentElement; let box = root;
if (root.scrollHeight <= innerHeight + 50) { let most = 200000, n = 0;
  for (const e of document.querySelectorAll('main,section,div,ul,ol')) { if (++n > 5000) break;
    const size = e.clientWidth * e.clientHeight;
    if (size > most && e.scrollHeight > e.clientHeight + 50
        && /auto|scroll/.test(getComputedStyle(e).overflowY)) { most = size; box = e; } } }"""
TO_END = f"(() => {{ {BOX} const h = box.scrollHeight; box.scrollTop = h; return JSON.stringify([h]); }})()"
READ = f"""(() => {{ {BOX}
  return JSON.stringify([location.href, document.documentElement.outerHTML, box.scrollHeight]); }})()"""
# The picture is drawn from the whole document, so the document must not be much larger than the picture.
CUT = f"""(() => {{ const set = (e, more) => {{ if (e) for (const [k, v] of Object.entries(more))
    e.style.setProperty(k, v, 'important'); }};
  const d = document.documentElement, most = {{overflow: 'hidden', 'max-width': '{WIDTH}px'}};
  if (d.scrollHeight > {TALLEST} || d.scrollWidth > {WIDTH}) {{
    set(d, most); set(document.body, {{...most, 'max-height': '{TALLEST}px', position: 'relative'}}); }}
  return JSON.stringify([d.scrollWidth, d.scrollHeight]); }})()"""


def frame(known: dict[str, object], limit: int) -> bytes:
    """The answer: a line of JSON with everything short (at most 64 KB), then the HTML in UTF-8 and the
    picture, each after its length in four bytes. The other side is ``webrender._frame``."""
    known = dict(known)
    page = str(known.pop("html", "")).encode("utf-8", "replace")
    png = known.pop("picture", b"")
    png = png if isinstance(png, bytes) else b""
    url = str(known.get("url", ""))
    if len(url) > SHORT["url"]:
        known |= {"url": "", "error": "the address of the page is too long"}
    line = {k: v[:SHORT.get(k, 300)] if isinstance(v, str) else v for k, v in known.items()}
    line |= {"cut": len(page) > limit}
    page = page[:limit]
    return b"".join([json.dumps(line).encode("ascii"), b"\n", struct.pack(">I", len(page)), page,
                     struct.pack(">I", len(png)), png])


def _pass_on(a: socket.socket, b: socket.socket) -> None:
    try:
        while data := a.recv(65536):
            b.sendall(data)
    except OSError:
        pass
    for s, how in ((a, socket.SHUT_RD), (b, socket.SHUT_WR)):
        try:
            s.shutdown(how)
        except OSError:
            pass


def _join(client: socket.socket, path: str) -> None:
    with client, socket.socket(socket.AF_UNIX) as out:
        try:
            out.connect(path)
        except OSError:
            return
        back = threading.Thread(target=_pass_on, args=(out, client), daemon=True)
        back.start()
        _pass_on(client, out)
        back.join()


def forward(path: str = SOCK) -> int:
    """Port of the proxy on the loopback of this sandbox: every connection goes to the unix socket."""
    server = socket.create_server(("127.0.0.1", 0), backlog=64)

    def accept() -> None:
        while True:
            try:
                client, _ = server.accept()
            except OSError:
                return
            threading.Thread(target=_join, args=(client, path), daemon=True).start()
    threading.Thread(target=accept, daemon=True).start()
    return int(server.getsockname()[1])


def start_display() -> subprocess.Popen[bytes]:
    os.makedirs(RUNTIME, 0o700, exist_ok=True)
    proc = subprocess.Popen(["/usr/bin/broadwayd", "-a", "127.0.0.1", ":5"],  # nosec B603
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):            # its socket for GTK is an abstract one: ask at the one for browsers
        try:
            socket.create_connection(("127.0.0.1", 8085), 1).close()
            return proc
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("no display")


def to_png(surface: object) -> bytes:  # pragma: no cover - needs cairo
    """The top of what WebKit drew, on white, never larger than ``WIDTH`` x ``TALLEST``."""
    import cairo
    size = min(surface.get_width(), WIDTH), min(surface.get_height(), TALLEST)
    if min(size) < 1:
        raise ValueError("an empty picture")
    out = cairo.ImageSurface(cairo.Format.RGB24, *size)
    pen = cairo.Context(out)
    pen.set_source_rgb(1, 1, 1)
    pen.paint()
    pen.set_source_surface(surface, 0, 0)
    pen.paint()
    out.flush()
    file = io.BytesIO()
    out.write_to_png(file)
    return file.getvalue()


def open_page(url: str, product: str, seconds: float, scroll: int, picture: bool,
              known: dict[str, object]) -> None:  # pragma: no cover - needs WebKitGTK
    """Fills ``known`` as it goes: it is printed as it is when the time is over."""
    begin = time.monotonic()
    os.environ.update(ENV)          # before WebKit is loaded: its processes inherit it
    start_display()
    port = forward()
    import gi
    gi.require_version("Gtk", "3.0")
    gi.require_version("WebKit2", "4.1")
    from gi.repository import GLib, Gtk, WebKit2

    if not Gtk.init_check(None)[0]:
        raise RuntimeError("no display")
    Gtk.Settings.get_default().set_property("gtk-xft-dpi", 96 * 1024)       # unset, WebKit scales by -1/96
    ctx = WebKit2.WebContext.new_ephemeral()        # nothing is kept
    ctx.set_cache_model(WebKit2.CacheModel.DOCUMENT_VIEWER)
    ctx.get_cookie_manager().set_accept_policy(WebKit2.CookieAcceptPolicy.NEVER)
    data = ctx.get_website_data_manager()
    data.set_network_proxy_settings(WebKit2.NetworkProxyMode.CUSTOM,
                                    WebKit2.NetworkProxySettings.new(f"http://127.0.0.1:{port}", None))
    data.set_tls_errors_policy(WebKit2.TLSErrorsPolicy.FAIL)
    view = WebKit2.WebView(web_context=ctx)
    settings = view.get_settings()
    for name in OFF:
        if settings.find_property(name) is not None:
            settings.set_property(name, picture and name == "auto-load-images")
    settings.set_user_agent(f"{settings.get_user_agent()} {product}")       # says who we are, like the engine
    window = Gtk.Window(type=Gtk.WindowType.POPUP)
    window.set_default_size(WIDTH, HEIGHT)
    view.set_size_request(WIDTH, HEIGHT)
    window.add(view)
    window.show_all()

    seen = {"finished": None, "last": time.monotonic(), "pending": 0, "since": None, "busy": 0.0,
            "height": -1, "grows": True}
    known |= {"scrolled": 0, "end": False} if scroll else {}
    todo = steps(scroll, picture)
    last, _, _ = last_steps(seconds)

    def wrong(what: object) -> None:
        known["error"] = known["error"] or str(getattr(what, "message", what))

    def run(script: str, then: object) -> None:
        def got(v: object, res: object) -> None:
            seen["busy"] = 0.0
            seen["since"] = time.monotonic()
            try:
                then(json.loads(v.evaluate_javascript_finish(res).to_string()))
            except (GLib.Error, ValueError, TypeError) as e:
                wrong(e)
                if then is read:
                    Gtk.main_quit()
        seen["busy"] = time.monotonic()
        view.evaluate_javascript(script, -1, "osint", None, None, got)

    def at_end(got: list[int]) -> None:
        seen["grows"], seen["height"] = got[0] > seen["height"], got[0]
        known["scrolled"] += 1

    def read(got: list[object]) -> None:
        known.update(url=got[0], html=got[1])
        if scroll:
            known["end"] = not seen["grows"] or got[2] <= seen["height"]
        if not todo:
            Gtk.main_quit()

    def draw(got: list[int]) -> None:
        def drawn(v: object, res: object) -> None:
            try:
                known["picture"] = to_png(v.get_snapshot_finish(res))
            except Exception as e:  # noqa: BLE001 - the text of the page is there all the same
                known["picture_error"] = f"{type(e).__name__}: {getattr(e, 'message', e)}"
            Gtk.main_quit()
        seen["busy"] = time.monotonic()
        fits = got[0] <= 2 * WIDTH and got[1] <= 2 * TALLEST        # else what the window shows
        region = WebKit2.SnapshotRegion.FULL_DOCUMENT if fits else WebKit2.SnapshotRegion.VISIBLE
        view.get_snapshot(region, WebKit2.SnapshotOptions.NONE, None, drawn)

    def tick() -> bool:
        now = time.monotonic()
        if seen["busy"]:
            if now - seen["busy"] > ANSWER:
                known.setdefault("picture_error", "the page stopped answering")
                Gtk.main_quit()
            return True
        ready = settled(now, seen["finished"], seen["last"]) or now - begin > last if seen["since"] is None \
            else step_over(now, seen["since"], seen["last"], seen["pending"])
        if ready and (step := next_step(todo, now - begin, seen["grows"], seconds)) is not None:
            if step == "html":
                run(READ, read)
            elif step == "picture":
                run(CUT, draw)
            elif step == "end":
                run(TO_END, at_end)
            else:
                run(f"(() => {{ {BOX} box.scrollTop = {int(step)}; return '[]'; }})()", lambda _got: None)
        return True

    def changed(_v: object, event: object) -> None:
        if event == WebKit2.LoadEvent.FINISHED:
            seen["finished"] = time.monotonic()
        elif event == WebKit2.LoadEvent.STARTED:
            seen["finished"] = None

    def failed(_v: object, _event: object, _uri: str, error: object) -> bool:
        wrong(error)
        Gtk.main_quit()
        return True

    def decide(_v: object, decision: object, kind: object) -> bool:
        if kind == WebKit2.PolicyDecisionType.RESPONSE:
            if decision.is_main_frame_main_resource():
                known["status"] = decision.get_response().get_status_code()
            if decision.is_mime_type_supported():
                return False
            known["error"] = "a file, not a page"
        elif kind == WebKit2.PolicyDecisionType.NAVIGATION_ACTION:
            uri = decision.get_navigation_action().get_request().get_uri() or ""
            if uri.startswith(("http://", "https://", "about:")):
                return False
        decision.ignore()
        return True

    def requested(_v: object, resource: object, _request: object) -> None:
        def done(*_a: object) -> None:
            seen["pending"] -= 1
            seen["last"] = time.monotonic()
        seen["last"] = time.monotonic()
        seen["pending"] += 1
        resource.connect("finished", done)          # comes after "failed", too

    def refuse(_v: object, request: object) -> bool:
        request.deny()
        return True

    view.connect("load-changed", changed)
    view.connect("load-failed", failed)
    view.connect("load-failed-with-tls-errors",
                 lambda *_a: failed(None, None, "", "the certificate of the site was not accepted"))
    view.connect("web-process-terminated", lambda *_a: failed(None, None, "", STOPPED))
    view.connect("resource-load-started", requested)
    view.connect("decide-policy", decide)
    view.connect("permission-request", refuse)
    view.connect("authenticate", lambda _v, request: request.cancel() or True)
    view.connect("script-dialog", lambda *_a: True)
    view.connect("run-file-chooser", lambda _v, request: request.cancel() or True)
    view.connect("create", lambda *_a: None)
    ctx.connect("download-started", lambda _c, download: download.cancel())
    view.load_uri(url)
    GLib.timeout_add(250, tick)
    Gtk.main()


def main(argv: list[str]) -> None:
    url, product, limit, seconds, scroll, picture = argv
    known: dict[str, object] = {"url": "", "status": 0, "html": "", "error": ""}
    once = threading.Lock()

    def answer() -> None:
        with once:                      # never given back: the process ends in here
            with open(1, "wb", closefd=False) as out:
                out.write(frame(known, int(limit)))
            os._exit(0)                 # broadwayd and WebKit's processes end with the sandbox
    watch = threading.Timer(float(seconds), answer)         # GLib's own timers wait for what WebKit does
    watch.daemon = True
    watch.start()
    try:
        open_page(url, product, float(seconds), int(scroll), picture == "1", known)
    except Exception as e:  # noqa: BLE001 - the caller reads the reason from the answer
        known["error"] = known["error"] or f"{type(e).__name__}: {e}"
    answer()


if __name__ == "__main__":  # pragma: no cover
    main(sys.argv[1:])
