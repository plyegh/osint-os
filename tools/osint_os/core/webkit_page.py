"""Runs inside the sandbox of ``webrender.py`` with the system's python3: opens a page in WebKitGTK and prints
``{"url", "status", "html", "cut", "error"}``. Stdlib and gi only; never imports osint_os.

    python3 -I webkit_page.py <url> <product for the user agent> <max characters>

There is no network here but the unix socket /work/net.sock, and no display: broadwayd (GTK's own, from
libgtk-3-bin) stands in for one. Both of its sockets are inside the sandbox.
"""
from __future__ import annotations

import json
import os
import socket
import subprocess  # nosec B404 - one fixed argv
import sys
import threading
import time

SOCK = "/work/net.sock"
RUNTIME = "/tmp/run"            # nosec B108 - private tmpfs of the sandbox
QUIET, SETTLE = 1.0, 8.0        # done after this long without a new request, at the latest after SETTLE
LAST = 40.0                     # then the page as it is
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


def result(html: str, url: str, status: int, error: str, limit: int) -> dict[str, object]:
    return {"url": url, "status": status, "html": html[:limit], "cut": len(html) > limit, "error": error}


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


def open_page(url: str, product: str, limit: int) -> dict[str, object]:  # pragma: no cover - needs WebKitGTK
    os.environ.update(ENV)          # before WebKit is loaded: its processes inherit it
    display, port = start_display(), forward()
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
            settings.set_property(name, False)
    settings.set_user_agent(f"{settings.get_user_agent()} {product}")       # says who we are, like the engine
    window = Gtk.Window(type=Gtk.WindowType.POPUP)
    window.set_default_size(1280, 1600)
    view.set_size_request(1280, 1600)
    window.add(view)
    window.show_all()

    seen = {"finished": None, "last": time.monotonic(), "error": "", "html": "", "url": "", "status": 0,
            "asked": False}
    begin = time.monotonic()

    def got_html(v: object, res: object) -> None:
        try:
            seen["url"], seen["html"] = json.loads(v.evaluate_javascript_finish(res).to_string())
        except (GLib.Error, ValueError, TypeError) as e:
            seen["error"] = seen["error"] or str(getattr(e, "message", e))
        Gtk.main_quit()

    def tick() -> bool:
        now = time.monotonic()
        if not seen["asked"] and (settled(now, seen["finished"], seen["last"]) or now - begin > LAST):
            seen["asked"] = True
            view.evaluate_javascript("JSON.stringify([location.href, document.documentElement.outerHTML])",
                                     -1, "osint", None, None, got_html)
            GLib.timeout_add_seconds(5, Gtk.main_quit)      # a page whose script never ends
        return True

    def changed(_v: object, event: object) -> None:
        if event == WebKit2.LoadEvent.FINISHED:
            seen["finished"] = time.monotonic()
        elif event == WebKit2.LoadEvent.STARTED:
            seen["finished"] = None

    def failed(_v: object, _event: object, _uri: str, error: object) -> bool:
        seen["error"] = seen["error"] or str(getattr(error, "message", error))
        Gtk.main_quit()
        return True

    def decide(_v: object, decision: object, kind: object) -> bool:
        if kind == WebKit2.PolicyDecisionType.RESPONSE:
            if decision.is_main_frame_main_resource():
                seen["status"] = decision.get_response().get_status_code()
            if decision.is_mime_type_supported():
                return False
            seen["error"] = "a file, not a page"
        elif kind == WebKit2.PolicyDecisionType.NAVIGATION_ACTION:
            uri = decision.get_navigation_action().get_request().get_uri() or ""
            if uri.startswith(("http://", "https://", "about:")):
                return False
        decision.ignore()
        return True

    def requested(_v: object, _resource: object, _request: object) -> None:
        seen["last"] = time.monotonic()

    def refuse(_v: object, request: object) -> bool:
        request.deny()
        return True

    view.connect("load-changed", changed)
    view.connect("load-failed", failed)
    view.connect("load-failed-with-tls-errors",
                 lambda *_a: failed(None, None, "", "the certificate of the site was not accepted"))
    view.connect("web-process-terminated", lambda *_a: failed(None, None, "", "the page stopped WebKit"))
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
    display.kill()
    return result(str(seen["html"]), str(seen["url"]), int(seen["status"]), str(seen["error"]), limit)


def main(argv: list[str]) -> int:  # pragma: no cover - needs WebKitGTK
    url, product, limit = argv
    try:
        out = open_page(url, product, int(limit))
    except Exception as e:  # noqa: BLE001 - the caller reads the reason from the answer
        out = result("", "", 0, f"{type(e).__name__}: {e}"[:300], 0)
    sys.stdout.write(json.dumps(out))
    sys.stdout.flush()
    os._exit(0)                     # WebKit's processes end with the sandbox


if __name__ == "__main__":  # pragma: no cover
    main(sys.argv[1:])
