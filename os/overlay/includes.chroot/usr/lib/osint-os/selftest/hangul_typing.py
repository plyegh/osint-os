"""Type "gk" through the running fcitx5 and print the text it produces (the Hangul syllable U+D558).

Read from stdin by checks.d/85-desktop.sh with the system Python, as the desktop user, in verification
boots only: it takes the input focus for a moment. Talks D-Bus to fcitx5 like the GTK module does."""
import sys

from gi.repository import Gio, GLib

BUS = "org.fcitx.Fcitx5"
bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)


def call(path, iface, method, args=None):
    return bus.call_sync(BUS, path, iface, method, args, None, Gio.DBusCallFlags.NONE, 5000, None)


CTL = ("/controller", "org.fcitx.Fcitx.Controller1")
IC = "org.fcitx.Fcitx.InputContext1"
seen = []


def on_signal(_bus, _sender, _path, _iface, name, args):
    value = args.unpack()
    if name == "CommitString":
        seen.append(value[0])
    elif name == "UpdateFormattedPreedit":
        seen.append("".join(part for part, _format in value[0]))


def settle(ms=700):
    loop = GLib.MainLoop()
    GLib.timeout_add(ms, loop.quit)
    loop.run()


before = call(*CTL, "CurrentInputMethod").unpack()[0]
path = call("/org/freedesktop/portal/inputmethod", "org.fcitx.Fcitx.InputMethod1", "CreateInputContext",
            GLib.Variant("(a(ss))", ([("program", "osint-selftest")],))).unpack()[0]
bus.signal_subscribe(BUS, IC, None, path, None, Gio.DBusSignalFlags.NONE, on_signal)
call(path, IC, "SetCapability", GLib.Variant("(t)", (1 << 1 | 1 << 4,)))   # client shows (formatted) preedit
call(path, IC, "FocusIn")
try:
    call(*CTL, "SetCurrentIM", GLib.Variant("(s)", ("hangul",)))
    settle()
    for keysym, keycode in ((0x67, 42), (0x6B, 45)):   # g, k (X key codes)
        for release in (False, True):
            call(path, IC, "ProcessKeyEvent", GLib.Variant("(uuubu)", (keysym, keycode, 0, release, 0)))
    settle()
finally:
    if before:
        call(*CTL, "SetCurrentIM", GLib.Variant("(s)", (before,)))
    call(path, IC, "FocusOut")
    call(path, IC, "DestroyIC")
print("typed", "ok" if any("\ud558" in s for s in seen) else f"wrong: {seen!a}")
sys.exit(0)
