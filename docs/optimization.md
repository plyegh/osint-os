# Size and performance (2026-12-20)

Measured on rc9 (ISO 2,123 MB: squashfs 1,482 MiB xz, installer pool 189 MiB, kernels and
initrds the rest; 1,571 packages, 4,241 MiB installed).

## Where the weight is

OSINT OS's own code is about 3 MiB (`osint_os` package); its Python venv is 90 MiB and the
largest bundled tool (maigret) 233 MiB. The rest is the Kali desktop. Largest items:

| Package(s) | Installed | Needed? | Action |
|---|---|---|---|
| locales-all | 231 MiB | only en_US / ko_KR are offered | removed; the two locales are generated |
| mesa-vulkan-drivers | 132 MiB | no GPU in a VM | removed (GL keeps working via mesa-libgallium) |
| libllvm21 + libclang1-21 + PySide6 | ~200 MiB | only for torbrowser-launcher | removed with it (security review L4) |
| yelp + WebKitGTK 6.0 + JavaScriptCore 6.0 | ~160 MiB | help browser only; Studio uses WebKit 4.1 | removed |
| gstreamer1.0-plugins-bad + onnxruntime + dnnl | ~60 MiB | ML video filters | removed |
| kali-undercover | 22 MiB | Windows look-alike theme | removed |
| networkx (Python) | 19 MiB | not imported anywhere | dependency dropped |
| firefox-esr, fonts-noto-cjk/core, amass, git | — | browser, Korean text, OSINT tools | kept |

The trim lives in `os/overlay/hooks/0905-osint-packages.hook.chroot` and fails the build if
apt would remove anything beyond the listed packages.

## Compression

The live filesystem is now `zstd -19` with 1 MiB blocks instead of `xz` with 128 KiB blocks.
On rc9's `/usr/lib/x86_64-linux-gnu` (1.2 GiB): xz 353 MiB, zstd-19/1M 354 MiB, xz+BCJ/1M
311 MiB. zstd keeps the size and decompresses several times faster, which is what weak
machines notice (live boot, first start of Firefox/Studio). The installed system is not
compressed, so this only affects the live session and the copy during installation.

## Runtime

* `osint` CLI: heavy network modules load only when a command needs them
  (`import osint_os.cli` 170 ms -> 45 ms; `osint --version` 66 ms).
* `osint-lan-prefixes.timer`: every 5 min instead of every 30 s (the NetworkManager
  dispatcher already reacts to link changes).
* `osint-secwatch.timer`: installed systems only, so a live session keeps its RAM free.
* Login session: blueman (Bluetooth applet, ~70 MiB RSS; Bluetooth is blacklisted) and xiccd
  are no longer started. Firefox uses at most 4 content processes by default (was 8).
* Measured (rc10, TCG, 4 GiB guest): RAM in use after login ~870 MiB with the first-boot
  wizard open; boot to self-test 241 s -> 186 s and to the desktop 428 s -> 309 s vs rc9.

## Programming language

Rewriting the engine in Ruby, Go or Rust was considered and rejected:

* The engine is ~3 MiB of the image; the Python interpreter is required by Kali itself (apt
  tools, NetworkManager helpers, many OSINT tools), so a rewrite would not remove Python.
* The wrapped tools (maigret, theHarvester, ...) are Python; they would still run as Python.
* Start-up cost came from eager imports, which is fixed (see above), not from the language.
* A rewrite would discard 500+ tested security checks (SSRF guard, sandbox, policy gateway).
  Ruby would add a second large runtime to the image.

If a hot path ever needs it, a small Rust or Go helper can be added for that path only.
