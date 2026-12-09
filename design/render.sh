#!/usr/bin/env bash
# Re-render every OSINT OS raster asset from source and optimise the PNGs.
#
#   design/render.sh            # production quality (see design/README.md for runtimes)
#   SAMPLES_SCALE=0.25 design/render.sh   # quick draft
#
# Needs (build host only, nothing here ships in the image): blender (Cycles, CPU),
# librsvg2-bin (rsvg-convert), optipng, pngquant, python3, fonts-inter.
# OSINT_RENDER_THREADS=N limits Cycles threads (default: all cores).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BR="$ROOT/os/overlay/includes.chroot/usr/share/osint-os/branding"
GRUB="$ROOT/os/overlay/bootloaders/grub-pc/splash.png"
ISO="$ROOT/os/overlay/includes.binary/isolinux/splash.png"
SCALE="${SAMPLES_SCALE:-1}"

for tool in blender rsvg-convert optipng pngquant python3; do
    command -v "$tool" >/dev/null || { echo "missing tool: $tool" >&2; exit 1; }
done

samples() { python3 -c 'import sys; print(max(8, int(int(sys.argv[1]) * float(sys.argv[2]))))' "$1" "$SCALE"; }

blend() {  # blend <script> [args...]
    local script="$1"; shift
    local t0=$SECONDS
    blender -b --factory-startup --python-exit-code 1 -P "$ROOT/design/blender/$script" -- "$@" \
        > "$ROOT/design/.render-$script.log" 2>&1 \
        || { tail -n 30 "$ROOT/design/.render-$script.log" >&2; exit 1; }
    echo "  $script: $((SECONDS - t0)) s"
}

start=$SECONDS
echo "== tokens / contrast"
python3 "$ROOT/design/build_tokens.py"
python3 "$ROOT/design/check_contrast.py" > "$ROOT/design/contrast-report.txt" \
    || { cat "$ROOT/design/contrast-report.txt"; exit 1; }
tail -n 7 "$ROOT/design/contrast-report.txt"

echo "== blender $(blender --version 2>/dev/null | head -n1 | awk '{print $2}')"
blend wordmark_svg.py
blend logo_render.py "samples=$(samples 128)"
blend splash.py "samples=$(samples 64)"
blend wallpaper.py "samples=$(samples 128)"

echo "== svg"
python3 "$ROOT/design/svg/build_svg.py"
rsvg-convert -w 256 -h 256 -o "$BR/logo-256.png" "$BR/logo-mark.svg"
rsvg-convert -w 64 -h 64 -o "$BR/logo-64.png" "$BR/logo-mark.svg"
rsvg-convert -w 256 -h 256 -o "$BR/icon-studio-256.png" "$BR/icon-studio.svg"

echo "== optimise"
# Wallpapers + logos: palette quantisation with dithering (no visible banding), then lossless.
for f in "$BR"/wallpaper*.png "$BR"/logo-*.png "$BR"/icon-studio-256.png; do
    pngquant --force --skip-if-larger --speed 1 --quality 85-100 --strip --output "$f" -- "$f" || true
    optipng -quiet -o2 -fix -strip all -- "$f"   # -fix: accept pngquant's full 256-entry tRNS
done
# Boot splashes: GRUB's PNG reader needs 8-bit RGB(A), no palette -> lossless only, keep type.
for f in "$GRUB" "$ISO"; do
    optipng -quiet -o2 -nc -nb -strip all -- "$f"
done

echo "== result"
python3 - "$BR" "$GRUB" "$ISO" <<'PY'
import pathlib, sys
from struct import unpack
total = 0
for arg in sys.argv[1:]:
    p = pathlib.Path(arg)
    files = sorted(x for x in (p.rglob("*") if p.is_dir() else [p]) if x.is_file())
    for f in files:
        b = f.read_bytes()
        dims = ""
        if b[:8] == b"\x89PNG\r\n\x1a\n":
            w, h, depth, ctype = unpack(">IIBB", b[16:26])
            dims = f"{w}x{h} {depth}-bit {['gray','?','RGB','palette','gray+a','?','RGBA'][ctype]}"
        total += len(b)
        if f.suffix == ".png":
            print(f"  {f.name:28} {len(b)/1024:8.1f} KiB  {dims}")
print(f"  total branding payload: {total/1024/1024:.2f} MiB")
PY
echo "done in $((SECONDS - start)) s"
