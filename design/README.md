# design/ — reproducible brand assets (owner ⑭)

Every raster and vector asset that ships in the image is produced from code in this
directory. There are **no opaque binaries**: no downloaded models, textures, HDRIs or stock
images; PNGs in the repo are build outputs and can be regenerated bit-for-bit-ish (Cycles
noise is seeded; tiny differences can come from a different Blender/CPU).

## Regenerate everything

```sh
sudo apt-get install -y blender librsvg2-bin optipng pngquant fonts-inter   # build host only
design/render.sh                        # ≈ 90 s on 4 CPU cores (see below)
SAMPLES_SCALE=0.25 design/render.sh     # quick draft
OSINT_RENDER_THREADS=2 design/render.sh # leave cores for a parallel ISO build
```

`render.sh` runs, in order: `build_tokens.py` (tokens.json → tokens.css) ·
`check_contrast.py` (fails on any WCAG AA miss, writes `contrast-report.txt`) · Blender
scripts · `svg/build_svg.py` (assembles logo.svg, lints all SVGs) · `rsvg-convert` exports ·
PNG optimisation · a size/dimension summary.

| Output | Script | Size / format | Render time* |
|---|---|---|---|
| `branding/logo-render-512.png` | `blender/logo_render.py` (128 spp) | 512², palette+alpha, 47 KiB | 8 s |
| `bootloaders/grub-pc/splash.png` | `blender/splash.py` (64 spp) | 1024×768 RGBA 8-bit, 341 KiB | 9 s (both) |
| `includes.binary/isolinux/splash.png` | `blender/splash.py` | 640×480 RGBA 8-bit, 141 KiB | |
| `branding/wallpaper-2560x1440.png` | `blender/wallpaper.py` (128 spp) | 2560×1440 palette, 1.5 MiB | 56 s |
| `branding/wallpaper.png` | same render, downscaled in Blender | 1920×1080 palette, 0.84 MiB | |
| `branding/logo.svg` | `svg/build_svg.py` + `blender/wordmark_svg.py` | 3.6 KB | 1 s |
| `branding/logo-256.png`, `logo-64.png`, `icon-studio-256.png` | `rsvg-convert` from the SVGs | 5 / 2 / 6 KiB | <1 s |
| hand-authored: `logo-mark.svg`, `icon-studio.svg`, `entities/*.svg` (19), `levels/*.svg` (3) | — | 0.3–0.9 KB each | — |

\* Cycles on CPU, 4 cores (Ubuntu 24.04 container, no GPU), while an ISO build ran.
Total shipped branding payload ≈ **2.9 MiB** (target < 6 MB).

Paths: `branding/` = `os/overlay/includes.chroot/usr/share/osint-os/branding/`,
bootloader splashes under `os/overlay/`.

### Notes on the pipeline
* Blender runs headless (`-b --factory-startup`), Cycles CPU. Debian/Ubuntu Blender is built
  **without OpenImageDenoise**, so denoising is off; scenes are designed to converge fast
  (emission-only backdrop and "constellation", depth fade via Camera Data instead of fog/DOF,
  glossy blur + indirect clamp, adaptive sampling), and the wallpaper is rendered once at
  2560×1440 then downsampled for 1920×1080 (less noise, consistent look).
* Splash: orthographic camera and the "Standard" view transform, so flat elements match
  token colours exactly. Layout mirrors Kali's `live-build-config` theme (title at 31 %, menu
  box 39–81 % × 14–87 %, key help at the bottom) behind an opaque dark panel; menu text
  (`#f3f3f3`/white) sits at ≈ 16:1 contrast. Kept as 8-bit RGBA (`optipng -nc -nb`): GRUB's
  PNG reader does not support palette images.
* Wallpaper/logo PNGs: `pngquant --quality 85-100` (dithered) then `optipng`. 
* The wordmark is outlined from Inter Display (SemiBold "OSINT" + Light "OS") through
  Blender's font loader → `svg/wordmark.json` → `logo.svg`, so no font is needed at runtime.
* Mark geometry is defined once in `blender/common.py::MARK` and mirrored in
  `branding/logo-mark.svg` (64-unit grid).
* `palette.py` derives the 19 entity colours (CVD-aware greedy max-min in OKLab);
  `check_contrast.py` verifies them and every text pair.
* `svg/preview_icons.py` writes `previews/icons.png` (review sheet, not shipped).

## Tool versions used

| Tool | Version (Ubuntu 24.04 build host) | Used for |
|---|---|---|
| Blender | 4.0.2 (`4.0.2+dfsg-1ubuntu8`), Cycles CPU, no OIDN | 3D renders, wordmark outlines |
| librsvg (`rsvg-convert`) | 2.58.0 (`2.58.0+dfsg-1ubuntu0.1`) | SVG → PNG |
| pngquant | 2.18.0 | lossy palette compression |
| OptiPNG | 0.7.8 | lossless recompression |
| Python | 3.13 (host) + 3.12 (Ubuntu Blender uses system libpython3.12) | generators/checkers (stdlib only; Pillow only for `previews/`) |
| Inter | 4.0 (`fonts-inter 4.0+ds-1`), SIL OFL 1.1 | wordmark outlines, splash text |

**Security note (for ⑩, `docs/security/deps.lock.md`)** — none of these tools ship in the
image; they run on the design/build host on our own in-repo inputs only. OSV lists many open
Ubuntu CVEs for the `blender` source package (bundled OpenJPEG, crafted .blend/image file
parsing, e.g. CVE-2022-0544/0545/0546, CVE-2023-39327..39329, CVE-2024-56826/56827). Our
scripts never open external files (factory startup, procedural scenes, system fonts only), so
exposure is low; still run `render.sh` in a disposable container/VM. OSV shows no open
Ubuntu advisories for optipng 0.7.8, pngquant 2.18.0 or librsvg 2.58.0 (checked 2026-12-09).

## Licences
* **Assets** (everything under `branding/`, the splashes, `docs/design/*`, `previews/`):
  **CC BY-SA 4.0** — © OSINT OS contributors. CC BY-SA 4.0 is one-way compatible with GPLv3,
  so assets can be combined into GPL-3.0 works. See `branding/LICENSE`.
* **Scripts** in `design/`: GPL-3.0-or-later (the repository licence).
* The wordmark contains outlines derived from **Inter** (© The Inter Project Authors,
  SIL Open Font License 1.1). The OFL permits using the font in artwork/logos; the outlines
  are not distributed as a font.

## Hand-offs
See the final section of `docs/design/README.md` ("For other roles").
