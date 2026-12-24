# OSINT OS — brand concept (v0.1)

Owner: ⑭ design. Name "OSINT OS" is a working name (final name TBD by the user, guideline §10);
every asset is script-generated, so a rename = edit the wordmark text in
`design/blender/wordmark_svg.py` + `splash.py` and run `design/render.sh`.

## Idea: "verifiable intelligence"

OSINT work is about **finding the one fact that connects things, and being able to prove it**.
The brand should feel calm, careful and trustworthy — a lab instrument, not a hacker poster.
No skulls, hoods, green code rain, crosshairs or dragons.

## The mark — "open lens"

```
      ╭───────╮  ●   ← accent node: the verified finding, sitting *on* the lens
    ╭─╯           ╲
   │     ●         │ ← inner nodes + edges: entities and the relations between them
   │      ╲  ╱     │
    ╲      ●      ╱  ← ring: the lens / the scope of an investigation
      ╰─────────╯
```

* **Ring (lens)** — the case scope. It is *open*: the ring breaks where the accent node sits,
  because a good finding is what lets an investigation pivot outward.
* **Graph (three nodes, closed triangle)** — corroboration: a fact is trusted when two
  independent sources point at it. The triangle is closed on purpose.
* **Accent node** — the one confident accent colour, used for "the thing that matters":
  primary action, selection, the verified fact.

Geometry (64-unit grid) lives in one place: `design/blender/common.py::MARK`, mirrored by
`branding/logo-mark.svg`. Clear space around the mark = the radius of the accent node (6.5/64
of the mark size). Minimum sizes: mark 16 px (ring + accent dot remain), full logo 120 px wide.

| Asset | File | Use |
|---|---|---|
| Mark | `branding/logo-mark.svg`, `logo-256.png`, `logo-64.png` | about dialogs, favicons, docs |
| Logo (mark + wordmark) | `branding/logo.svg` | README header, report cover, first-run |
| 3D mark | `branding/logo-render-512.png` | first-run welcome, website, release notes |
| App icon | `branding/icon-studio.svg`, `icon-studio-256.png` | `.desktop` file for OSINT Studio |
| Wallpaper | `branding/wallpaper.png` (1920×1080), `wallpaper-2560x1440.png` | XFCE desktop |
| Boot splash | `os/overlay/bootloaders/grub-pc/splash.png`, `os/overlay/includes.binary/isolinux/splash.png` | GRUB (UEFI) / ISOLINUX (BIOS) |
| Entity icons | `branding/entities/<type>.svg` | graph nodes, lists, chips (all 21 types) |
| Level icons | `branding/levels/{passive,direct,active}.svg` | level badges |

All logo/mark assets are designed for **dark backgrounds** (the whole product is dark). On a
light background use the mark with ring/nodes in `#0B0F14` and keep the accent node.

## Wordmark

"OSINT" in Inter Display SemiBold (text-primary `#E8EDF3`) + "OS" in Inter Display Light in the
accent colour, letter-spacing +4 %. Outlined to paths (no font dependency at runtime).

## Colour

| Role | Value | Notes |
|---|---|---|
| Canvas | `#0B0F14` | blue-black, never pure black (less halation, reads as "calm") |
| Surfaces | `#121821` → `#18202B` → `#1F2935` | each level ≈ +3 % lightness |
| Text | `#E8EDF3` / `#AEB9C7` / `#8D9AAB` | all ≥ 4.5:1 on every surface |
| **Accent** | `#2FD3BE` ("lens teal") | the only saturated UI colour; label on it `#03201C` (9.1:1) |
| Passive / Direct / Active | `#4CC38A` / `#E9B44C` / `#F6807A` | always with icon + word |

Full token set: `docs/design/tokens.json` (→ `tokens.css`). Rationale: teal sits between
"trust" blue and "go" green, is distinct from Kali blue, and survives all three common
colour-vision deficiencies as a light, saturated colour (it is never the only signal anyway).

## Imagery

3D renders made in Blender from code only: dark graphite ring, porcelain nodes, one emissive
teal node, soft studio light with a teal rim, and a faint depth-faded "investigation graph" in
the background. Keep it quiet: wallpapers put the object on the right third and leave the left
half empty for desktop icons; nothing bright near the top panel.

## Voice (copy)

Plain, precise, calm. Say what will happen and who will see it ("This sends one request to
example.com — the target can see it."). Never hype ("hack", "pwn", "unleash"). Korean copy uses
해요체 for guidance and 명사형 for buttons/labels (see `ux.md` §10).
