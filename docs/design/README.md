# Design system — OSINT OS (v0.1)

Owner: ⑭ design. Everything here is the **source of truth for look & feel**; the GUI (⑫),
OS look (③) and boot menu (②) consume it.

| Document | What |
|---|---|
| [`brand.md`](brand.md) | brand idea, mark, colour, imagery, voice |
| [`ux.md`](ux.md) | IA, layout grid, flows, components, states, approval cards, shortcuts, a11y, KO/EN copy |
| [`wireframes/`](wireframes/) | ASCII wireframes 01–08 referenced from `ux.md` |
| [`tokens.json`](tokens.json) | design tokens (source) |
| [`tokens.css`](tokens.css) | **generated** CSS custom properties — `import "…/docs/design/tokens.css"` in `gui/` (copy at build time) |
| `../../design/` | scripts that generate tokens.css, check contrast and render every raster asset ([`design/README.md`](../../design/README.md)) |

## Using the tokens (⑫)

```css
@import "tokens.css";                 /* :root custom properties + reduced-motion + :focus-visible */
body   { background: var(--color-bg-canvas); color: var(--color-text-primary);
         font: var(--font-weight-regular) var(--font-size-base)/var(--font-line-base) var(--font-family-ui);
         font-feature-settings: var(--font-feature-ui); }
.card  { background: var(--color-bg-surface-2); border: 1px solid var(--color-border-default);
         border-radius: var(--radius-lg); box-shadow: var(--elevation-2); }
.badge-passive { color: var(--color-level-passive); background: var(--color-level-passive-subtle); }
```
Cytoscape cannot read CSS variables: read them once with
`getComputedStyle(document.documentElement).getPropertyValue("--color-entity-domain")` or import
`tokens.json` at build time. Never hard-code hex values in components.

Naming: `color.bg.surface-1` → `--color-bg-surface-1`, `font.size.base` → `--font-size-base`,
`space.4` → `--space-4`, `motion.duration.base` → `--motion-duration-base`, `z.modal` → `--z-modal`.

## Highlights
* Dark only (v0.1). Canvas `#0B0F14`, three surface steps, one accent **lens teal `#2FD3BE`**.
* Status: success `#4CC38A`, warning `#E9B44C`, danger `#F6807A` (solid danger button
  `#B8322D` + white), info `#6AAEF5`. Levels reuse them: passive / direct / active.
* 21 entity colours chosen by `design/palette.py` to maximise the worst-case separation under
  protanopia, deuteranopia and tritanopia; all ≥ 4.5:1 on the graph canvas. With 21
  categories colour alone can't be enough, so **icon + label are mandatory** (ux.md §8.2).
* Type: Inter (UI, with `cv05`/`cv08` so l / I / 1 differ in usernames), Fira Code with
  ligatures off and slashed zero for hashes/IPs, Noto Sans CJK for Korean/Japanese/Chinese.
  Base 14/20, scale 11–32.
* Motion 120/180/280 ms, all → 0 ms under `prefers-reduced-motion` (handled in tokens.css).

## Fonts the image needs (for ②, package list)

| Package (Kali) | Version | Download | Why |
|---|---|---|---|
| `fonts-inter-variable` | 4.1+ds1-4 | 0.7 MB | UI font (Studio, report HTML) — **required** |
| `fonts-noto-cjk` | 1:20240730+repack1-1 | 57 MB (91 MB installed) | Korean UI copy + CJK evidence/data — **required for Korean**; the only big one. Lighter Korean-only fallback: `fonts-nanum` (11.7 MB) but then Chinese/Japanese data shows tofu |
| `fonts-noto-core` | 20201225-6 | 12 MB | Arabic, Hebrew, Thai, Devanagari, Georgian… in collected data — recommended |
| `fonts-firacode` | 6.2-3 | — | monospace; already pulled in by `kali-themes` — nothing to add |
| `fonts-dejavu-core` | 2.37-9 | — | last-resort fallback; already in the base |

No JetBrains Mono needed (Fira Code is already there). Emoji font not required.

## Contrast check (`python3 design/check_contrast.py`)

All text/background pairs defined by the tokens, including translucent badges composited on
every surface. Output of the current tokens:

```
foreground                               background                                        ratio  need  result
text.primary                             bg.canvas                                         16.33   4.5  PASS
text.secondary                           bg.canvas                                          9.67   4.5  PASS
text.muted                               bg.canvas                                          6.72   4.5  PASS
text.link                                bg.canvas                                         12.46   4.5  PASS
accent.text                              bg.canvas                                         12.46   4.5  PASS
status.success (text)                    bg.canvas                                          8.68   4.5  PASS
status.warning (text)                    bg.canvas                                         10.16   4.5  PASS
status.danger (text)                     bg.canvas                                          7.58   4.5  PASS
status.info (text)                       bg.canvas                                          8.22   4.5  PASS
border.strong (input edge)               bg.canvas                                          4.03   3.0  PASS
focus.ring                               bg.canvas                                         15.21   3.0  PASS
text.primary                             bg.surface-1                                      15.14   4.5  PASS
text.secondary                           bg.surface-1                                       8.97   4.5  PASS
text.muted                               bg.surface-1                                       6.23   4.5  PASS
text.link                                bg.surface-1                                      11.55   4.5  PASS
accent.text                              bg.surface-1                                      11.55   4.5  PASS
status.success (text)                    bg.surface-1                                       8.05   4.5  PASS
status.warning (text)                    bg.surface-1                                       9.42   4.5  PASS
status.danger (text)                     bg.surface-1                                       7.03   4.5  PASS
status.info (text)                       bg.surface-1                                       7.63   4.5  PASS
border.strong (input edge)               bg.surface-1                                       3.74   3.0  PASS
focus.ring                               bg.surface-1                                      14.10   3.0  PASS
text.primary                             bg.surface-2                                      13.93   4.5  PASS
text.secondary                           bg.surface-2                                       8.25   4.5  PASS
text.muted                               bg.surface-2                                       5.74   4.5  PASS
text.link                                bg.surface-2                                      10.63   4.5  PASS
accent.text                              bg.surface-2                                      10.63   4.5  PASS
status.success (text)                    bg.surface-2                                       7.40   4.5  PASS
status.warning (text)                    bg.surface-2                                       8.67   4.5  PASS
status.danger (text)                     bg.surface-2                                       6.47   4.5  PASS
status.info (text)                       bg.surface-2                                       7.02   4.5  PASS
border.strong (input edge)               bg.surface-2                                       3.44   3.0  PASS
focus.ring                               bg.surface-2                                      12.98   3.0  PASS
text.primary                             bg.surface-3                                      12.50   4.5  PASS
text.secondary                           bg.surface-3                                       7.40   4.5  PASS
text.muted                               bg.surface-3                                       5.15   4.5  PASS
text.link                                bg.surface-3                                       9.54   4.5  PASS
accent.text                              bg.surface-3                                       9.54   4.5  PASS
status.success (text)                    bg.surface-3                                       6.64   4.5  PASS
status.warning (text)                    bg.surface-3                                       7.78   4.5  PASS
status.danger (text)                     bg.surface-3                                       5.81   4.5  PASS
status.info (text)                       bg.surface-3                                       6.30   4.5  PASS
border.strong (input edge)               bg.surface-3                                       3.09   3.0  PASS
focus.ring                               bg.surface-3                                      11.65   3.0  PASS
accent.contrast (button label)           accent.default                                     9.11   4.5  PASS
accent.contrast (button label)           accent.hover                                      10.61   4.5  PASS
accent.contrast (button label)           accent.pressed                                     6.69   4.5  PASS
status.danger-solid-text                 status.danger-solid                                5.95   4.5  PASS
text.inverse                             accent.default                                    10.23   4.5  PASS
focus.ring                               bg.canvas (2px offset gap around any control)     15.21   3.0  PASS
status.success (text)                    status.success-subtle on surface-1                 6.28   4.5  PASS
status.warning (text)                    status.warning-subtle on surface-1                 7.18   4.5  PASS
status.danger (text)                     status.danger-subtle on surface-1                  5.66   4.5  PASS
status.info (text)                       status.info-subtle on surface-1                    5.98   4.5  PASS
level.passive badge text                 level.passive-subtle on surface-1                  6.28   4.5  PASS
level.direct badge text                  level.direct-subtle on surface-1                   7.18   4.5  PASS
level.active badge text                  level.active-subtle on surface-1                   5.66   4.5  PASS
accent.text                              accent.subtle on surface-1                         8.81   4.5  PASS
text.primary                             accent.subtle on surface-1                        11.54   4.5  PASS
status.success (text)                    status.success-subtle on surface-2                 5.70   4.5  PASS
status.warning (text)                    status.warning-subtle on surface-2                 6.49   4.5  PASS
status.danger (text)                     status.danger-subtle on surface-2                  5.16   4.5  PASS
status.info (text)                       status.info-subtle on surface-2                    5.41   4.5  PASS
level.passive badge text                 level.passive-subtle on surface-2                  5.70   4.5  PASS
level.direct badge text                  level.direct-subtle on surface-2                   6.49   4.5  PASS
level.active badge text                  level.active-subtle on surface-2                   5.16   4.5  PASS
accent.text                              accent.subtle on surface-2                         7.98   4.5  PASS
text.primary                             accent.subtle on surface-2                        10.46   4.5  PASS
status.success (text)                    status.success-subtle on surface-3                 5.08   4.5  PASS
status.warning (text)                    status.warning-subtle on surface-3                 5.79   4.5  PASS
status.danger (text)                     status.danger-subtle on surface-3                  4.66   4.5  PASS
status.info (text)                       status.info-subtle on surface-3                    4.83   4.5  PASS
level.passive badge text                 level.passive-subtle on surface-3                  5.08   4.5  PASS
level.direct badge text                  level.direct-subtle on surface-3                   5.79   4.5  PASS
level.active badge text                  level.active-subtle on surface-3                   4.66   4.5  PASS
accent.text                              accent.subtle on surface-3                         7.11   4.5  PASS
text.primary                             accent.subtle on surface-3                         9.32   4.5  PASS
entity.domain (label/node)               graph.canvas                                       7.51   4.5  PASS
entity.domain (chip text)                bg.surface-3                                       5.75   4.5  PASS
text.inverse (label on node fill)        entity.domain                                      7.51   4.5  PASS
entity.url (label/node)                  graph.canvas                                       6.52   4.5  PASS
entity.url (chip text)                   bg.surface-3                                       4.99   4.5  PASS
text.inverse (label on node fill)        entity.url                                         6.52   4.5  PASS
entity.ip (label/node)                   graph.canvas                                      14.24   4.5  PASS
entity.ip (chip text)                    bg.surface-3                                      10.91   4.5  PASS
text.inverse (label on node fill)        entity.ip                                         14.24   4.5  PASS
entity.netblock (label/node)             graph.canvas                                      12.82   4.5  PASS
entity.netblock (chip text)              bg.surface-3                                       9.82   4.5  PASS
text.inverse (label on node fill)        entity.netblock                                   12.82   4.5  PASS
entity.asn (label/node)                  graph.canvas                                       8.45   4.5  PASS
entity.asn (chip text)                   bg.surface-3                                       6.47   4.5  PASS
text.inverse (label on node fill)        entity.asn                                         8.45   4.5  PASS
entity.certificate (label/node)          graph.canvas                                      14.02   4.5  PASS
entity.certificate (chip text)           bg.surface-3                                      10.73   4.5  PASS
text.inverse (label on node fill)        entity.certificate                                14.02   4.5  PASS
entity.technology (label/node)           graph.canvas                                       9.50   4.5  PASS
entity.technology (chip text)            bg.surface-3                                       7.28   4.5  PASS
text.inverse (label on node fill)        entity.technology                                  9.50   4.5  PASS
entity.keyword (label/node)              graph.canvas                                      13.90   4.5  PASS
entity.keyword (chip text)               bg.surface-3                                      10.65   4.5  PASS
text.inverse (label on node fill)        entity.keyword                                    13.90   4.5  PASS
entity.email (label/node)                graph.canvas                                       7.92   4.5  PASS
entity.email (chip text)                 bg.surface-3                                       6.07   4.5  PASS
text.inverse (label on node fill)        entity.email                                       7.92   4.5  PASS
entity.username (label/node)             graph.canvas                                       9.91   4.5  PASS
entity.username (chip text)              bg.surface-3                                       7.59   4.5  PASS
text.inverse (label on node fill)        entity.username                                    9.91   4.5  PASS
entity.account (label/node)              graph.canvas                                       6.42   4.5  PASS
entity.account (chip text)               bg.surface-3                                       4.91   4.5  PASS
text.inverse (label on node fill)        entity.account                                     6.42   4.5  PASS
entity.person (label/node)               graph.canvas                                      11.34   4.5  PASS
entity.person (chip text)                bg.surface-3                                       8.68   4.5  PASS
text.inverse (label on node fill)        entity.person                                     11.34   4.5  PASS
entity.organization (label/node)         graph.canvas                                       6.52   4.5  PASS
entity.organization (chip text)          bg.surface-3                                       4.99   4.5  PASS
text.inverse (label on node fill)        entity.organization                                6.52   4.5  PASS
entity.phone (label/node)                graph.canvas                                       8.04   4.5  PASS
entity.phone (chip text)                 bg.surface-3                                       6.16   4.5  PASS
text.inverse (label on node fill)        entity.phone                                       8.04   4.5  PASS
entity.file (label/node)                 graph.canvas                                       6.49   4.5  PASS
entity.file (chip text)                  bg.surface-3                                       4.97   4.5  PASS
text.inverse (label on node fill)        entity.file                                        6.49   4.5  PASS
entity.image (label/node)                graph.canvas                                       7.05   4.5  PASS
entity.image (chip text)                 bg.surface-3                                       5.40   4.5  PASS
text.inverse (label on node fill)        entity.image                                       7.05   4.5  PASS
entity.hash (label/node)                 graph.canvas                                      10.27   4.5  PASS
entity.hash (chip text)                  bg.surface-3                                       7.86   4.5  PASS
text.inverse (label on node fill)        entity.hash                                       10.27   4.5  PASS
entity.geo (label/node)                  graph.canvas                                      14.00   4.5  PASS
entity.geo (chip text)                   bg.surface-3                                      10.72   4.5  PASS
text.inverse (label on node fill)        entity.geo                                        14.00   4.5  PASS
entity.crypto_address (label/node)       graph.canvas                                       7.42   4.5  PASS
entity.crypto_address (chip text)        bg.surface-3                                       5.68   4.5  PASS
text.inverse (label on node fill)        entity.crypto_address                              7.42   4.5  PASS
entity.aircraft (label/node)             graph.canvas                                       9.02   4.5  PASS
entity.aircraft (chip text)              bg.surface-3                                       6.91   4.5  PASS
text.inverse (label on node fill)        entity.aircraft                                    9.02   4.5  PASS
entity.vessel (label/node)               graph.canvas                                       6.39   4.5  PASS
entity.vessel (chip text)                bg.surface-3                                       4.90   4.5  PASS
text.inverse (label on node fill)        entity.vessel                                      6.39   4.5  PASS
graph.node-label                         graph.canvas                                      16.33   4.5  PASS
graph.edge-label                         graph.canvas                                       6.72   4.5  PASS
graph.edge (line)                        graph.canvas                                       2.03   1.0  PASS

143/143 pairs pass WCAG 2.x AA (4.5:1 text, 3:1 large text/UI).

Entity palette, minimum OKLab distance between any two types (higher = easier):
  normal  0.041  (closest: email / phone)
  protan  0.037  (closest: domain / aircraft)
  deutan  0.038  (closest: hash / aircraft)
  tritan  0.039  (closest: account / vessel)
  Colour is never the only signal: every entity shows its type icon + label.
```

## For other roles

**② OS build** (`os/kali-config/`, live-build config)
* Copy the splashes into the live-build tree: `os/overlay/bootloaders/grub-pc/splash.png` →
  `config/bootloaders/grub-pc/splash.png`, `os/overlay/includes.binary/isolinux/splash.png` →
  `config/includes.binary/isolinux/splash.png` (same sizes/colour type as Kali's: 1024×768 and
  640×480, 8-bit RGBA).
* `grub-pc/theme/theme.txt`: `desktop-color: "#0B0F14"`; title label
  `text = "OSINT OS live menu (UEFI mode)"`, `color = "#E8EDF3"`; `item_color = "#E8EDF3"`,
  `selected_item_color = "#FFFFFF"`; key-help labels may stay `white`/`#c0c0c0`. The
  existing 15 % white `select_*.png` highlight works on the dark panel (optional: tint it
  teal, RGBA `47,211,190,56`).
* `syslinux_common/menu.cfg`: `menu title OSINT OS live menu (BIOS mode)`; `stdmenu.cfg`
  colours can stay.
* Fonts: add `fonts-inter-variable`, `fonts-noto-cjk` (or the lighter Korean-only
  `fonts-nanum`, see table above) and, recommended, `fonts-noto-core`.

**③ OS customisation** (`os/overlay/`)
* XFCE wallpaper: set `/backdrop/screen0/<monitor>/workspace0/last-image` to
  `/usr/share/osint-os/branding/wallpaper.png` (use `wallpaper-2560x1440.png` when the
  resolution is > 1920 wide), `image-style` = 5 (zoomed), in
  `/etc/xdg/xfce4/xfconf/xfce-perchannel-xml/xfce4-desktop.xml` — or point Kali's
  `desktop-background` alternative at it. LightDM greeter `background=` the same file.
* Keep the dark XFCE panel (Kali-Dark); the wallpaper keeps the left half and the top strip
  quiet for icons and the panel.
* App icon: install `branding/icon-studio.svg` as
  `/usr/share/icons/hicolor/scalable/apps/osint-studio.svg` (+ `icon-studio-256.png` as
  `256x256/apps/osint-studio.png`) and use `Icon=osint-studio` in the `.desktop` files.
* Plymouth boot theme is not part of v0.1 (Kali's stays); can be added from the same scenes.

**⑫ GUI**
* Import `docs/design/tokens.css` (copy into `gui/` at build time) and follow `ux.md`.
* Entity/level icons: `branding/entities/<type>.svg`, `branding/levels/<level>.svg`
  (`currentColor`, 24 px grid) — bundle them (CSP `img-src 'self'`) or inline as React SVG
  components; colour via `--color-entity-<type>` (CSS var names use `-` → `crypto_address`
  is `--color-entity-crypto-address`).
* Wireframes and the approval-card rules in `ux.md` §6 are normative.
