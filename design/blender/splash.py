"""Boot splash for GRUB (1024x768) and ISOLINUX/vesamenu (640x480), RGBA like Kali's originals.

Layout follows Kali's live-build-config theme so the bootloader text lands in the right place:
  * logo block (mark + wordmark) in the top 11-27 % of the height,
  * GRUB title label at 31 %, menu box 39-81 % x 14-87 %, key help at the bottom 60 px,
  * a calm dark panel (12.2-88.7 % x 36.8-81.3 %) behind the menu so white/#f3f3f3 menu text
    keeps > 10:1 contrast. Both sizes are 4:3 and share one composition.
Orthographic camera + "Standard" view transform: flat elements map 1:1 to token colours.
Run: blender -b --factory-startup -P design/blender/splash.py -- samples=64
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import common as c

a = c.args()
samples = int(a.get("samples", "64"))
targets = {
    "grub": (1024, 768, c.ROOT / "os/overlay/bootloaders/grub-pc/splash.png"),
    "isolinux": (640, 480, c.ROOT / "os/overlay/includes.binary/isolinux/splash.png"),
}
only = a.get("only")
outdir = a.get("outdir")

T = c.COL
W_UNITS, H_UNITS = 10.24, 7.68          # scene units: 1 unit = 100 px at 1024x768


def px(x: float, y: float, z: float = 0.0):
    """1024x768 pixel coordinates -> scene coordinates (camera looks along +Y)."""
    return (x / 100 - W_UNITS / 2, z, H_UNITS / 2 - y / 100)


def build(width: int, height: int) -> None:
    scene = c.reset_scene(width, height, samples)
    c.standard_view(scene)
    scene.render.image_settings.color_mode = "RGBA"     # GRUB/vesamenu: 8-bit RGBA, opaque

    glow = c.radial_glow_material("Backdrop", "#122130", T["bg"]["canvas"], center=(0.5, 0.80),
                                  radius=0.75, power=1.3)
    c.plane("Backdrop", W_UNITS * 1.02, H_UNITS * 1.02, (0, 3.0, 0), glow, rotation_deg=(90, 0, 0))

    # faint graph in the margins (hidden behind the panel where text goes)
    star = c.emission("Star", "#3A4C60", 1.0)
    link = c.emission("Link", "#1C2733", 1.0)
    star_accent = c.emission("StarAccent", T["accent"]["pressed"], 1.0)
    c.scatter_constellation(34, center=(0, 2.0, -0.2), extent_xz=(5.3, 3.9), depth=0.3,
                            node_mat=star, edge_mat=link, node_r=0.03, edge_r=0.006, k=2,
                            max_len=1.8, avoid=[(px(512, 150, 2.0), 2.2), (px(512, 760, 2.0), 2.7)],
                            accent_mat=star_accent, accent_every=11)

    # menu panel: border + surface (rounded), opaque so the menu never sits on busy pixels
    panel_w, panel_h = 774 / 100, 341 / 100
    cx, _, cz = px(512, 283 + 341 / 2)
    border = c.emission("PanelBorder", T["border"]["default"], 1.0)
    surface = c.emission("PanelSurface", "#0F151C", 1.0)
    c.rounded_rect("PanelBorder", panel_w + 0.02, panel_h + 0.02, 0.09, (cx, 0.6, cz), border)
    p = c.rounded_rect("Panel", panel_w, panel_h, 0.08, (cx, 0.5, cz), surface)
    for ob in (p, bpy_obj("PanelBorder")):
        ob.rotation_euler = (1.5708, 0, 0)

    # logo block: 3D mark + wordmark, centred as a group
    ring = c.principled("Graphite", "#4A5B72", roughness=0.3, metallic=0.55, coat=0.6)
    node = c.principled("Porcelain", T["text"]["primary"], roughness=0.3, coat=0.4)
    accent = c.principled("Accent", T["accent"]["default"], roughness=0.2, coat=0.5,
                          emission=T["accent"]["default"], strength=0.7)
    word1 = c.text("Word-OSINT", "OSINT", "InterDisplay-SemiBold.otf", 0.62, (0, 0, 0),
                   c.emission("Wordmark", T["text"]["primary"], 1.0), spacing=1.04)
    word2 = c.text("Word-OS", "OS", "InterDisplay-Light.otf", 0.62, (0, 0, 0),
                   c.emission("WordmarkAccent", T["accent"]["default"], 1.0), spacing=1.04)
    mark_d, gap, gap2 = 1.02, 0.30, 0.17
    w1, w2 = c.text_width(word1), c.text_width(word2)
    total = mark_d + gap + w1 + gap2 + w2
    left = -total / 2
    _, _, base_z = px(512, 150)
    mark = c.build_mark(0.0215, (left + mark_d / 2, 0.0, base_z), ring_mat=ring, node_mat=node,
                        accent_mat=accent)
    mark.rotation_euler = (0.08, 0.0, -0.30)
    cap = 0.62 * 0.727                                  # Inter cap height ~0.727 em
    word1.location = (left + mark_d + gap, 0.0, base_z - cap / 2)
    word2.location = (left + mark_d + gap + w1 + gap2, 0.0, base_z - cap / 2)

    c.camera((0, -20, 0), (90, 0, 0), ortho_scale=W_UNITS)
    c.area_light("Key", (-2.5, -6.0, 6.0), (50, 0, -25), 3.0, 260, "#E6EEFF")
    c.area_light("Rim", (2.5, 2.0, 4.5), (-60, 0, 150), 2.0, 160, T["accent"]["hover"])


def bpy_obj(name):
    import bpy  # type: ignore[import-not-found]
    return bpy.data.objects[name]


for key, (w, h, path) in targets.items():
    if only and key != only:
        continue
    build(w, h)
    dst = pathlib.Path(outdir) / f"splash-{key}.png" if outdir else path
    c.render(dst)
