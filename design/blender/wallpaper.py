"""Desktop wallpaper: the mark as a quiet 3D object on the right, a faint investigation graph
receding into the dark, and a calm empty left side for XFCE desktop icons.

Renders branding/wallpaper-2560x1440.png and downsamples it to branding/wallpaper.png
(1920x1080) — one render, two sizes, consistent look.
Run: blender -b --factory-startup -P design/blender/wallpaper.py -- samples=128
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import common as c

a = c.args()
samples = int(a.get("samples", "128"))
w, h = int(a.get("width", "2560")), int(a.get("height", "1440"))
out = pathlib.Path(a.get("out", str(c.BRANDING / "wallpaper-2560x1440.png")))
small = a.get("small", str(c.BRANDING / "wallpaper.png"))

scene = c.reset_scene(w, h, samples)
T = c.COL

# backdrop: very soft blue-teal glow behind the mark, falling to the canvas colour
backdrop = c.radial_glow_material("Backdrop", "#13202C", T["bg"]["canvas"], center=(0.62, 0.52),
                                  radius=0.62, power=1.4)
c.plane("Backdrop", 15.0, 8.6, (0.0, 6.0, 0.0), backdrop, rotation_deg=(90, 0, 0))

# the mark — dim materials so it never competes with windows/icons
ring = c.principled("Graphite", "#2B394A", roughness=0.32, metallic=0.55, coat=0.6)
node = c.principled("Porcelain", "#9AA8B8", roughness=0.35, coat=0.3)
accent = c.principled("Accent", "#1E8F81", roughness=0.22, coat=0.6,
                      emission=T["accent"]["default"], strength=0.45)
mark_pos = (1.55, 0.0, -0.05)
mark = c.build_mark(0.050, mark_pos, ring_mat=ring, node_mat=node, accent_mat=accent)
mark.rotation_euler = (0.10, 0.0, -0.42)

# faint constellation (an investigation graph) behind and around the mark
star = c.depth_fade_emission("Star", "#4A6077", 1.0, 9.0, 17.0, floor=0.15)
link = c.depth_fade_emission("Link", "#2A3A4B", 1.0, 9.0, 17.0, floor=0.1)
star_accent = c.depth_fade_emission("StarAccent", T["accent"]["default"], 0.9, 9.0, 17.0, floor=0.2)
c.scatter_constellation(
    46, center=(2.3, 3.0, 0.2), extent_xz=(3.9, 2.9), depth=2.2,
    node_mat=star, edge_mat=link, node_r=0.035, edge_r=0.006, k=2, max_len=2.2,
    avoid=[(mark_pos, 1.55)], accent_mat=star_accent, accent_every=13)

c.camera((0.0, -10.0, 0.0), (90, 0, 0), lens=50)
c.area_light("Key", (-3.0, -6.0, 3.5), (60, 0, -30), 4.0, 420, "#E6EEFF")
c.area_light("Rim", (3.8, 2.0, 2.0), (-70, 0, 140), 2.5, 260, T["accent"]["hover"])
c.area_light("Fill", (4.0, -5.0, -2.0), (110, 0, 40), 5.0, 60, "#8FA6C8")

c.render(out)
if small:
    c.scaled_copy(out, pathlib.Path(small), 1920, 1080)
