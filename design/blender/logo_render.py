"""3D render of the mark -> branding/logo-render-512.png (transparent background).

Run: blender -b --factory-startup -P design/blender/logo_render.py -- samples=128
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import common as c

a = c.args()
size = int(a.get("size", "512"))
samples = int(a.get("samples", "128"))
out = pathlib.Path(a.get("out", str(c.BRANDING / "logo-render-512.png")))

scene = c.reset_scene(size, size, samples, transparent=True)
ring = c.principled("Graphite", "#4A5B72", roughness=0.3, metallic=0.55, coat=0.6)
node = c.principled("Porcelain", c.COL["text"]["primary"], roughness=0.3, coat=0.4)
accent = c.principled("Accent", c.COL["accent"]["default"], roughness=0.2, coat=0.5,
                      emission=c.COL["accent"]["default"], strength=2.2)
mark = c.build_mark(0.05, ring_mat=ring, node_mat=node, accent_mat=accent)
mark.rotation_euler = (0.12, 0.0, -0.38)   # a gentle three-quarter turn

c.camera((0, -6.8, 0), (90, 0, 0), lens=85)
c.area_light("Key", (-2.5, -3.5, 3.0), (55, 0, -35), 3.0, 260, "#F2F6FF")
c.area_light("Rim", (2.8, 2.5, 1.5), (-60, 0, 140), 2.0, 220, c.COL["accent"]["hover"])
c.area_light("Fill", (3.0, -3.0, -1.0), (100, 0, 45), 4.0, 70, "#9DB4D6")
c.point_light("AccentBounce", (0.85, -0.3, 0.95), 6, c.COL["accent"]["default"], 0.2)
c.render(out)
