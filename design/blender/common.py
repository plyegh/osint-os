"""Shared helpers for the OSINT OS Blender scripts (run inside Blender: `blender -b -P ...`).

Everything is built procedurally from code: no downloaded models, textures or HDRIs.
Colours come from docs/design/tokens.json; the mark geometry below is the same one used in
os/overlay/.../branding/logo-mark.svg (64-unit grid, y pointing down, like SVG).
"""
from __future__ import annotations

import json
import math
import os
import pathlib
import random
import sys

import bpy  # type: ignore[import-not-found]
from mathutils import Vector  # type: ignore[import-not-found]

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
TOKENS = json.loads((ROOT / "docs/design/tokens.json").read_text(encoding="utf-8"))
COL = TOKENS["color"]
BRANDING = ROOT / "os/overlay/includes.chroot/usr/share/osint-os/branding"
FONT_DIRS = [pathlib.Path("/usr/share/fonts/opentype/inter"), pathlib.Path("/usr/share/fonts/truetype/inter")]

# ---- the mark (keep in sync with logo-mark.svg) ---------------------------------------------
MARK = {
    "center": (32.0, 32.0),
    "ring_r": 21.0,
    "ring_w": 5.0,
    "gap_deg": (-69.0, -21.0),          # SVG angles (y down) where the ring opens for node C
    "nodes": {                          # x, y, radius
        "a": (22.0, 37.0, 4.5),
        "b": (35.5, 44.0, 4.5),
        "c": (46.85, 17.15, 6.5),       # the accent node, sitting on the ring
    },
    "edges": [("a", "b"), ("a", "c"), ("b", "c")],
    "edge_w": 2.5,
}


def args() -> dict[str, str]:
    """Parse `-- key=value ...` after Blender's own arguments."""
    out: dict[str, str] = {}
    if "--" in sys.argv:
        for a in sys.argv[sys.argv.index("--") + 1:]:
            k, _, v = a.partition("=")
            out[k.lstrip("-")] = v
    return out


def srgb_to_linear(h: str) -> tuple[float, float, float, float]:
    h = h.lstrip("#")
    vals = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    lin = [v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4 for v in vals]
    return (lin[0], lin[1], lin[2], 1.0)


def find_font(name: str) -> str:
    for d in FONT_DIRS:
        p = d / name
        if p.exists():
            return str(p)
    raise SystemExit(f"font {name} not found (install fonts-inter on the render host)")


# ---- scene setup ------------------------------------------------------------------------------
def reset_scene(width: int, height: int, samples: int, transparent: bool = False) -> bpy.types.Scene:
    bpy.ops.wm.read_factory_settings(use_empty=True)
    random.seed(1337)  # deterministic scatter
    scene = bpy.context.scene
    scene.render.engine = "CYCLES"
    cy = scene.cycles
    cy.device = "CPU"
    cy.samples = samples
    cy.use_adaptive_sampling = True
    cy.adaptive_threshold = 0.01
    cy.use_denoising = False                 # Ubuntu/Debian Blender is built without OIDN
    cy.max_bounces = 6
    cy.caustics_reflective = False
    cy.caustics_refractive = False
    cy.blur_glossy = 1.0
    cy.sample_clamp_indirect = 3.0
    cy.seed = 7
    threads = int(os.environ.get("OSINT_RENDER_THREADS", "0") or 0)
    if threads:
        scene.render.threads_mode = "FIXED"
        scene.render.threads = threads
    scene.render.resolution_x = width
    scene.render.resolution_y = height
    scene.render.resolution_percentage = 100
    scene.render.film_transparent = transparent
    scene.render.dither_intensity = 1.0     # avoids banding in the dark gradients
    scene.render.image_settings.file_format = "PNG"
    scene.render.image_settings.color_mode = "RGBA" if transparent else "RGB"
    scene.render.image_settings.color_depth = "8"
    scene.render.image_settings.compression = 90
    scene.view_settings.view_transform = "AgX" if "AgX" in [
        i.identifier for i in scene.view_settings.bl_rna.properties["view_transform"].enum_items] else "Filmic"
    scene.view_settings.look = "None"
    scene.view_settings.exposure = 0.0
    world = bpy.data.worlds.new("World")
    scene.world = world
    world.use_nodes = True
    world.node_tree.nodes["Background"].inputs[0].default_value = srgb_to_linear(COL["bg"]["canvas"])
    world.node_tree.nodes["Background"].inputs[1].default_value = 0.0
    return scene


def standard_view(scene: bpy.types.Scene) -> None:
    """Flat colour pipeline for 2D compositions (splash) so tokens map 1:1 to pixels."""
    scene.view_settings.view_transform = "Standard"


def camera(location, rotation_deg, *, ortho_scale: float | None = None, lens: float = 50.0):
    cam_data = bpy.data.cameras.new("Camera")
    if ortho_scale is not None:
        cam_data.type = "ORTHO"
        cam_data.ortho_scale = ortho_scale
    else:
        cam_data.lens = lens
    cam = bpy.data.objects.new("Camera", cam_data)
    bpy.context.scene.collection.objects.link(cam)
    cam.location = location
    cam.rotation_euler = [math.radians(a) for a in rotation_deg]
    bpy.context.scene.camera = cam
    return cam


def area_light(name, location, rotation_deg, size, energy, color="#FFFFFF", shape="RECTANGLE", size_y=None):
    ld = bpy.data.lights.new(name, "AREA")
    ld.shape = shape
    ld.size = size
    if size_y is not None:
        ld.size_y = size_y
    ld.energy = energy
    ld.color = srgb_to_linear(color)[:3]
    ob = bpy.data.objects.new(name, ld)
    bpy.context.scene.collection.objects.link(ob)
    ob.location = location
    ob.rotation_euler = [math.radians(a) for a in rotation_deg]
    return ob


def point_light(name, location, energy, color="#FFFFFF", radius=0.1):
    ld = bpy.data.lights.new(name, "POINT")
    ld.energy = energy
    ld.shadow_soft_size = radius
    ld.color = srgb_to_linear(color)[:3]
    ob = bpy.data.objects.new(name, ld)
    bpy.context.scene.collection.objects.link(ob)
    ob.location = location
    return ob


# ---- materials ---------------------------------------------------------------------------------
def principled(name, color, *, roughness=0.4, metallic=0.0, coat=0.0, emission=None, strength=0.0):
    m = bpy.data.materials.new(name)
    m.use_nodes = True
    b = m.node_tree.nodes["Principled BSDF"]
    b.inputs["Base Color"].default_value = srgb_to_linear(color)
    b.inputs["Roughness"].default_value = roughness
    b.inputs["Metallic"].default_value = metallic
    if "Coat Weight" in b.inputs:
        b.inputs["Coat Weight"].default_value = coat
        b.inputs["Coat Roughness"].default_value = 0.08
    if emission:
        key = "Emission Color" if "Emission Color" in b.inputs else "Emission"
        b.inputs[key].default_value = srgb_to_linear(emission)
        b.inputs["Emission Strength"].default_value = strength
    return m


def emission(name, color, strength=1.0, alpha=1.0):
    """Pure emission (noise-free in Cycles). alpha < 1 mixes with transparency."""
    m = bpy.data.materials.new(name)
    m.use_nodes = True
    nt = m.node_tree
    nt.nodes.clear()
    out = nt.nodes.new("ShaderNodeOutputMaterial")
    em = nt.nodes.new("ShaderNodeEmission")
    em.inputs[0].default_value = srgb_to_linear(color)
    em.inputs[1].default_value = strength
    if alpha < 1.0:
        tr = nt.nodes.new("ShaderNodeBsdfTransparent")
        mix = nt.nodes.new("ShaderNodeMixShader")
        mix.inputs[0].default_value = alpha
        nt.links.new(tr.outputs[0], mix.inputs[1])
        nt.links.new(em.outputs[0], mix.inputs[2])
        nt.links.new(mix.outputs[0], out.inputs[0])
        m.blend_method = "BLEND"
    else:
        nt.links.new(em.outputs[0], out.inputs[0])
    return m


def depth_fade_emission(name, color, strength, near, far, floor=0.0):
    """Emission whose strength falls off with camera distance (fake atmospheric depth, noise-free)."""
    m = bpy.data.materials.new(name)
    m.use_nodes = True
    nt = m.node_tree
    nt.nodes.clear()
    out = nt.nodes.new("ShaderNodeOutputMaterial")
    em = nt.nodes.new("ShaderNodeEmission")
    em.inputs[0].default_value = srgb_to_linear(color)
    cam = nt.nodes.new("ShaderNodeCameraData")
    mr = nt.nodes.new("ShaderNodeMapRange")
    mr.inputs["From Min"].default_value = near
    mr.inputs["From Max"].default_value = far
    mr.inputs["To Min"].default_value = strength
    mr.inputs["To Max"].default_value = strength * floor
    nt.links.new(cam.outputs["View Distance"], mr.inputs["Value"])
    nt.links.new(mr.outputs["Result"], em.inputs[1])
    nt.links.new(em.outputs[0], out.inputs[0])
    return m


def radial_glow_material(name, inner, outer, center=(0.5, 0.5), radius=0.6, power=1.6):
    """Emission gradient for backdrops: inner colour at `center` (UV), outer at `radius`."""
    m = bpy.data.materials.new(name)
    m.use_nodes = True
    nt = m.node_tree
    nt.nodes.clear()
    out = nt.nodes.new("ShaderNodeOutputMaterial")
    em = nt.nodes.new("ShaderNodeEmission")
    tc = nt.nodes.new("ShaderNodeTexCoord")
    sub = nt.nodes.new("ShaderNodeVectorMath")
    sub.operation = "SUBTRACT"
    sub.inputs[1].default_value = (center[0], center[1], 0.0)
    ln = nt.nodes.new("ShaderNodeVectorMath")
    ln.operation = "LENGTH"
    div = nt.nodes.new("ShaderNodeMath")
    div.operation = "DIVIDE"
    div.inputs[1].default_value = radius
    pw = nt.nodes.new("ShaderNodeMath")
    pw.operation = "POWER"
    pw.use_clamp = True
    pw.inputs[1].default_value = power
    ramp = nt.nodes.new("ShaderNodeMix")
    ramp.data_type = "RGBA"
    ramp.clamp_factor = True
    ramp.inputs[6].default_value = srgb_to_linear(inner)
    ramp.inputs[7].default_value = srgb_to_linear(outer)
    nt.links.new(tc.outputs["UV"], sub.inputs[0])
    nt.links.new(sub.outputs[0], ln.inputs[0])
    nt.links.new(ln.outputs["Value"], div.inputs[0])
    nt.links.new(div.outputs[0], pw.inputs[0])
    nt.links.new(pw.outputs[0], ramp.inputs[0])
    nt.links.new(ramp.outputs[2], em.inputs[0])
    em.inputs[1].default_value = 1.0
    nt.links.new(em.outputs[0], out.inputs[0])
    return m


# ---- geometry ----------------------------------------------------------------------------------
def link(ob):
    bpy.context.scene.collection.objects.link(ob)
    return ob


def tube(name, points, radius, material, caps=True, resolution=6):
    cu = bpy.data.curves.new(name, "CURVE")
    cu.dimensions = "3D"
    cu.bevel_depth = radius
    cu.bevel_resolution = resolution
    cu.use_fill_caps = True
    sp = cu.splines.new("POLY")
    sp.points.add(len(points) - 1)
    for p, co in zip(sp.points, points):
        p.co = (co[0], co[1], co[2], 1.0)
    ob = link(bpy.data.objects.new(name, cu))
    ob.data.materials.append(material)
    if caps:
        for co in (points[0], points[-1]):
            sphere(f"{name}-cap", co, radius, material, segments=24)
    return ob


def sphere(name, loc, radius, material, segments=48):
    me = bpy.data.meshes.new(name)
    import bmesh  # type: ignore[import-not-found]
    bm = bmesh.new()
    bmesh.ops.create_uvsphere(bm, u_segments=segments, v_segments=segments // 2, radius=radius)
    bm.to_mesh(me)
    bm.free()
    for poly in me.polygons:
        poly.use_smooth = True
    ob = link(bpy.data.objects.new(name, me))
    ob.location = loc
    ob.data.materials.append(material)
    return ob


def plane(name, size_x, size_y, loc, material, rotation_deg=(0, 0, 0)):
    me = bpy.data.meshes.new(name)
    hx, hy = size_x / 2, size_y / 2
    me.from_pydata([(-hx, -hy, 0), (hx, -hy, 0), (hx, hy, 0), (-hx, hy, 0)], [], [(0, 1, 2, 3)])
    uv = me.uv_layers.new()
    for li, co in zip(range(4), [(0, 0), (1, 0), (1, 1), (0, 1)]):
        uv.data[li].uv = co
    ob = link(bpy.data.objects.new(name, me))
    ob.location = loc
    ob.rotation_euler = [math.radians(a) for a in rotation_deg]
    ob.data.materials.append(material)
    return ob


def rounded_rect(name, w, h, r, loc, material, segments=12):
    """Flat rounded rectangle (n-gon) in the XY plane, centred on loc."""
    verts = []
    corners = [(w / 2 - r, h / 2 - r, 0), (-w / 2 + r, h / 2 - r, 90),
               (-w / 2 + r, -h / 2 + r, 180), (w / 2 - r, -h / 2 + r, 270)]
    for cx, cy, a0 in corners:
        for i in range(segments + 1):
            a = math.radians(a0 + 90 * i / segments)
            verts.append((cx + r * math.cos(a), cy + r * math.sin(a), 0))
    me = bpy.data.meshes.new(name)
    me.from_pydata(verts, [], [list(range(len(verts)))])
    ob = link(bpy.data.objects.new(name, me))
    ob.location = loc
    ob.data.materials.append(material)
    return ob


def build_mark(scale: float, origin=(0.0, 0.0, 0.0), *, ring_mat, node_mat, accent_mat,
               edge_mat=None, depth_scale: float = 1.0):
    """Instantiate the mark in 3D. 1 mark unit = `scale` Blender units; mark centre at origin.

    Returns the parent empty so callers can rotate/position the whole mark.
    """
    edge_mat = edge_mat or node_mat
    parent = link(bpy.data.objects.new("Mark", None))
    parent.location = origin
    cx, cy = MARK["center"]

    def to3(x: float, y: float, z: float = 0.0):
        # mark faces -Y (towards a camera on the -Y axis); SVG y-down becomes Blender -Z
        return Vector(((x - cx) * scale, z * scale * depth_scale, -(y - cy) * scale))

    objs = []
    a0, a1 = MARK["gap_deg"]
    # ring: the long way round from a0 down to a1-360 (decreasing angle, as in the SVG arc)
    steps = 160
    pts = []
    for i in range(steps + 1):
        a = math.radians(a0 - (360 - (a1 - a0)) * i / steps)
        pts.append(to3(cx + MARK["ring_r"] * math.cos(a), cy + MARK["ring_r"] * math.sin(a)))
    objs.append(tube("Ring", pts, MARK["ring_w"] / 2 * scale, ring_mat))
    nodes = MARK["nodes"]
    for s, d in MARK["edges"]:
        p0, p1 = to3(*nodes[s][:2]), to3(*nodes[d][:2])
        objs.append(tube(f"Edge-{s}{d}", [p0, p1], MARK["edge_w"] / 2 * scale, edge_mat, caps=False))
    for key, (x, y, r) in nodes.items():
        objs.append(sphere(f"Node-{key}", to3(x, y), r * scale, accent_mat if key == "c" else node_mat))
    for ob in bpy.context.scene.objects:
        if ob.parent is None and ob is not parent and ob.type in {"MESH", "CURVE"} and ob.name.startswith(
                ("Ring", "Edge", "Node")):
            ob.parent = parent  # children were built in mark-local coordinates
    return parent


def scatter_constellation(count, center, extent_xz, depth, node_mat, edge_mat, node_r, edge_r,
                          avoid=None, k=2, max_len=None, accent_mat=None, accent_every=0):
    """Seeded random graph of small nodes in a slab facing the camera (-Y), edges to the k
    nearest neighbours. `avoid` = [((x, y, z), radius), ...] keeps areas clear."""
    pts = []
    tries = 0
    spacing = max(extent_xz) * 0.11
    while len(pts) < count and tries < count * 80:
        tries += 1
        p = Vector((center[0] + random.uniform(-extent_xz[0], extent_xz[0]),
                    center[1] + random.uniform(-depth, depth),
                    center[2] + random.uniform(-extent_xz[1], extent_xz[1])))
        if avoid and any((p - Vector(c)).length < r for c, r in avoid):
            continue
        if any((p - q).length < spacing for q in pts):
            continue
        pts.append(p)
    edges = set()
    for i, p in enumerate(pts):
        near = sorted(range(len(pts)), key=lambda j: (pts[j] - p).length)[1:k + 1]
        for j in near:
            if max_len is None or (pts[j] - p).length <= max_len:
                edges.add(tuple(sorted((i, j))))
    for i, p in enumerate(pts):
        r = node_r * random.choice((0.7, 1.0, 1.0, 1.4))
        mat = accent_mat if accent_mat and accent_every and i % accent_every == 0 else node_mat
        sphere(f"Star-{i}", p, r, mat, segments=16)
    for i, j in sorted(edges):
        tube(f"Link-{i}-{j}", [pts[i], pts[j]], edge_r, edge_mat, caps=False, resolution=2)
    return pts


def text(name, body, font_file, size, loc, material, align_x="LEFT", spacing=1.0):
    """Flat text object facing the camera (-Y)."""
    cu = bpy.data.curves.new(name, "FONT")
    cu.body = body
    cu.font = bpy.data.fonts.load(find_font(font_file))
    cu.size = size
    cu.align_x = align_x
    cu.align_y = "BOTTOM_BASELINE"
    cu.space_character = spacing
    ob = link(bpy.data.objects.new(name, cu))
    ob.location = loc
    ob.rotation_euler = (math.radians(90), 0, 0)
    ob.data.materials.append(material)
    return ob


def text_width(ob) -> float:
    """World-space width of a text object (evaluated bounding box)."""
    bpy.context.view_layer.update()
    xs = [(ob.matrix_world @ Vector(v)).x for v in ob.bound_box]
    return max(xs) - min(xs)


def render(path: pathlib.Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    bpy.context.scene.render.filepath = str(path)
    bpy.ops.render.render(write_still=True)
    print(f"[osint-design] rendered {path}")


def scaled_copy(src: pathlib.Path, dst: pathlib.Path, width: int, height: int) -> None:
    """Downscale a rendered PNG inside Blender (no ImageMagick dependency)."""
    img = bpy.data.images.load(str(src))
    img.scale(width, height)
    img.filepath_raw = str(dst)
    img.file_format = "PNG"
    img.save()
    print(f"[osint-design] scaled {dst} {width}x{height}")
