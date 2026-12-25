// Places of a case on a plain equirectangular picture (contract E5). World units are hundredths of
// a degree, as in map/world.json: x = longitude + 180, y = 90 - latitude. Values are UNTRUSTED.
export const WORLD = { w: 36000, h: 18000 };
export const OUTLINE_SCALE = 1.2;      // pixels per world unit: about 1 km per pixel, the outlines are much coarser
export const MAX_SCALE = 1000;         // about 1 m per pixel: only the places and the scale bar are drawn by then
const REACH = 34;                      // pixels between two markers that are shown apart

/** {lat, lon, x, y} of a `geo` value "lat,lon", or null. */
export function position(value) {
  const m = /^\s*(-?\d{1,3}(?:\.\d+)?)\s*,\s*(-?\d{1,3}(?:\.\d+)?)\s*$/.exec(String(value));
  const [lat, lon] = m ? [Number(m[1]), Number(m[2])] : [NaN, NaN];
  return Math.abs(lat) <= 90 && Math.abs(lon) <= 180 ? { lat, lon, x: (lon + 180) * 100, y: (90 - lat) * 100 } : null;
}

const word = (v) => (typeof v === 'string' ? v.trim() : '');

/** Every place of the case with what it belongs to: [{id, value, lat, lon, x, y, name, of, time, suspect}]. */
export function places(graph) {
  const of = new Map();
  for (const e of graph.edges.values()) {
    for (const [geo, other] of [[e.dst, e.src], [e.src, e.dst]]) {
      const node = graph.nodes.get(other);
      if (graph.nodes.get(geo)?.type !== 'geo' || !node || node.type === 'geo') continue;
      if (!of.has(geo)) of.set(geo, []);
      if (!of.get(geo).includes(node)) of.get(geo).push(node);
    }
  }
  const out = [];
  for (const n of graph.nodes.values()) {
    const at = n.type === 'geo' && position(n.value);
    if (at) out.push({ id: n.id, value: n.value, ...at, name: word(n.attrs?.name), time: word(n.attrs?.time), suspect: n.attrs?.suspect === true, of: of.get(n.id) || [] });
  }
  return out;
}

export function bounds(list) {
  const xs = list.map((p) => p.x);
  const ys = list.map((p) => p.y);
  const min = (v) => v.reduce((a, b) => Math.min(a, b), Infinity);
  const max = (v) => v.reduce((a, b) => Math.max(a, b), -Infinity);
  return { x0: min(xs), x1: max(xs), y0: min(ys), y1: max(ys) };
}

export const minScale = (size) => Math.min(size.w / WORLD.w, size.h / WORLD.h);

/** View {x, y, k}: the centre in world units and pixels per unit, never past the edge of the world. */
export function clampView(v, size) {
  const k = Math.min(MAX_SCALE, Math.max(minScale(size), v.k));
  const axis = (c, all, px) => { const half = px / 2 / k; return half * 2 >= all ? all / 2 : Math.min(all - half, Math.max(half, c)); };
  return { x: axis(v.x, WORLD.w, size.w), y: axis(v.y, WORLD.h, size.h), k };
}

export const worldView = (size) => clampView({ x: WORLD.w / 2, y: WORLD.h / 2, k: 0 }, size);

/** All of `list` in view, with room around: at least `room` degrees, so that the region is recognisable. */
export function fitView(list, size, room = 24) {
  if (!list.length) return worldView(size);
  const b = bounds(list);
  const w = Math.max((b.x1 - b.x0) * 1.3, room * 100);
  const h = Math.max((b.y1 - b.y0) * 1.3, room * 50);
  return clampView({ x: (b.x0 + b.x1) / 2, y: (b.y0 + b.y1) / 2, k: Math.min(size.w / w, size.h / h) }, size);
}

/** Zoom by `f` with the world point under the pixel (px, py) staying where it is. */
export function zoomAt(v, size, f, px = size.w / 2, py = size.h / 2) {
  const k = Math.min(MAX_SCALE, Math.max(minScale(size), v.k * f));
  const dx = px - size.w / 2;
  const dy = py - size.h / 2;
  return clampView({ x: v.x + dx / v.k - dx / k, y: v.y + dy / v.k - dy / k, k }, size);
}

/** Markers for scale `k`: places closer than REACH pixels share one, at the first of them. */
export function cluster(list, k) {
  const cells = new Map();
  const out = [];
  for (const p of list) {
    const cx = Math.floor((p.x * k) / REACH);
    const cy = Math.floor((p.y * k) / REACH);
    let hit = null;
    for (let i = -1; i <= 1 && !hit; i += 1) {
      for (let j = -1; j <= 1 && !hit; j += 1) {
        hit = (cells.get(`${cx + i},${cy + j}`) || []).find((c) => Math.hypot((c.x - p.x) * k, (c.y - p.y) * k) < REACH);
      }
    }
    if (hit) { hit.items.push(p); continue; }
    const c = { x: p.x, y: p.y, items: [p] };
    const key = `${cx},${cy}`;
    if (!cells.has(key)) cells.set(key, []);
    cells.get(key).push(c);
    out.push(c);
  }
  return out;
}

/** How far the outlines are hidden at scale `k`, 0 to 1: they are off by many kilometres, so they go when that would show. */
export const outlineVeil = (k) => Math.min(1, Math.max(0, Math.log(k / OUTLINE_SCALE) / Math.log(4)));

/** The scale at which `p` has a marker of its own, or null when no zoom can do that. */
export function apartScale(p, list) {
  const d = list.reduce((min, q) => (q.id === p.id ? min : Math.min(min, Math.hypot(q.x - p.x, q.y - p.y))), Infinity);
  const k = (REACH * 1.1) / d;
  return k <= MAX_SCALE ? k : null;
}

/** Would zooming in ever show these places apart? */
export function separable(list) {
  const b = bounds(list);
  return Math.max(b.x1 - b.x0, b.y1 - b.y0) * MAX_SCALE >= REACH;
}

/** Bar for distances from left to right in the middle of the picture: {km, px}, or null for the whole world. */
export function scaleBar(v, size) {
  if (size.h / v.k > 6000) return null;                    // more than 60 degrees high: no single scale is right
  const kmPerPx = (1.1132 * Math.cos(((90 - v.y / 100) * Math.PI) / 180)) / v.k;
  if (Math.abs(90 - v.y / 100) > 87) return null;           // so near to a pole nothing fits "left to right"
  const want = kmPerPx * 110;
  const p = 10 ** Math.floor(Math.log10(want));
  const km = [5, 2, 1].map((x) => x * p).find((x) => x <= want);
  return { km, px: km / kmPerPx, label: km >= 1 ? `${km} km` : `${Math.round(km * 1000)} m` };
}
