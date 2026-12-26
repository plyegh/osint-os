// What the graph view works out without the drawing library: search, and which labels have room.

/** Items whose value holds `q` (lower case): the same value first, then those that begin with it, then the others. */
export function findHits(nodes, q) {
  const rank = (v) => (v === q ? 0 : v.startsWith(q) ? 1 : v.includes(q) ? 2 : 3);
  return [...nodes].map((n) => [rank(String(n.value).toLowerCase()), n]).filter(([r]) => r < 3).sort((a, b) => a[0] - b[0]).map(([, n]) => n);
}

/** Ids of the labels that do not cover each other, the first ones first. `boxes`: [{id, x, y, w}] with the place of the item, `size` of the letters. */
export function labelsThatFit(boxes, size) {
  const out = [];
  const h = size * 1.4;
  for (const b of boxes) {
    if (out.every((o) => Math.abs(o.x - b.x) >= (o.w + b.w) / 2 + size / 2 || Math.abs(o.y - b.y) >= h)) out.push(b);
  }
  return out.map((b) => b.id);
}
