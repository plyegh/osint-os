// What the graph view works out without the drawing library: search, and which labels have room.

/** Items whose value holds `q` (lower case): the same value first, then those that begin with it, then the others. */
export function findHits(nodes, q) {
  const rank = (v) => (v === q ? 0 : v.startsWith(q) ? 1 : v.includes(q) ? 2 : 3);
  return [...nodes].map((n) => [rank(String(n.value).toLowerCase()), n]).filter(([r]) => r < 3).sort((a, b) => a[0] - b[0]).map(([, n]) => n);
}

export const DRAWN = 10_000;       // more would keep the window busy for half a minute
/** `graph` with at most `most` items, those with the most connections. */
export function mostConnected(graph, most = DRAWN) {
  if (graph.nodes.size <= most) return graph;
  const n = new Map();
  for (const e of graph.edges.values()) for (const id of [e.src, e.dst]) n.set(id, (n.get(id) || 0) + 1);
  const keep = [...graph.nodes].sort((a, b) => (n.get(b[0]) || 0) - (n.get(a[0]) || 0)).slice(0, most);
  return { ...graph, nodes: new Map(keep) };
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
