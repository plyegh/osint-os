// Places the items of the graph. Made to be fast without a JIT compiler (contract 0.8.0, P2): items with the same
// connections are placed as one block, so the costly part only sees few, large blocks. Same input and seed: same picture.
// Every item is a box that holds its circle and its label; no two boxes of one layout lie on each other.

const ASPECT = 1.75;         // of the canvas: wider than high
const GAP = 26;              // between blocks
const GROUP_GAP = 50;        // between separate groups
const RING = 9;              // up to this many items stand around their centre as a star
const CELL = 90;             // of the table of occupied places

/** Boxes {x, y, hw, hh} by place. */
export class Occupied {
  constructor() { this.cells = new Map(); this.box = null; }

  add(b) {
    for (let i = Math.floor((b.x - b.hw) / CELL); i <= Math.floor((b.x + b.hw) / CELL); i += 1) {
      for (let j = Math.floor((b.y - b.hh) / CELL); j <= Math.floor((b.y + b.hh) / CELL); j += 1) {
        const k = i * 65536 + j;
        const c = this.cells.get(k);
        if (c) c.push(b); else this.cells.set(k, [b]);
      }
    }
    const o = this.box;
    this.box = o ? { x1: Math.min(o.x1, b.x - b.hw), y1: Math.min(o.y1, b.y - b.hh), x2: Math.max(o.x2, b.x + b.hw), y2: Math.max(o.y2, b.y + b.hh) }
      : { x1: b.x - b.hw, y1: b.y - b.hh, x2: b.x + b.hw, y2: b.y + b.hh };
  }

  free(x, y, hw, hh) {
    const o = this.box;
    if (!o || x + hw <= o.x1 || x - hw >= o.x2 || y + hh <= o.y1 || y - hh >= o.y2) return true;
    for (let i = Math.floor((x - hw) / CELL); i <= Math.floor((x + hw) / CELL); i += 1) {
      for (let j = Math.floor((y - hh) / CELL); j <= Math.floor((y + hh) / CELL); j += 1) {
        const c = this.cells.get(i * 65536 + j);
        if (!c) continue;
        for (const b of c) if (Math.abs(b.x - x) < b.hw + hw && Math.abs(b.y - y) < b.hh + hh) return false;
      }
    }
    return true;
  }

  /** The free place nearest to (x, y), looked for in widening rings. */
  near(x, y, hw, hh) {
    if (this.free(x, y, hw, hh)) return { x, y };
    const step = Math.max(24, Math.min(hw, hh));
    for (let r = step, ring = 1; ring < 400; r += step, ring += 1) {
      const n = Math.min(48, 6 * ring);
      for (let i = 0; i < n; i += 1) {
        const a = (2 * Math.PI * i) / n + ring;
        const px = x + r * ASPECT * Math.cos(a);
        const py = y + r * Math.sin(a);
        if (this.free(px, py, hw, hh)) return { x: px, y: py };
      }
    }
    return { x, y: this.box.y2 + hh + GAP };
  }
}

/** `n` places for boxes of one size around (0, 0), nearest first, in rows like bricks; `keep` leaves the middle free. */
function bricks(n, w, h, keep) {
  const out = [];
  const rows = Math.ceil(Math.sqrt((n + 3) * (w / h) / ASPECT)) + 2;
  const cols = Math.ceil((n + 3) / Math.max(1, rows - 2)) + 3;
  for (let j = -rows; j <= rows; j += 1) {
    for (let i = -cols; i <= cols; i += 1) {
      const x = (i + (j & 1 ? 0.5 : 0)) * w;
      const y = j * h;
      if (keep && Math.abs(x) < (keep.w + w) / 2 && Math.abs(y) < (keep.h + h) / 2) continue;
      out.push({ x, y, d: (x * x) / (ASPECT * ASPECT) + y * y });
    }
  }
  out.sort((a, b) => a.d - b.d || a.y - b.y || a.x - b.x);
  return out.slice(0, n);
}

/** Places around a centre: an even star when there are few. */
function star(sizes, centre) {
  const n = sizes.length;
  const w = Math.max(...sizes.map((s) => s.w));
  const h = Math.max(...sizes.map((s) => s.h));
  if (n > RING) return bricks(n, w, h, centre);
  const apart = (a, b, bw, bh) => Math.abs(a.x - b.x) >= bw || Math.abs(a.y - b.y) >= bh;
  for (let r = 100; ; r += 14) {                   // room for the words on a line; one or two stand beside, not above
    const at = sizes.map((_, i) => ({ x: 1.25 * r * Math.cos((2 * Math.PI * i) / n + 0.2), y: r * Math.sin((2 * Math.PI * i) / n + 0.2) }));
    const ok = at.every((p, i) => apart(p, { x: 0, y: 0 }, (w + centre.w) / 2, (h + centre.h) / 2) && at.every((q, j) => j <= i || apart(p, q, w, h)));
    if (ok) return at;
  }
}

function extent(items) {
  let hw = 0;
  let hh = 0;
  for (const b of items) { hw = Math.max(hw, Math.abs(b.x) + b.w / 2); hh = Math.max(hh, Math.abs(b.y) + b.h / 2); }
  return { hw, hh };
}

/** Blocks of one group of connected items: {members: [{i, x, y, w, h}], hw, hh}, and the connections between blocks. */
function blocksOf(ids, near, size) {
  const block = new Map();
  const blocks = [];
  const make = (members) => {
    const b = { members, ...extent(members), links: new Map() };
    members.forEach((m) => block.set(m.i, b));
    blocks.push(b);
  };
  // items that hang on one item only stay around it, items with the same connections stay together
  const leaves = new Map();
  const twins = new Map();
  for (const i of ids) {
    const to = near[i];
    if (to.length === 1 && (near[to[0]].length > 1 || to[0] < i)) {
      if (leaves.has(to[0])) leaves.get(to[0]).push(i); else leaves.set(to[0], [i]);
    } else if (to.length > 1 && to.length <= 6) {
      const k = to.join();
      if (twins.has(k)) twins.get(k).push(i); else twins.set(k, [i]);
    }
  }
  const inLeaves = new Set([...leaves.values()].flat());
  const around = (i) => {
    const own = leaves.get(i) || [];
    const at = own.length ? star(own.map((x) => size[x]), size[i]) : [];
    return [{ i, x: 0, y: 0, ...size[i] }, ...own.map((x, k) => ({ i: x, x: at[k].x, y: at[k].y, ...size[x] }))];
  };
  for (const same of twins.values()) {
    const plain = same.filter((i) => !leaves.has(i));
    if (plain.length < 2) continue;
    const w = Math.max(...plain.map((i) => size[i].w));
    const h = Math.max(...plain.map((i) => size[i].h));
    const at = bricks(plain.length, w, h, null);
    make(plain.map((i, k) => ({ i, x: at[k].x, y: at[k].y, ...size[i] })));
  }
  for (const i of ids) if (!inLeaves.has(i) && !block.has(i)) make(around(i));
  for (const i of ids) {
    const a = block.get(i);
    for (const j of near[i]) {
      const b = block.get(j);
      if (a !== b) a.links.set(b, (a.links.get(b) || 0) + 1);
    }
  }
  return blocks;
}

/** A start that already looks like the result: rings of blocks around the best connected one. */
function rings(blocks) {
  const root = blocks.reduce((a, b) => (b.links.size > a.links.size ? b : a), blocks[0]);
  root.x = 0;
  root.y = 0;
  const seen = new Set([root]);
  let ring = [root];
  let r = Math.hypot(root.hw, root.hh);
  while (ring.length) {
    const next = [];
    for (const b of ring) for (const c of b.links.keys()) if (!seen.has(c)) { seen.add(c); next.push(c); }
    if (!next.length) return;
    const wide = next.map((b) => Math.hypot(b.hw, b.hh));
    const need = wide.reduce((a, b) => a + 2 * b + GAP, 0) / (2 * Math.PI);
    const most = Math.max(...wide);
    const at = Math.max(r + GAP, need * 0.7);
    let turn = 0;
    next.forEach((b, i) => {
      const part = Math.PI * (2 * wide[i] + GAP) / (need * 2 * Math.PI);
      turn += part;
      b.x = 1.2 * at * Math.cos(turn);
      b.y = at * Math.sin(turn);
      turn += part;
    });
    r = at + most;
    ring = next;
  }
}

/** Pull along connections, push between near blocks (table of cells), farther ones as one weight per cell. */
function* relax(blocks, random, ctl) {
  const n = blocks.length;
  const X = Float64Array.from(blocks, (b) => b.x + (random() - 0.5) * 8);
  const Y = Float64Array.from(blocks, (b) => (b.y + (random() - 0.5) * 8) * ASPECT);       // worked out in a square, shown wider than high
  const R = Float64Array.from(blocks, (b) => Math.sqrt(b.hw * b.hh * ASPECT) + GAP / 2);
  const FX = new Float64Array(n);
  const FY = new Float64Array(n);
  const A = [];
  const B = [];
  const at = new Map(blocks.map((b, i) => [b, i]));
  blocks.forEach((b, i) => { for (const c of b.links.keys()) if (at.get(c) > i) { A.push(i); B.push(at.get(c)); } });
  let mean = 0;
  for (let i = 0; i < n; i += 1) mean += R[i] / n;
  const reach = 5 * mean;                     // of the push between single blocks
  const rounds = n < 40 ? 120 : n < 150 ? 70 : n < 500 ? 40 : 24;
  let step = 1.5 * mean;
  const cool = (0.04) ** (1 / rounds);
  for (let round = 0; round < rounds && !ctl.finish; round += 1) {
    FX.fill(0);
    FY.fill(0);
    const cells = new Map();
    for (let i = 0; i < n; i += 1) {
      const k = Math.floor(X[i] / reach) * 65536 + Math.floor(Y[i] / reach);
      let c = cells.get(k);
      if (!c) { c = { cx: Math.floor(X[i] / reach), cy: Math.floor(Y[i] / reach), x: 0, y: 0, m: 0, in: [] }; cells.set(k, c); }
      c.in.push(i);
      c.x += X[i] * R[i];
      c.y += Y[i] * R[i];
      c.m += R[i];
    }
    const list = [...cells.values()];
    for (const c of list) { c.x /= c.m; c.y /= c.m; }
    for (const c of list) {
      for (const d of list) {
        const beside = Math.abs(c.cx - d.cx) <= 1 && Math.abs(c.cy - d.cy) <= 1;
        if (!beside) {
          const dx = c.x - d.x;
          const dy = c.y - d.y;
          const f = (mean * d.m) / (dx * dx + dy * dy);
          for (const i of c.in) { FX[i] += dx * f; FY[i] += dy * f; }
          continue;
        }
        for (const i of c.in) {
          for (const j of d.in) {
            if (j <= i) continue;                       // each pair once
            let dx = X[i] - X[j];
            const dy = Y[i] - Y[j];
            let q = dx * dx + dy * dy;
            if (q < 1) { dx = 1; q = 1; }
            const s = R[i] + R[j];
            const f = q < s * s ? (1.5 * s) / Math.sqrt(q) : (0.5 * s * s) / q;
            const g = f * (q < s * s ? 1 : mean / s);
            FX[i] += dx * g; FY[i] += dy * g; FX[j] -= dx * g; FY[j] -= dy * g;
          }
        }
      }
      yield;
    }
    for (let e = 0; e < A.length; e += 1) {
      const i = A[e];
      const j = B[e];
      const dx = X[j] - X[i];
      const dy = Y[j] - Y[i];
      const d = Math.sqrt(dx * dx + dy * dy) + 0.01;
      const f = (d - R[i] - R[j]) / d;
      const wi = f * Math.min(1, 6 / blocks[i].links.size);
      const wj = f * Math.min(1, 6 / blocks[j].links.size);
      FX[i] += dx * wi; FY[i] += dy * wi; FX[j] -= dx * wj; FY[j] -= dy * wj;
    }
    for (let i = 0; i < n; i += 1) {
      const f = Math.sqrt(FX[i] * FX[i] + FY[i] * FY[i]) + 0.01;
      const m = Math.min(step, 0.5 * f) / f;
      X[i] += FX[i] * m;
      Y[i] += FY[i] * m;
    }
    step *= cool;
    yield;
  }
  blocks.forEach((b, i) => { b.x = X[i]; b.y = Y[i] / ASPECT; });
}

/** Pull everything together as far as blocks hardly touch. */
function* tighten(blocks) {
  const mean = blocks.reduce((a, b) => a + b.hw * b.hh, 0);
  for (const f of [0.35, 0.45, 0.55, 0.65, 0.75, 0.85]) {
    const sorted = [...blocks].sort((a, b) => (a.x * f - a.hw) - (b.x * f - b.hw));
    let over = 0;
    for (let i = 0; i < sorted.length; i += 1) {
      const a = sorted[i];
      for (let j = i + 1; j < sorted.length && sorted[j].x * f - sorted[j].hw < a.x * f + a.hw; j += 1) {
        const b = sorted[j];
        const ox = Math.min(a.hw, b.hw) * 2 - Math.max(0, Math.abs(a.x - b.x) * f - Math.abs(a.hw - b.hw));
        const oy = Math.min(a.hh, b.hh) * 2 - Math.max(0, Math.abs(a.y - b.y) * f - Math.abs(a.hh - b.hh));
        if (ox > 0 && oy > 0) over += ox * oy;
      }
    }
    yield;
    if (over < 0.12 * mean) { for (const b of blocks) { b.x *= f; b.y *= f; } return; }
  }
}

/** Move blocks apart that lie on each other; what is left after some rounds goes to the next free place. */
function* separate(blocks) {
  const sorted = [...blocks];
  for (let round = 0; round < 30; round += 1) {
    let hit = false;
    sorted.sort((a, b) => (a.x - a.hw) - (b.x - b.hw));
    for (let i = 0; i < sorted.length; i += 1) {
      const a = sorted[i];
      for (let j = i + 1; j < sorted.length && sorted[j].x - sorted[j].hw < a.x + a.hw; j += 1) {
        const b = sorted[j];
        const ox = a.hw + b.hw - Math.abs(a.x - b.x);
        const oy = a.hh + b.hh - Math.abs(a.y - b.y);
        if (ox <= 0.5 || oy <= 0.5) continue;
        hit = true;
        if (ox < oy) { const m = (a.x < b.x ? -1 : 1) * (ox / 2 + 1); a.x += m; b.x -= m; } else { const m = (a.y < b.y ? -1 : 1) * (oy / 2 + 1); a.y += m; b.y -= m; }
      }
      if (i % 40 === 39) yield;
    }
    yield;
    if (!hit) return;
  }
  const taken = new Occupied();
  for (const b of [...blocks].sort((a, c) => c.hw * c.hh - a.hw * a.hh)) {
    Object.assign(b, taken.near(b.x, b.y, b.hw, b.hh));
    taken.add({ x: b.x, y: b.y, hw: b.hw, hh: b.hh });
    yield;
  }
}

/** One group of connected items -> [{i, x, y, w, h}] around (0, 0). */
function* placeGroup(ids, near, size, random, ctl) {
  const blocks = blocksOf(ids, near, size);
  rings(blocks);
  yield;
  if (blocks.length > 2) yield* relax(blocks, random, ctl);
  yield* tighten(blocks);
  yield* separate(blocks);
  const out = [];
  let [x1, y1, x2, y2] = [Infinity, Infinity, -Infinity, -Infinity];
  for (const b of blocks) {
    x1 = Math.min(x1, b.x - b.hw); x2 = Math.max(x2, b.x + b.hw); y1 = Math.min(y1, b.y - b.hh); y2 = Math.max(y2, b.y + b.hh);
    for (const m of b.members) out.push({ ...m, x: b.x + m.x, y: b.y + m.y });
  }
  for (const m of out) { m.x -= (x1 + x2) / 2; m.y -= (y1 + y2) / 2; }
  return { items: out, w: x2 - x1, h: y2 - y1 };
}

/** Groups next to each other: each one as high up as it fits. Of some widths the one that is largest on the canvas. */
function* pack(groups) {
  const sorted = [...groups].sort((a, b) => b.h - a.h || b.w - a.w);
  const area = groups.reduce((a, g) => a + (g.w + GROUP_GAP) * (g.h + GROUP_GAP), 0);
  const widest = groups.reduce((a, g) => Math.max(a, g.w), 0) + GROUP_GAP;
  let best = null;
  for (const f of sorted.length > 150 ? [1.1] : [0.7, 0.85, 1, 1.15, 1.3, 1.5, 1.8]) {
    const wide = Math.max(Math.sqrt(area * ASPECT) * f, widest);
    let line = [{ x: 0, y: 0, w: wide }];               // lower edge of what is there, from left to right
    const at = [];
    let [right, low] = [0, 0];
    for (const g of sorted) {
      const w = g.w + GROUP_GAP;
      let [px, py] = [0, Infinity];
      for (let i = 0; i < line.length && line[i].x + w <= wide + 0.5; i += 1) {
        let y = 0;
        for (let j = i; j < line.length && line[j].x < line[i].x + w - 0.5; j += 1) y = Math.max(y, line[j].y);
        if (y < py - 0.5) { px = line[i].x; py = y; }
      }
      at.push([px, py]);
      const [end, low2] = [px + w, py + g.h + GROUP_GAP];
      const next = [];
      for (const l of line) {
        if (l.x < px) next.push({ ...l, w: Math.min(l.w, px - l.x) });
        if (l.x + l.w > end + 0.5) { const x = Math.max(l.x, end); next.push({ x, y: l.y, w: l.x + l.w - x }); }
      }
      line = [...next, { x: px, y: low2, w }].sort((a, b) => a.x - b.x);
      right = Math.max(right, end);
      low = Math.max(low, low2);
    }
    const scale = Math.min(ASPECT / right, 1 / low);
    if (!best || scale > best.scale * 1.02) best = { scale, at };
    yield;
  }
  sorted.forEach((g, i) => { g.x = best.at[i][0] + g.w / 2; g.y = best.at[i][1] + g.h / 2; });
}

const lcg = (seed) => { let s = seed >>> 0; return () => { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; return s / 4294967296; }; };

/**
 * The work as a generator, so that the page can go on in between.
 * nodes: [{id, w, h, x?, y?}]: w, h = box with its label; x, y = where it already is, which it keeps.
 * edges: [{source, target}]. Returns Map id -> {x, y} of the items that were placed now.
 */
export function* placing(nodes, edges, { seed = 1, ctl = {} } = {}) {
  const random = lcg(seed);
  const at = new Map(nodes.map((n, i) => [n.id, i]));
  const sets = nodes.map(() => new Set());
  for (const e of edges) {
    const a = at.get(e.source);
    const b = at.get(e.target);
    if (a === undefined || b === undefined || a === b) continue;
    sets[a].add(b);
    sets[b].add(a);
  }
  const near = sets.map((s) => [...s].sort((a, b) => a - b));
  const size = nodes.map((n) => ({ w: n.w, h: n.h }));
  const fixed = nodes.map((n) => Number.isFinite(n.x) && Number.isFinite(n.y));
  const out = new Map();
  const taken = new Occupied();
  const put = (i, x, y) => { out.set(nodes[i].id, { x, y }); taken.add({ x, y, hw: size[i].w / 2, hh: size[i].h / 2 }); };
  nodes.forEach((n, i) => { if (fixed[i]) taken.add({ x: n.x, y: n.y, hw: n.w / 2, hh: n.h / 2 }); });
  yield;

  const seen = new Uint8Array(nodes.length);
  const groups = [];
  const loose = [];
  for (let s = 0; s < nodes.length; s += 1) {
    if (seen[s]) continue;
    seen[s] = 1;
    const ids = [s];
    for (let k = 0; k < ids.length; k += 1) for (const j of near[ids[k]]) if (!seen[j]) { seen[j] = 1; ids.push(j); }
    const old = ids.filter((i) => fixed[i]);
    if (old.length === ids.length) continue;
    if (ids.length === 1) { loose.push(s); continue; }
    if (old.length < 2) {
      const g = yield* placeGroup(ids, near, size, random, ctl);
      if (!old.length) { groups.push(g); continue; }
      // what was found from the first item stands around it, and it stays where it is
      const me = g.items.find((m) => m.i === old[0]);
      const dx = nodes[old[0]].x - me.x;
      const dy = nodes[old[0]].y - me.y;
      const rest = g.items.filter((m) => m !== me);
      if (rest.every((m) => taken.free(m.x + dx, m.y + dy, m.w / 2, m.h / 2))) { rest.forEach((m) => put(m.i, m.x + dx, m.y + dy)); continue; }
    }
    // next to what they are connected to, outwards from what is there
    const done = new Set(old);
    const wait = [...old];
    for (let k = 0; k < wait.length; k += 1) {
      for (const j of near[wait[k]]) {
        if (done.has(j)) continue;
        done.add(j);
        wait.push(j);
        const known = near[j].filter((i) => fixed[i] || out.has(nodes[i].id)).map((i) => out.get(nodes[i].id) || nodes[i]);
        const p = taken.near(known.reduce((a, q) => a + q.x, 0) / known.length, known.reduce((a, q) => a + q.y, 0) / known.length, size[j].w / 2, size[j].h / 2);
        put(j, p.x, p.y);
      }
      yield;
    }
  }
  if (loose.length) {                               // items without a connection: one tidy block
    const w = Math.max(...loose.map((i) => size[i].w));
    const h = Math.max(...loose.map((i) => size[i].h));
    const cols = Math.max(1, Math.round(Math.sqrt((loose.length * h * 2.5) / w)));
    const rows = Math.ceil(loose.length / cols);
    groups.push({ w: Math.min(cols, loose.length) * w, h: rows * h,
      items: loose.map((i, k) => ({ i, x: ((k % cols) - (Math.min(cols, loose.length) - 1) / 2) * w, y: (Math.floor(k / cols) - (rows - 1) / 2) * h })) });
  }
  if (!taken.box) yield* pack(groups);
  else {
    const mid = { x: (taken.box.x1 + taken.box.x2) / 2, y: (taken.box.y1 + taken.box.y2) / 2 };
    for (const g of groups.sort((a, b) => b.w * b.h - a.w * a.h)) {
      Object.assign(g, taken.near(mid.x, mid.y, (g.w + GROUP_GAP) / 2, (g.h + GROUP_GAP) / 2));
      g.items.forEach((m) => put(m.i, g.x + m.x, g.y + m.y));
      yield;
    }
    return out;
  }
  for (const g of groups) g.items.forEach((m) => put(m.i, g.x + m.x, g.y + m.y));
  return out;
}

const SLICE = 12;            // ms of work before the page gets its turn

/** Runs `placing` in slices. {promise, finish(), cancel()}: finish = soon, with a rougher picture; cancel = the promise gives null. */
export function startLayout(nodes, edges, { seed, slice = SLICE, now = () => performance.now(), later = (f) => setTimeout(f, 0) } = {}) {
  const ctl = { finish: false, cancelled: false };
  const work = placing(nodes, edges, { seed, ctl });
  const promise = new Promise((resolve, reject) => {
    const turn = () => {
      try {
        const until = now() + slice;
        do {
          if (ctl.cancelled) { resolve(null); return; }
          const r = work.next();
          if (r.done) { resolve(r.value); return; }
        } while (now() < until);
        later(turn);
      } catch (e) { reject(e); }
    };
    later(turn);
  });
  return { promise, finish: () => { ctl.finish = true; }, cancel: () => { ctl.cancelled = true; } };
}
