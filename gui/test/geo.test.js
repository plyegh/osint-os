// Map arithmetic: places, markers, zoom limits; and the outlines file itself.
import { describe, expect, it } from 'vitest';
import { apartScale, clampView, cluster, fitView, MAX_SCALE, outlineVeil, OUTLINE_SCALE, places, position, scaleBar, separable, WORLD, worldView, zoomAt } from '../src/lib/geo.js';
import world from '../src/map/world.json';

const size = { w: 900, h: 600 };
const pt = (id, lat, lon) => ({ id, ...position(`${lat},${lon}`) });

describe('position', () => {
  it('reads "lat,lon" and nothing else', () => {
    expect(position('37.5665,126.978')).toMatchObject({ lat: 37.5665, lon: 126.978, y: 5243.35 });
    for (const bad of ['', '91,0', '0,181', 'a,b', '1', '1,2,3', '1e3,2', null]) expect(position(bad)).toBeNull();
  });
});

describe('places', () => {
  it('names a place by what it belongs to and leaves out broken values', () => {
    const nodes = new Map([['geo:1,2', { id: 'geo:1,2', type: 'geo', value: '1,2', attrs: { time: '2026', name: { x: 1 } } }], ['geo:x', { id: 'geo:x', type: 'geo', value: 'x' }],
      ['image:a.jpg', { id: 'image:a.jpg', type: 'image', value: 'a.jpg' }]]);
    const edges = new Map([['1', { src: 'image:a.jpg', dst: 'geo:1,2', kind: 'located_at' }], ['2', { src: 'geo:1,2', dst: 'image:a.jpg', kind: 'x' }]]);
    const out = places({ nodes, edges });
    expect(out).toHaveLength(1);
    expect(out[0]).toMatchObject({ name: '', time: '2026', suspect: false });
    expect(out[0].of.map((n) => n.value)).toEqual(['a.jpg']);
  });
});

describe('view', () => {
  it('never shows more than the world nor zooms in without end', () => {
    expect(worldView(size)).toMatchObject({ x: 18000, y: 9000, k: 900 / 36000 });
    expect(clampView({ x: -5, y: 1e9, k: 1 }, size)).toEqual({ x: 450, y: WORLD.h - 300, k: 1 });
    expect(zoomAt(worldView(size), size, 1e9).k).toBe(MAX_SCALE);
    expect(fitView([], size)).toEqual(worldView(size));
    // one place: a region that can be recognised, not a dot in an empty field
    expect(size.w / fitView([pt('a', 37, 127)], size).k).toBeGreaterThanOrEqual(2400);
  });
  it('keeps the point under the pointer when zooming', () => {
    const v = { x: 18000, y: 9000, k: 0.1 };
    const at = (u) => u.x + (100 - size.w / 2) / u.k;
    expect(at(zoomAt(v, size, 2, 100, 300))).toBeCloseTo(at(v), 6);
  });
  it('has a scale only where one is right', () => {
    expect(scaleBar(worldView(size), size)).toBeNull();
    const b = scaleBar({ x: 30000, y: 9000, k: 1 }, size);        // equator: 1.1132 km per pixel
    expect(b.km).toBe(100);
    expect(b.px).toBeCloseTo(100 / 1.1132, 3);
    expect(scaleBar({ x: 30000, y: 9000, k: 100 }, size).label).toBe('1 km');
    expect(scaleBar({ x: 30000, y: 9000, k: MAX_SCALE }, size).label).toBe('100 m');
    expect(scaleBar({ x: 30000, y: 10, k: 100 }, size)).toBeNull();
  });
  it('hides the outlines before their errors show', () => {
    expect([outlineVeil(0.1), outlineVeil(OUTLINE_SCALE), outlineVeil(OUTLINE_SCALE * 4), outlineVeil(MAX_SCALE)]).toEqual([0, 0, 1, 1]);
  });
});

describe('markers', () => {
  it('join what is close, keep every place and never overlap', () => {
    const list = Array.from({ length: 3000 }, (_, i) => pt(`p${i}`, 35 + (i % 60) / 100, 129 + Math.floor(i / 60) / 50));
    for (const k of [0.025, 0.2, 1.2]) {
      const c = cluster(list, k);
      expect(c.reduce((n, m) => n + m.items.length, 0)).toBe(3000);
      for (const a of c) for (const b of c) if (a !== b) expect(Math.hypot((a.x - b.x) * k, (a.y - b.y) * k)).toBeGreaterThanOrEqual(33.9);
    }
    expect(separable(list)).toBe(true);
    expect(separable([pt('a', 1, 1), pt('b', 1, 1)])).toBe(false);
    const [hall, station] = [pt('a', 37.5665, 126.978), pt('b', 37.5547, 126.9707)];
    expect(cluster([hall, station], apartScale(hall, [hall, station]))).toHaveLength(2);
    expect(apartScale(hall, [hall, pt('c', 37.5665, 126.978)])).toBeNull();
  });
});

it('the outlines are path data only and small', () => {
  expect(JSON.stringify(world).length).toBeLessThan(120_000);
  for (const k of ['land', 'borders', 'disputed']) expect(world[k]).toMatch(/^[Mlz\d -]+$/);
  expect(world.source).toContain('f1890d9f152c896d250a77557a5751a93d494776');
});
