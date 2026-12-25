// The light appearance replaces every colour token and stays readable (WCAG AA) on every surface.
import { readFileSync } from 'node:fs';
import { expect, it } from 'vitest';

const read = (f) => Object.fromEntries([...readFileSync(f, 'utf8').matchAll(/(--color-[\w-]+):\s*(#[0-9a-f]+)/gi)].map((m) => [m[1], m[2].toLowerCase()]));
const dark = read('../docs/design/tokens.css');
const light = read('src/theme-light.css');
const lum = (h) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16) / 255).map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4))
  .reduce((s, c, i) => s + c * [0.2126, 0.7152, 0.0722][i], 0);
const contrast = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };

it('has every colour of the design tokens', () => {
  expect(Object.keys(light).sort()).toEqual(Object.keys(dark).sort());
});
it('is readable', () => {
  const text = Object.keys(light).filter((k) => /-(text-(primary|secondary|muted|link)|accent-text|trust-\w+)$|-entity-|-(status|level)-[a-z]+$/.test(k));
  expect(text.length).toBeGreaterThan(30);
  for (const k of text) for (const s of ['canvas', 'surface-1', 'surface-2', 'surface-3', 'inset']) expect([k, s, contrast(light[k], light[`--color-bg-${s}`]) >= 4.5]).toEqual([k, s, true]);
  expect(contrast(light['--color-accent-default'], light['--color-accent-contrast'])).toBeGreaterThan(4.5);
  expect(contrast(light['--color-border-strong'], light['--color-bg-inset'])).toBeGreaterThan(3);
});
it('shows borders, coasts and places of the map on its land', () => {
  for (const c of [dark, light]) for (const k of ['--color-graph-edge-hover', '--color-accent-default']) expect(contrast(c[k], c['--color-border-default'])).toBeGreaterThan(3);
});
