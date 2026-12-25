// Every string exists in both languages, every key used in the code exists, nothing is left over.
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { STRINGS, translate } from '../src/lib/i18n.js';
import '../src/lib/strings-pages.js';

const SRC = join(process.cwd(), 'src');
const files = (dir, ext) => readdirSync(dir, { recursive: true }).map((f) => join(dir, String(f))).filter((f) => ext.test(f));
const code = files(SRC, /\.jsx?$/).filter((f) => !/(i18n|strings-pages)\.js$/.test(f)).map((f) => readFileSync(f, 'utf8')).join('\n');
// `err.code.${x}`, `sec.${x}`: keys built from a prefix
const prefixes = [...code.matchAll(/`([a-z][\w-]*\.[\w.-]*)\$\{/g)].map((m) => m[1]);

describe('strings', () => {
  it('have the same keys and placeholders in both languages', () => {
    expect(Object.keys(STRINGS.ko).sort()).toEqual(Object.keys(STRINGS.en).sort());
    const names = (s) => [...new Set([...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]))].sort().join();
    for (const k of Object.keys(STRINGS.en)) expect([k, names(STRINGS.ko[k])]).toEqual([k, names(STRINGS.en[k])]);
  });
  it('exist for every key used, and every key is used', () => {
    const used = new Set([...code.matchAll(/'([a-z]\w*(?:\.[\w-]+)*)'/g)].map((m) => m[1]));
    const missing = [...code.matchAll(/\bt\('([^']+)'/g)].map((m) => m[1]).filter((k) => !(k in STRINGS.en));
    expect(missing).toEqual([]);
    expect(Object.keys(STRINGS.en).filter((k) => !used.has(k) && !prefixes.some((p) => k.startsWith(p)))).toEqual([]);
  });
  it('use the singular for one, only in our own words', () => {
    expect(translate('en', 'run.passive', { n: 1 })).toBe('Start · 1 check');
    expect(translate('en', 'run.passive', { n: 21 })).toBe('Start · 21 checks');
    expect(translate('en', 'finding.date', { value: '1 items' })).toBe('Date: 1 items');
  });
  it('show no Korean particle glued to a placeholder', () => {
    const bad = Object.entries(STRINGS.ko).filter(([, s]) => /\}(을|를|은|는|이|가|와|과|으로|로)(?=[\s.,]|$)/.test(s));
    expect(bad).toEqual([]);
  });
});
