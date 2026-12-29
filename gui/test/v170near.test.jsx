// 1.7.0: the card of a place names the nearest town, as the engine found it in its own list.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Inspector } from '../src/components/Inspector.jsx';
import { facts } from '../src/lib/attrs.js';
import { translate } from '../src/lib/i18n.js';
import { json, mount, tick } from './helpers.jsx';

let view;
afterEach(async () => { await view?.done(); view = null; document.body.innerHTML = ''; });

const JEONJU = { name: 'Jeonju', name_ko: '전주', region: 'Jeonbuk State', region_ko: '전북특별자치도', country: 'KR', km: 0.3 };
const KEHL = { name: 'Kehl', region: 'Baden-Wuerttemberg', country: 'DE', km: 1.2, direction: 'nw', country_unclear: true,
  also: [{ name: 'Strasbourg', region: 'Alsace', country: 'FR', km: 4, direction: 'e' }] };
const said = (lang, near, extra = {}) => facts({ type: 'geo', value: '1,2', attrs: {}, near, ...extra }, (k, v) => translate(lang, k, v), lang)
  .find((f) => f.key === 'near')?.value;

describe('nearest town', () => {
  it('is said in both languages, never as "in"', () => {
    expect(said('en', JEONJU)).toMatch(/^Jeonju \(Jeonbuk State, South Korea\): less than 1 km from its centre\n.*GeoNames/);
    expect(said('ko', JEONJU)).toMatch(/^전주 \(전북특별자치도, 대한민국\): 중심에서 1 km 이내\n.*GeoNames/);
  });
  it('names both countries near a border', () => {
    const [a, b, border] = said('en', KEHL).split('\n');
    expect(a).toBe('Kehl (Baden-Wuerttemberg, Germany): about 1 km north-west of its centre');
    expect(b).toContain('Strasbourg (Alsace, France): about 4 km east');
    expect(border).toContain('country is not certain');
    expect(said('ko', KEHL)).toContain('북서쪽으로 약 1 km');
  });
  it('says when there is none, and nothing without an answer', () => {
    expect(said('en', { none_within_km: 50 })).toBe('No known town within 50 km');
    for (const odd of [undefined, null, 'Jeonju', [], {}, { name: {} }]) expect(said('en', odd)).toBeUndefined();
    expect(said('en', undefined, { attrs: { near: JEONJU } })).toBeUndefined();       // what a source says is not our list
    expect(said('en', JEONJU, { type: 'domain' })).toBeUndefined();
  });
  it('is on the card', async () => {
    globalThis.fetch = vi.fn(async () => json({ id: 'geo:1', type: 'geo', value: '35.824200,127.148000', attrs: {}, sources: [], tags: [], trust: 'untrusted',
      relations: [], evidence: [], notes: [], near: JEONJU }));
    view = await mount(<Inspector caseName="c" entityId="geo:1" modules={[]} onSelect={() => {}} />, 'ko');
    await tick();
    expect(view.host.textContent).toContain('가까운 도시');
    expect(view.host.textContent).toContain('전주 (전북특별자치도, 대한민국)');
  });
});
