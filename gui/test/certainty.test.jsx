// How sure a connection between two profiles is: in the details of an item and at a line of the graph.
import { act } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { GraphView } from '../src/components/Graph.jsx';
import { Inspector } from '../src/components/Inspector.jsx';
import { facts } from '../src/lib/attrs.js';
import { certaintyOf } from '../src/lib/certainty.js';
import { STRINGS } from '../src/lib/i18n.js';
import { click, json, mount, tick } from './helpers.jsx';

const stage = vi.hoisted(() => ({ cy: null }));
vi.mock('cytoscape', async (original) => {
  const real = (await original()).default;
  return { default: ({ container, ...o }) => {
    const cy = real({ ...o, headless: true, styleEnabled: true });
    cy.width = () => 1200;
    cy.height = () => 680;
    stage.cy = cy;
    return cy;
  } };
});

let view;
afterEach(async () => { await view?.done(); view = null; });
const none = () => {};
const PAGE = 'url:https://a.example/';
const GH = 'account:https://github.com/gil';
const X = 'account:https://x.com/<b>other</b>';
const relations = [
  { id: 'r1', src: PAGE, dst: GH, kind: 'mentions', source: 'person.own_page', ts: 50, attrs: { certainty: 'both_ways' } },
  { id: 'r2', src: PAGE, dst: X, kind: 'mentions', source: 'person.own_page', ts: 50, attrs: { certainty: 'one_way' } },
  { id: 'r3', src: PAGE, dst: 'domain:c.example', kind: 'mentions', source: 'm', ts: 50, attrs: { certainty: '<img src=x>' } },
];
const ent = { id: PAGE, type: 'url', value: 'https://a.example/', attrs: { named_by_account: 'https://github.com/gil' }, sources: [], relations, notes: [], evidence: [] };

it('knows two values and nothing else', () => {
  expect(relations.map(certaintyOf)).toEqual(['both_ways', 'one_way', '']);
  for (const certainty of [['both_ways'], { toString: () => 'one_way' }, 'toString', '__proto__', 1, null]) expect(certaintyOf({ attrs: { certainty } })).toBe('');
  expect(certaintyOf({})).toBe('');
});

for (const lang of ['en', 'ko']) {
  const s = STRINGS[lang];
  describe(`how sure a connection is (${lang})`, () => {
    const inspector = (props) => mount(<Inspector caseName="c" entityId={PAGE} modules={[]} onSelect={none} {...props} />, lang);
    it('is said at each connection in the details, and explained once', async () => {
      globalThis.fetch = vi.fn(async () => json(ent));
      view = await inspector();
      await tick();
      expect([...view.host.querySelectorAll('.rel-group li')].map((li) => li.querySelector('.sure')?.textContent)).toEqual([`↔ ${s['sure.both_ways']}`, `→ ${s['sure.one_way']}`, undefined]);
      expect([...view.host.querySelectorAll('.sure-note')].map((p) => p.textContent)).toEqual([s['sure.both_ways.hint'], s['sure.one_way.hint']]);
      expect(view.host.querySelector('.rel-group img, .rel-group b')).toBe(null);
    });
    it('of an imported case is the word of its sender', async () => {
      globalThis.fetch = vi.fn(async () => json(ent));
      view = await inspector({ imported: { at: 100 } });
      await tick();
      expect(view.host.querySelector('.insp-more').textContent).toContain(s['media.fromSender']);
    });
    it('is explained at the line that was clicked in the graph', async () => {
      globalThis.fetch = vi.fn(async () => json(ent));
      const onSelect = vi.fn();
      const nodes = new Map([PAGE, GH, X].map((id) => [id, { id, type: id.split(':')[0], value: id.slice(id.indexOf(':') + 1), trust: 'untrusted' }]));
      const edges = new Map(relations.slice(0, 2).map(({ id, src, dst, kind }) => [id, { id, src, dst, kind }]));
      view = await mount(<GraphView caseName="c" graph={{ nodes, edges }} selected={null} onSelect={onSelect} onOpenInspector={none} onPivot={none} modules={[]} />, lang);
      await tick(50);
      const tap = async (id) => { await act(async () => { stage.cy.getElementById(id).emit('tap'); }); await tick(); };
      await tap('r2');
      const card = () => view.host.querySelector('.line-card');
      expect(card().textContent).toContain(s['sure.one_way.hint']);
      expect(card().textContent).toContain('<b>other</b>');
      await tap('r1');
      expect(card().textContent).toContain(s['sure.both_ways.hint']);
      expect(card().textContent).not.toContain(s['sure.one_way']);
      expect(stage.cy.edges('.shown').map((e) => e.id())).toEqual(['r1']);
      await click(card().querySelectorAll('.entity-chip')[1]);
      expect(onSelect).toHaveBeenCalledWith(GH);
      expect(card()).toBe(null);
    });
    it('names the account that led to a page', () => {
      expect(facts(ent, (k) => k, lang)).toEqual([{ key: 'namedBy', value: 'https://github.com/gil' }]);
      expect(s['fact.namedBy']).toBeTruthy();
    });
  });
}
