// 0.7.0: guides, tools, report, the place in the address. Untrusted text stays text; nothing starts by itself.
import { act } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import App from '../src/App.jsx';
import { ExportSection } from '../src/components/Export.jsx';
import { GuidesPage, noteItems } from '../src/components/Guides.jsx';
import { ReportsPage } from '../src/components/Report.jsx';
import { PAGES } from '../src/components/Shell.jsx';
import { StartScreen } from '../src/components/Start.jsx';
import { ToolsPage } from '../src/components/Tools.jsx';
import { guideState, guidesFor } from '../src/lib/guides.js';
import { translate } from '../src/lib/i18n.js';
import { parsePlace, placeHash } from '../src/lib/place.js';
import { readDraft, SAVE_AFTER, SECTIONS, toggled } from '../src/lib/report.js';
import { ownTools } from '../src/lib/tools.js';
import { click, json, mount, tick, type } from './helpers.jsx';

const EVIL = '<img src=x onerror="window.__pwned=1">';
const en = (k, p) => translate('en', k, p);
let view;
afterEach(async () => { await view?.done(); view = null; window.location.hash = ''; });
const button = (text) => [...document.querySelectorAll('button')].find((b) => b.textContent.trim() === text || b.getAttribute('aria-label') === text);
const choose = (el, value) => act(async () => {
  Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set.call(el, value);
  el.dispatchEvent(new Event('change', { bubbles: true }));
});
const write = (el, value) => act(async () => {
  Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(el, value);
  el.dispatchEvent(new Event('input', { bubbles: true }));
});
/** fetch by 'METHOD /url start'; keeps what was sent. */
function serve(routes) {
  const sent = [];
  globalThis.fetch = vi.fn(async (u, init = {}) => {
    const method = init.method || 'GET';
    sent.push([method, String(u), init.body && JSON.parse(init.body)]);
    const hit = Object.keys(routes).find((k) => `${method} ${u}`.startsWith(k));
    const r = hit ? routes[hit] : [];
    const v = typeof r === 'function' ? r(String(u), init) : r;
    return v instanceof Response ? v : v === null ? new Response(null, { status: 204 }) : json(v);
  });
  return sent;
}
const GUIDE = { id: 'photo-place', title: 'Photo guide', about: 'About', warning: 'Police first', start_types: ['image', 'geo'], steps: [
  { id: 'add', title: 'Add it', help: 'H1', action: { kind: 'add_file' } },
  { id: 'see', title: 'See it', help: 'H2', action: { kind: 'note' } },
  { id: 'map', title: 'Map it', help: 'H3', action: { kind: 'run', type: 'geo', modules: ['media.sun'] } },
  { id: 'think', title: 'Think', help: 'H4', action: null }] };

describe('the place in the address', () => {
  it('goes there and back again', () => {
    const place = { route: 'investigate', sub: '', case: 'case-1', view: 'graph', item: 'url:https://a.b/?q=1&x=#y/한글' };
    expect(parsePlace(placeHash(place))).toEqual(place);
    expect(parsePlace('#/guides/photo-place?case=c')).toMatchObject({ route: 'guides', sub: 'photo-place', case: 'c' });
    // what the shell accepts (studio/shell.py, _PLACE)
    expect(placeHash(place)).toMatch(/^#\/[A-Za-z0-9._~%/?&=:@+,!*'()-]*$/);
  });
  it('believes nothing that is written there', () => {
    expect(parsePlace('#/investigate?case=../x&view=evil&item=').case).toBeNull();
    expect(parsePlace('#/nowhere').route).toBe('cases');
    expect(parsePlace('#/guides/%E0%A4%A').sub).toBe('');
    expect(parsePlace(`#/investigate?case=c&item=${'x'.repeat(5000)}`).item).toBeNull();
    expect(parsePlace('')).toMatchObject({ route: '', case: null });
  });
  it('names nine pages with their keys', () => {
    expect(PAGES.map((p) => p[0])).toEqual(['start', 'cases', 'investigate', 'guides', 'tools', 'evidence', 'timeline', 'reports', 'settings']);
    expect(PAGES.at(-1)[2]).toBe('Alt+9');
  });
});

describe('App', () => {
  const ITEM = 'domain:example.com';
  const start = async (hash, more = {}) => {
    window.innerWidth = 1280;
    window.location.hash = hash;
    const sent = serve({ 'GET /api/prefs': { lang: 'en', lastCase: 'other' }, 'GET /api/cases/c/entities?': [{ id: ITEM, type: 'domain', value: 'example.com', attrs: {}, sources: [] }],
      'GET /api/cases/c/entities/': { id: ITEM, type: 'domain', value: 'example.com', attrs: {}, sources: [] }, 'GET /api/cases/c/graph': { nodes: [], edges: [] },
      'GET /api/cases/c/runs': { live: [], history: [] }, 'GET /api/cases/c/guides': {}, 'GET /api/cases/c/': [], 'GET /api/cases/c': { name: 'c', title: 'Case C', counts: { entities: 1 } },
      'GET /api/cases/gone': () => json({ detail: 'no' }, 404), 'GET /api/cases': [{ name: 'c', title: 'Case C' }], 'GET /api/guides': [GUIDE], ...more });
    view = await mount(<App />);
    await tick(20);
    return sent;
  };
  it('opens the same page, case, tab and item again, and starts nothing', async () => {
    const sent = await start(`#/investigate?case=c&view=table&item=${encodeURIComponent(ITEM)}`);
    expect(view.host.querySelector('.view-switch [aria-selected="true"]').textContent).toBe(en('table.view'));
    expect(view.host.querySelector('.inspector').textContent).toContain('example.com');
    expect(view.host.querySelector('#case-switch').value).toBe('c');
    expect(sent.filter(([m]) => m === 'POST')).toEqual([]);
    await tick(450);
    expect(parsePlace(window.location.hash)).toMatchObject({ case: 'c', view: 'table', item: ITEM });
  });
  it('writes the address when something else is opened', async () => {
    await start('#/investigate?case=c');
    await click([...view.host.querySelectorAll('.view-switch [role=tab]')][3]);
    await tick(450);
    expect(window.location.hash).toBe('#/investigate?case=c&view=table');
    await click(button(`${en('nav.guides')}`) || [...view.host.querySelectorAll('.nav-item')][3]);
    await tick(30);
    expect(window.location.hash).toBe('#/guides?case=c');
  });
  it('ignores a case and an item that are not there', async () => {
    await start('#/reports?case=gone&item=x');
    expect(view.host.querySelector('#case-switch').value).toBe('');
    expect(view.host.querySelector('h1').textContent).toBe(en('cases.title'));
  });
  it('a step of a guide fills the input and names its checks, and there is a way back', async () => {
    const sent = await start('#/guides/photo-place?case=c', { 'GET /api/modules': ['media.sun', 'media.geo_links'].map((name) => ({ name, title: name, description: '', level: 'passive', input_types: ['geo'], available: true })),
      'GET /api/detect': [{ type: 'geo', value: '1,2' }] });
    await tick(30);
    await click(button(en('guide.act.run', { type: 'Location' })));
    const input = view.host.querySelector('.omni input');
    expect(document.activeElement).toBe(input);
    await type(input, '1,2');
    await tick(260);
    expect([...view.host.querySelectorAll('.module-row input')].map((x) => [x.id.split('mod-geo-')[1], x.checked])).toEqual([['media.geo_links', false], ['media.sun', true]]);
    expect(sent.filter(([m]) => m === 'POST')).toEqual([]);
    await click([...view.host.querySelectorAll('.nav-item')][0]);
    await tick(10);
    expect(view.host.querySelector('.guide-line').textContent).toContain('Photo guide');
    await click(button(en('guide.back')));
    await tick(10);
    expect(view.host.querySelector('.guide h1').textContent).toBe('Photo guide');
  });
});

describe('guides', () => {
  const props = { onOpen: () => {}, onAction: () => {}, onNewCase: () => {}, onNoted: () => {}, toast: () => {}, nodes: new Map() };
  it('count only the steps that exist', () => {
    expect(guideState(GUIDE, { add: { done: true }, old: { done: true }, see: { done: false } })).toEqual({ n: 1, total: 4, next: 'see' });
    expect(guidesFor([GUIDE], ['geo'])).toEqual([GUIDE]);
    expect(guidesFor([GUIDE], ['phone'])).toEqual([]);
  });
  it('tick a step in the case, and take the tick back when it was not saved', async () => {
    let ok = true;
    const sent = serve({ 'GET /api/guides': [GUIDE], 'GET /api/cases/c/guides': { 'photo-place': { add: { done: true, ts: 1 } } }, 'PUT ': () => (ok ? null : json({ detail: 'x' }, 500)) });
    view = await mount(<GuidesPage id="photo-place" caseName="c" caseTitle={EVIL} {...props} />);
    await tick();
    const boxes = () => [...view.host.querySelectorAll('.guide-step input')];
    expect(boxes().map((b) => b.checked)).toEqual([true, false, false, false]);
    expect(view.host.querySelector('[aria-current="step"] h2').textContent).toContain('See it');
    expect(view.host.textContent).toContain('Police first');
    expect(view.host.textContent).toContain(EVIL);
    await click(boxes()[1]);
    expect(sent.at(-1)).toEqual(['PUT', '/api/cases/c/guides/photo-place/see', { done: true }]);
    expect(boxes()[1].checked).toBe(true);
    ok = false;
    await click(boxes()[2]);
    await tick();
    expect(boxes()[2].checked).toBe(false);
    expect(view.host.querySelector('[role=alert]').textContent).toBe(en('guide.tickFailed'));
  });
  it('can be read without a case; what needs one offers to make it', async () => {
    serve({ 'GET /api/guides': [GUIDE] });
    const onNewCase = vi.fn();
    view = await mount(<GuidesPage id="photo-place" caseName={null} {...props} onNewCase={onNewCase} />);
    await tick();
    expect(view.host.querySelector('.guide-step input').disabled).toBe(true);
    await click(button(en('guide.act.note')));
    expect(onNewCase).toHaveBeenCalledWith('Photo guide');
  });
  it('a note in an empty case makes the item it is about', async () => {
    const sent = serve({ 'GET /api/guides': [GUIDE], 'GET /api/cases/c/guides': {}, 'GET /api/detect': [{ type: 'username', value: 'x' }, { type: 'geo', value: 'x' }], 'POST ': () => json({ id: 'geo:x' }, 201) });
    const onNoted = vi.fn();
    view = await mount(<GuidesPage id="photo-place" caseName="c" {...props} onNoted={onNoted} />);
    await tick();
    await click(button(en('guide.act.note')));
    await type(document.querySelector('#gn-value'), 'x');
    await tick(230);
    expect(document.querySelector('#gn-type').value).toBe('geo');         // the kind this guide is about wins
    await write(document.querySelector('#gn-text'), 'seen here');
    await click(button(en('common.save')));
    expect(sent.at(-1)).toEqual(['POST', '/api/cases/c/entities', { type: 'geo', value: 'x', note: 'seen here' }]);
    expect(onNoted).toHaveBeenCalled();
  });
  it('offers what the investigator added first', () => {
    const nodes = new Map([['a', { id: 'a', type: 'hash' }], ['b', { id: 'b', type: 'ip', trust: 'untrusted' }], ['c', { id: 'c', type: 'domain', trust: 'analyst' }]]);
    expect(noteItems(nodes).map((n) => n.id)).toEqual(['c', 'b']);
    // typed in, but by an AI
    const typed = new Map([['x', { id: 'x', type: 'ip', trust: 'untrusted', sources: ['input'] }], ['y', { id: 'y', type: 'ip', trust: 'untrusted', sources: ['ai'] }], ...nodes]);
    expect(noteItems(typed).map((n) => n.id)).toEqual(['c', 'x', 'y', 'b']);
  });
  it('the start screen leads to the guides that fit the tile', async () => {
    serve({ 'GET /api/guides': [GUIDE, { ...GUIDE, id: 'contact', title: 'Phone guide', start_types: ['phone'] }] });
    const onGuide = vi.fn();
    view = await mount(<StartScreen onChoose={() => {}} onPickFile={() => {}} onGuide={onGuide} />);
    await tick();
    expect(button('Photo guide')).toBeUndefined();
    await click(view.host.querySelector('[data-tile=phone]'));
    expect(button('Photo guide')).toBeUndefined();
    await click(button('Phone guide'));
    expect(onGuide).toHaveBeenCalledWith('contact');
  });
});

describe('tools', () => {
  const own = [{ name: 'media.sun', title: 'Sun', title_ko: '태양', description: '', level: 'passive', input_types: ['geo'], available: true },
    { name: 'media.exif', title: 'EXIF', description: '', level: 'passive', input_types: ['image', 'file'], available: true },
    { name: 'infra.web', title: 'Web', description: '', level: 'direct', input_types: ['domain'], available: true },
    { name: 'infra.gone', title: 'Gone', description: '', level: 'passive', input_types: ['domain'], available: false, reason: 'no program' }];
  const item = { id: 't1', name: EVIL, url: 'https://tool.example/', description: EVIL, kind: 'github', flags: ['paid', 'registration'] };
  const catalog = { total: 61, items: [item, { ...item, id: 't2', name: 'Bad link', url: 'javascript:alert(1)', flags: [] }], groups: { photo: 3, map: 2 } };
  const props = { group: '', word: '', modules: own, ceiling: 'passive', caseName: 'c', caseTitle: 'C', onGroup: () => {}, onWord: () => {}, onRun: () => {}, onPickFile: () => {},
    onOpenExternal: () => {}, onNewCase: () => {}, onAdded: () => {}, toast: () => {} };
  it('finds our own checks in both languages and by what they take', () => {
    expect(ownTools(own, '', '태양', 'en').map((m) => m.name)).toEqual(['media.sun']);
    expect(ownTools(own, 'domain', '', 'en').map((m) => m.name)).toEqual(['infra.web', 'infra.gone']);
    expect(ownTools(own, '', 'nothing like it', 'en')).toEqual([]);
  });
  it('puts ours first and shows other people’s text only as text', async () => {
    serve({ 'GET /api/catalog': catalog });
    const onRun = vi.fn();
    const onOpenExternal = vi.fn();
    view = await mount(<ToolsPage {...props} onRun={onRun} onOpenExternal={onOpenExternal} />);
    await tick(5);
    expect([...view.host.querySelectorAll('h2')].map((h) => h.textContent)).toEqual([en('tools.own'), en('tools.external')]);
    expect(view.host.querySelector('img')).toBeNull();
    expect(view.host.textContent).toContain(EVIL);
    for (const w of [en('tools.paid'), en('tools.signup'), en('tools.missing'), en('sugg.above')]) expect(view.host.textContent).toContain(w);
    expect(button(en('tools.openName', { name: 'Bad link' })).disabled).toBe(true);
    await click(button(`${en('tools.run')}: Sun`));
    expect(onRun).toHaveBeenCalledWith(['geo'], ['media.sun']);
    await click(button(en('tools.openName', { name: EVIL })));
    expect(onOpenExternal).toHaveBeenCalledWith('https://tool.example/');
  });
  it('asks the server with the filters and adds the next page', async () => {
    const catalog2 = { ...catalog };
    const sent = serve({ 'GET /api/catalog': () => catalog2 });
    view = await mount(<ToolsPage {...props} group="map" word="street" />);
    await tick(270);
    await click(view.host.querySelector('.tools-filters input'));
    await choose(view.host.querySelector('#tools-kind'), 'web');
    await tick(270);
    expect(Object.fromEntries(new URLSearchParams(sent.at(-1)[1].split('?')[1]))).toEqual({ offset: '0', limit: '60', q: 'street', group: 'map', free: 'true', kind: 'web' });
    catalog2.items = [{ ...item, id: 't3' }];
    await click(button(en('tools.more')));
    expect(sent.at(-1)[1]).toContain('offset=2');
    expect(view.host.querySelectorAll('.tool-list[aria-busy] .tool-row')).toHaveLength(3);
  });
  it('adds what was found with its address and note', async () => {
    let answer = () => json({ detail: 'x', code: 'bad_value', type: 'email' }, 422);
    const sent = serve({ 'GET /api/catalog': catalog, 'GET /api/detect': [{ type: 'email', value: 'a@b.c' }], 'POST ': () => answer() });
    const onAdded = vi.fn();
    view = await mount(<ToolsPage {...props} onAdded={onAdded} />);
    await tick(5);
    await click(button(en('tools.addName', { name: EVIL })));
    await type(document.querySelector('#fd-value'), 'a@b.c');
    await tick(230);
    expect(document.querySelector('#fd-type').value).toBe('email');
    await type(document.querySelector('#fd-url'), 'javascript:alert(1)');
    expect(button(en('found.save')).disabled).toBe(true);
    await type(document.querySelector('#fd-url'), 'https://tool.example/hit');
    await write(document.querySelector('#fd-note'), 'same logo');
    await click(button(en('found.save')));
    expect(document.querySelector('.dialog [role=alert]').textContent).toBe(en('bad.email'));
    answer = () => json({ id: 'email:a@b.c' }, 201);
    await click(button(en('found.save')));
    expect(sent.at(-1)).toEqual(['POST', '/api/cases/c/entities', { type: 'email', value: 'a@b.c', note: 'same logo', source_url: 'https://tool.example/hit' }]);
    expect(onAdded).toHaveBeenCalled();
    expect(document.querySelector('.dialog')).toBeNull();
  });
  it('never picks the type of an identity number by itself', async () => {
    serve({ 'GET /api/catalog': catalog, 'GET /api/detect': [{ type: 'keyword', value: '1', sensitive: true }] });
    view = await mount(<ToolsPage {...props} />);
    await tick(5);
    await click(button(en('tools.addName', { name: EVIL })));
    await type(document.querySelector('#fd-value'), '1');
    await tick(230);
    expect(document.querySelector('#fd-type').value).toBe('');
    expect(button(en('found.save')).disabled).toBe(true);
  });
});

describe('report', () => {
  const DRAFT = { title: 'T', author: '', summary: 'S', sections: ['summary', 'findings'], appendix: [], mask: [] };
  it('reads only what it knows, in the order of the report', () => {
    expect(readDraft({ sections: ['method', 'evil', 'summary'], mask: 'x' })).toEqual({ title: '', author: '', summary: '', sections: ['summary', 'method'], appendix: [], mask: [] });
    expect(readDraft(null).sections).toEqual(SECTIONS);
    expect(toggled(SECTIONS, ['method'], 'summary')).toEqual(['summary', 'method']);
  });
  it('saves the draft by itself and sends the same options', async () => {
    const sent = serve({ 'GET /api/cases/c/report/draft': DRAFT, 'PUT ': null, 'POST ': { path: `/x/${EVIL}`, url: '/api/cases/c/reports/r.html', masked: ['phones'], sha256: 'a'.repeat(64) } });
    view = await mount(<ReportsPage caseName="c" caseTitle="C" findings={[{ kind: 'date', status: 'confirmed' }, { kind: 'date', status: 'open' }, { kind: 'module_failed', status: 'open' }]} />);
    await tick();
    expect(view.host.textContent).toContain(en('rep.basis.open', { n: 1 }));
    expect(view.host.textContent).toContain(en('rep.mask.hint'));          // what is not hidden is said before
    await write(view.host.querySelector('#rep-summary'), 'My conclusion');
    await click([...view.host.querySelectorAll('.check')].find((l) => l.textContent.includes(en('rep.mask.phones'))).querySelector('input'));
    expect(sent.some(([m]) => m === 'PUT')).toBe(false);
    await tick(SAVE_AFTER + 50);
    const saved = { ...DRAFT, summary: 'My conclusion', mask: ['phones'] };
    expect(sent.filter(([m]) => m === 'PUT')).toEqual([['PUT', '/api/cases/c/report/draft', saved]]);
    expect(view.host.querySelector('.draft-state').textContent).toContain(en('rep.draft.saved'));
    await click(button(en('rep.export')));
    await tick();
    expect(sent.find(([m]) => m === 'POST')).toEqual(['POST', '/api/cases/c/report?lang=en', { format: 'html', options: saved }]);
    const done = view.host.querySelector('.report-done');
    expect(document.activeElement).toBe(done);
    expect(done.textContent).toContain(en('rep.doneMasked'));
    expect(done.querySelector('a').getAttribute('href')).toBe('/api/cases/c/reports/r.html');
    expect(view.host.querySelector('img')).toBeNull();
    await write(view.host.querySelector('#rep-summary'), 'Changed');
    expect(view.host.querySelector('.report-done')).toBeNull();            // the file is older than the text now
  });
  it('sends what is still waiting when the page is left', async () => {
    const sent = serve({ 'GET /api/cases/c/report/draft': DRAFT, 'PUT ': null });
    view = await mount(<ReportsPage caseName="c" />);
    await tick();
    await write(view.host.querySelector('#rep-summary'), 'late');
    await view.done();
    view = null;
    await tick();
    expect(sent.at(-1)[2].summary).toBe('late');
  });
  it('says when the draft was not saved, and tries again', async () => {
    let ok = false;
    const sent = serve({ 'GET /api/cases/c/report/draft': DRAFT, 'PUT ': () => (ok ? null : json({ detail: 'disk' }, 500)) });
    view = await mount(<ReportsPage caseName="c" />);
    await tick();
    await write(view.host.querySelector('#rep-summary'), 'again');
    await tick(SAVE_AFTER + 50);
    expect(view.host.textContent).toContain(en('rep.draft.failed'));
    ok = true;
    await click(button(en('common.retry')));
    await tick();
    expect(sent.at(-1)[2].summary).toBe('again');
    expect(view.host.textContent).toContain(en('rep.draft.saved'));
  });
  it('shows no empty form when the draft could not be read', async () => {
    serve({ 'GET /api/cases/c/report/draft': () => json({ detail: 'x' }, 500) });
    view = await mount(<ReportsPage caseName="c" />);
    await tick();
    expect(view.host.querySelector('#rep-summary')).toBeNull();
    expect(view.host.textContent).toContain(en('rep.draft.load'));
  });
});

it('the export has its words without the report page', async () => {
  serve({});
  view = await mount(<ExportSection caseName="c" hasPlaces />);
  expect(view.host.textContent).not.toMatch(/exp\./);
});
