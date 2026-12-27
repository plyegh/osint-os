// 0.9.0: one line for everything that is started, drafts, words for both ends of a connection, neutral verdicts,
// where the keyboard goes, removing and deleting, the finished report.
import { readFileSync } from 'node:fs';
import { act, useState } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import App from '../src/App.jsx';
import { FindingsView } from '../src/components/Findings.jsx';
import { GraphView, incomingLabel, relationLabel, TableView } from '../src/components/Graph.jsx';
import { MapView } from '../src/components/Map.jsx';
import { Inspector } from '../src/components/Inspector.jsx';
import { EvidencePage } from '../src/components/Pages.jsx';
import { DeleteCaseDialog, RemoveItemDialog, wordToType } from '../src/components/Remove.jsx';
import { ReportsPage } from '../src/components/Report.jsx';
import { RunHistory } from '../src/components/RunLog.jsx';
import { RunResults } from '../src/components/RunResults.jsx';
import { SettingsPage } from '../src/components/Settings.jsx';
import { facts } from '../src/lib/attrs.js';
import { anyDraft, dropDrafts } from '../src/lib/drafts.js';
import { problem } from '../src/lib/errors.js';
import { guardFocus } from '../src/lib/focus.js';
import { translate } from '../src/lib/i18n.js';
import { createQueue } from '../src/lib/queue.js';
import { checkResults, newRun, notesIncomplete, noteWords, reduceRun, spellings } from '../src/lib/run.js';
import { click, json, key, mount, tick, type } from './helpers.jsx';

// the real library without a canvas
const stage = vi.hoisted(() => ({ cy: null }));
vi.mock('cytoscape', async (original) => {
  const real = (await original()).default;
  return { default: ({ container, ...o }) => { stage.cy = real({ ...o, headless: true, styleEnabled: true }); return stage.cy; } };
});

const en = (k, p) => translate('en', k, p);
const none = () => {};
let view;
afterEach(async () => { await view?.done(); view = null; window.location.hash = ''; dropDrafts('c'); dropDrafts('d'); document.body.innerHTML = ''; });
const button = (text, root = document) => [...root.querySelectorAll('button')].find((b) => b.textContent.trim() === text || b.getAttribute('aria-label') === text);
const write = (el, value) => act(async () => {
  Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(el, value);
  el.dispatchEvent(new Event('input', { bubbles: true }));
});
function serve(routes) {
  const sent = [];
  globalThis.fetch = vi.fn(async (u, init = {}) => {
    const method = init.method || 'GET';
    sent.push([method, String(u), init.body && typeof init.body === 'string' ? JSON.parse(init.body) : init.body]);
    const hit = Object.keys(routes).find((k) => `${method} ${u}`.startsWith(k));
    const r = hit ? routes[hit] : [];
    const v = typeof r === 'function' ? r(String(u), init) : r;
    if (v instanceof Error) throw v;
    return v instanceof Response ? v : v === null ? new Response(null, { status: 204 }) : json(v);
  });
  return sent;
}

describe('the line of runs (D6)', () => {
  const make = () => {
    const ends = [];
    const run = vi.fn((job) => new Promise((resolve) => { ends.push({ job, resolve }); }));
    const seen = [];
    const ended = vi.fn();
    return { ends, run, seen, ended, q: createQueue({ run, onChange: (x) => seen.push(x), onEnd: ended }) };
  };
  const settle = () => new Promise((r) => { setTimeout(r, 0); });
  it('puts what is started later behind what runs, and drops nothing', async () => {
    const { ends, run, seen, ended, q } = make();
    q.add([{ case: 'c', n: 1 }, { case: 'c', n: 2 }]);
    expect(q.add([{ case: 'c', n: 3 }])).toBe(2);
    expect(run).toHaveBeenCalledTimes(1);
    expect(seen.at(-1)).toMatchObject({ i: 1, n: 3, waiting: [{ n: 2 }, { n: 3 }] });
    for (let i = 0; i < 3; i += 1) { ends[i].resolve({ id: i }); await settle(); }
    expect(run.mock.calls.map(([j]) => j.n)).toEqual([1, 2, 3]);
    expect(ended).toHaveBeenCalledTimes(1);
    expect(ended.mock.calls[0][0].done.map((x) => x.job.n)).toEqual([1, 2, 3]);
    expect(seen.at(-1)).toBeNull();
  });
  it('Stop starts nothing that waits, and hands it back', async () => {
    const { ends, run, ended, q } = make();
    q.add([{ case: 'c', n: 1 }, { case: 'c', n: 2 }, { case: 'c', n: 3 }]);
    q.stop();
    ends[0].resolve({ status: 'cancelled' });
    await settle();
    expect(run).toHaveBeenCalledTimes(1);
    expect(ended.mock.calls[0][0].left.map((j) => j.n)).toEqual([2, 3]);
  });
  it('hands back what could not be started, but not what was refused', async () => {
    const { ends, ended, q } = make();
    q.add([{ case: 'c', n: 1 }, { case: 'c', n: 2 }]);
    ends[0].resolve(null);
    await settle();
    ends[1].resolve(false);
    await settle();
    expect(ended.mock.calls[0][0].left.map((j) => j.n)).toEqual([1]);
  });
  it('knows a job that is there already, and forgets those of a deleted case', async () => {
    const { q } = make();
    q.add([{ case: 'c', kind: 'runs', body: { input: 'a' } }, { case: 'd', kind: 'runs', body: { input: 'b' } }]);
    expect(q.has({ case: 'c', kind: 'runs', body: { input: 'a' } })).toBe(true);
    expect(q.has({ case: 'c', kind: 'runs', body: { input: 'x' } })).toBe(false);
    q.drop('d');
    expect(q.holds('d')).toBe(false);
  });
});

describe('App', () => {
  const ITEM = 'domain:example.com';
  let streams;
  const start = async (more = {}) => {
    streams = [];
    globalThis.EventSource = class { constructor(url) { this.url = url; this.l = {}; streams.push(this); } addEventListener(k, f) { this.l[k] = f; } close() {} };
    globalThis.EventSource.CLOSED = 2;
    window.innerWidth = 1280;
    window.location.hash = '#/investigate?case=c';
    let n = 0;
    const item = { id: ITEM, type: 'domain', value: 'example.com', trust: 'collected', attrs: {}, sources: [] };
    const sent = serve({ 'GET /api/prefs': { lang: 'en', lastCase: 'c' }, 'GET /api/cases/c/entities?': [item], 'GET /api/cases/c/entities/': item,
      'POST /api/cases/c/files': (u) => ({ input: `/f/${new URL(u, 'http://x').searchParams.get('name')}` }),
      'POST /api/cases/c/runs/': {}, 'POST /api/cases/c/runs': () => ({ run_id: `r${n += 1}` }),
      'GET /api/cases/c/graph': { nodes: [], edges: [] }, 'GET /api/cases/c/runs': { live: [], history: [] }, 'GET /api/cases/c/guides': {},
      'GET /api/cases/c/': [], 'GET /api/cases/c': { name: 'c', title: 'Case C', counts: { entities: 1 } }, 'GET /api/cases': [{ name: 'c', title: 'Case C' }], ...more });
    view = await mount(<App />);
    await tick(20);
    return sent;
  };
  const drop = (...names) => act(async () => {
    const input = view.host.querySelector('input[type=file]');
    Object.defineProperty(input, 'files', { configurable: true, value: names.map((x) => new File(['x'], x)) });
    input.dispatchEvent(new Event('change', { bubbles: true }));
  });
  const end = (i, status = 'ok') => act(async () => { streams[i].l.end({ data: JSON.stringify({ status }) }); await new Promise((r) => { setTimeout(r, 5); }); });
  const started = (sent) => sent.filter(([m, u]) => m === 'POST' && u.endsWith('/runs')).map(([, , b]) => b.input);

  it('files added while files are analysed wait behind them; the strip says how many', async () => {
    const sent = await start();
    await drop('a.png', 'b.png');
    await tick(20);
    await drop('c.png');
    await tick(20);
    expect(started(sent)).toEqual(['/f/a.png']);
    expect(view.host.querySelector('.run-nth').textContent).toBe(en('run.nth', { i: 1, n: 3 }));
    expect(view.host.querySelector('.run-waiting').textContent).toContain('2');
    await end(0); await end(1); await end(2);
    expect(started(sent)).toEqual(['/f/a.png', '/f/b.png', '/f/c.png']);
    expect(view.host.querySelector('.run-strip')).toBeNull();
  });
  it('"Stop all" names the files that were not analysed, and they can be done after all', async () => {
    const sent = await start();
    await drop('a.png', 'b.png');
    await tick(20);
    await click(button(en('run.stopAll')));
    expect(sent.some(([m, u]) => m === 'POST' && u.endsWith('/runs/r1/cancel'))).toBe(true);
    await end(0, 'cancelled');
    const banner = view.host.querySelector('.run-notice');
    expect(banner.textContent).toContain('b.png');
    expect(banner.textContent).not.toContain('a.png');
    await click(button(en('run.doLeft')));
    await tick(10);
    expect(started(sent)).toEqual(['/f/a.png', '/f/b.png']);
  });
  it('"Skip" ends only the one that runs', async () => {
    const sent = await start();
    await drop('a.png', 'b.png');
    await tick(20);
    await click(button(en('run.skip')));
    await end(0, 'cancelled');
    expect(started(sent)).toEqual(['/f/a.png', '/f/b.png']);
    await end(1);
  });
  it('keeps "try again" after a lost connection when the ended run is still in the list of the server', async () => {
    const run = { run_id: 'r1', input: 'x', done: false };
    await start({ 'GET /api/cases/c/runs': () => json({ live: [run], history: [] }) });
    const ev = (kind, module, data) => ({ kind, module, data });
    await act(async () => {
      [ev('started', '', { input: ITEM, entity: { id: ITEM, type: 'domain', value: 'example.com' }, modules: ['infra.dns'] }), ev('module_error', 'infra.dns', { code: 'offline', message: 'no' })]
        .forEach((e, i) => streams[0].l.run({ data: JSON.stringify(e), lastEventId: String(i) }));
    });
    await end(0);
    await tick(20);
    expect(streams).toHaveLength(1);
    expect(button(en('common.retry'), view.host.querySelector('.run-notice'))).toBeTruthy();
  });
  const goTo = async (hash) => {
    window.location.hash = hash;
    await act(async () => { window.dispatchEvent(new HashChangeEvent('hashchange')); });
    await tick(20);
  };
  it('does not follow an ended run again after a visit to another case', async () => {
    await start({ 'GET /api/cases/c/runs': () => json({ live: [{ run_id: 'r1', input: 'x', done: false }], history: [] }), 'GET /api/cases/d/runs': { live: [], history: [] },
      'GET /api/cases/d/graph': { nodes: [], edges: [] }, 'GET /api/cases/d/guides': {}, 'GET /api/cases/d/': [], 'GET /api/cases/d': { name: 'd', title: 'Case D', counts: { entities: 0 } } });
    expect(streams).toHaveLength(1);
    await end(0);
    const asked = () => globalThis.fetch.mock.calls.filter(([u]) => String(u) === '/api/cases/c/runs').length;
    const before = asked();
    await goTo('#/investigate?case=d');
    await goTo('#/investigate?case=c');
    expect(asked()).toBeGreaterThan(before);
    expect(streams).toHaveLength(1);
  });
  it('tells the end of a run in the language chosen meanwhile', async () => {
    await start();
    await drop('a.png');
    await tick(20);
    await goTo('#/settings/appearance');
    const select = view.host.querySelector('#lang');
    await act(async () => { select.value = 'ko'; select.dispatchEvent(new Event('change', { bubbles: true })); });
    await end(0);
    const n = { n: 0, e: 0, f: 0, z: 0 };
    expect(view.host.textContent).toContain(translate('ko', 'run.announceEnd', n));
    expect(view.host.textContent).not.toContain(en('run.announceEnd', n));
  });
  it('Esc in the suggestions leads back to the field, × on Details to where it was opened', async () => {
    await start();
    const field = view.host.querySelector('.omni-field input');
    await act(async () => { field.focus(); });
    await type(field, 'example.org');
    await tick(400);
    const inside = view.host.querySelector('.suggestion-panel button, .suggestion-panel input, .suggestion-panel summary');
    await act(async () => { inside.focus(); });
    expect(document.activeElement).toBe(inside);
    await key(inside, 'Escape');
    expect(view.host.querySelector('.suggestion-panel')).toBeNull();
    expect(document.activeElement).toBe(field);
    await click(button(en('table.view')));
    await tick(20);
    const opener = [...view.host.querySelectorAll('tbody button')].find((b) => b.textContent === 'example.com');
    await act(async () => { opener.focus(); opener.click(); });
    await tick(20);
    const close = button(en('common.close'), view.host.querySelector('.dock'));
    await act(async () => { close.focus(); close.click(); });
    await tick(10);
    expect(document.activeElement).toBe(opener);
  });
  it('warns before the window is closed with text that is not saved', async () => {
    await start();
    const ask = () => { const e = new Event('beforeunload', { cancelable: true }); window.dispatchEvent(e); return e.defaultPrevented; };
    expect(ask()).toBe(false);
    window.location.hash = `#/investigate?case=c&item=${encodeURIComponent(ITEM)}`;
    await act(async () => { window.dispatchEvent(new HashChangeEvent('hashchange')); });
    await tick(20);
    await write(view.host.querySelector('#note-text'), 'half a sen');
    expect(ask()).toBe(true);
  });
});

describe('drafts (D7)', () => {
  const ents = { a: { id: 'domain:a.example', type: 'domain', value: 'a.example', attrs: {}, sources: [], notes: [] }, b: { id: 'domain:b.example', type: 'domain', value: 'b.example', attrs: {}, sources: [], notes: [] } };
  const show = (id, caseName = 'c') => mount(<Inspector caseName={caseName} entityId={id} modules={[]} onSelect={none} onPivot={none} onRun={none} onOpenExternal={none} onShowEvidence={none} />);
  it('a note stays with its item and case, not in the storage of the browser, and is gone once saved', async () => {
    const sent = serve({ 'GET /api/cases/c/entities/domain%3Aa': ents.a, 'GET /api/cases/d/entities/domain%3Aa': ents.a, 'GET /api/cases/c/entities/domain%3Ab': ents.b, 'POST ': { ok: true } });
    const keep = vi.spyOn(Storage.prototype, 'setItem');
    view = await show(ents.a.id);
    await tick(5);
    await write(view.host.querySelector('#note-text'), 'mine');
    await view.done();
    view = await show(ents.b.id);
    await tick(5);
    expect(view.host.querySelector('#note-text').value).toBe('');
    await view.done();
    view = await show(ents.a.id, 'd');
    await tick(5);
    expect(view.host.querySelector('#note-text').value).toBe('');
    await view.done();
    view = await show(ents.a.id);
    await tick(5);
    expect(view.host.querySelector('#note-text').value).toBe('mine');
    expect(view.host.querySelector('#note-text').closest('details').open).toBe(true);
    expect(keep).not.toHaveBeenCalled();
    await click(button(en('insp.addNote')));
    await tick(5);
    expect(sent.find(([m]) => m === 'POST')[2]).toEqual({ text: 'mine' });
    expect(anyDraft()).toBe(false);
  });
  it('title and description of a case survive a reload of the case; only what was changed is sent', async () => {
    const info = { name: 'c', title: 'Old', description: 'D', scope: [], ocr_langs: ['eng'] };
    const sent = serve({ 'GET /api/ocr': [], 'PATCH ': { ...info, title: 'New' } });
    const page = (i) => <SettingsPage section="case" setSection={none} caseInfo={i} onCaseSaved={none} prefs={{}} setPrefs={none} ceiling="passive" setCeiling={none} />;
    view = await mount(page(info));
    await type(view.host.querySelector('#cs-title'), 'New');
    await view.done();
    view = await mount(page({ ...info, description: 'D2' }));
    expect(view.host.querySelector('#cs-title').value).toBe('New');
    expect(view.host.querySelector('#cs-desc').value).toBe('D2');
    expect(view.host.textContent).toContain(en('set.unsaved'));
    await click(button(en('common.save')));
    expect(sent.find(([m]) => m === 'PATCH')[2]).toEqual({ title: 'New' });
    expect(anyDraft()).toBe(false);
  });
});

describe('connections', () => {
  const KINDS = readFileSync('../tools/osint_os/core/entities.py', 'utf8').split('RelationKind = Literal[')[1].split(']')[0].match(/"[a-z_]+"/g).map((x) => x.slice(1, -1));
  it('have words of their own for both ends, in both languages', () => {
    expect(KINDS.length).toBeGreaterThan(15);
    for (const lang of ['en', 'ko']) {
      const t = (k, p) => translate(lang, k, p);
      for (const k of KINDS) {
        const [there, here] = [relationLabel(k, t), incomingLabel(k, t)];
        expect([k, here]).not.toEqual([k, translate(lang, 'rel.toHere', { kind: there })]);        // the way out, for a kind without words
        if (k === 'same_as') expect(here).toBe(there); else expect([k, here]).not.toEqual([k, there]);
      }
      for (const r of ['registrar', 'registrant', 'abuse', 'administrative', 'technical']) expect(incomingLabel('registered_by', t, r)).not.toBe(relationLabel('registered_by', t, r));
      expect(incomingLabel('derived_from', t, 'video_frame')).not.toBe(relationLabel('derived_from', t, 'video_frame'));
      expect(incomingLabel('links_to', t, 'looks_alike')).toBe(relationLabel('links_to', t, 'looks_alike'));
    }
    expect(incomingLabel('resolves_to', en)).toBe('is the address of');
    expect(incomingLabel('new_kind', en)).toContain('new kind');
  });
});

describe('key findings', () => {
  const graph = { nodes: new Map([['person:J', { id: 'person:J', type: 'person', value: 'J' }]]) };
  const f = (id, more = {}) => ({ id, kind: 'date', severity: 'info', status: 'open', entity_id: 'person:J', params: { date: id }, ...more });
  const show = (list, more = {}) => mount(<FindingsView findings={{ list, setStatus: vi.fn(async () => {}), reload: none }} graph={graph} modules={[]} onSelect={none} onRetry={none} onInvestigate={none} {...more} />);
  it('a verdict of an imported case is never said to be yours', async () => {
    const list = [f('1', { status: 'confirmed' }), f('2', { kind: 'sanctions_candidate', status: 'confirmed', params: {} }), f('3', { kind: 'sanctions_candidate', status: 'rejected', params: {} })];
    view = await show(list, { imported: { at: 5 } });
    expect(view.host.textContent).toContain(en('find.confirmedMarked'));
    expect(view.host.textContent).toContain(en('find.sameMarked'));
    expect(view.host.textContent).toContain(en('find.differentMarked'));
    expect(view.host.textContent.toLowerCase()).not.toContain('you ');
    await view.done();
    view = await show(list);
    expect(view.host.textContent).toContain(en('find.confirmed'));
  });
  it('the keyboard stays in the row after Confirm and goes to the next one after Reject', async () => {
    const list = [f('a'), f('b')];
    const Live = () => <FindingsView findings={{ list, reload: none, setStatus: async (id, status) => { list.find((x) => x.id === id).status = status; } }} graph={graph} modules={[]} onSelect={none} onRetry={none} onInvestigate={none} />;
    view = await mount(<Live />);
    const rows = () => [...view.host.querySelectorAll('.findings > li')];
    const press = async (b) => { b.focus(); await click(b); await tick(5); };
    await press(button(en('find.confirm'), rows()[0]));
    expect(document.activeElement).toBe(button(en('find.reopen'), rows()[0]));
    await press(button(en('find.reopen'), rows()[0]));
    await press(button(en('find.reject'), rows()[0]));
    expect(document.activeElement).not.toBe(document.body);
    expect(rows()[0].contains(document.activeElement)).toBe(true);
  });
  it('says that the decision was not saved, not that something could not be loaded', async () => {
    view = await mount(<FindingsView findings={{ list: [f('a')], reload: none, setStatus: async () => { throw new TypeError('Failed to fetch'); } }} graph={graph} modules={[]} onSelect={none} />);
    await click(button(en('find.confirm')));
    const said = view.host.querySelector('[role=alert]').textContent;
    expect(said).toBe(`${en('find.setFailed')} ${en('why.noAnswer')}`);
  });
  it('many addresses open the table of that type, one opens the item', async () => {
    const [onSelect, onShowType] = [vi.fn(), vi.fn()];
    const mails = (count) => f(`m${count}`, { kind: 'contacts', params: { type: 'email', count, values: ['a@b.c'] } });
    view = await show([mails(40), mails(1)], { onSelect, onShowType });
    const titles = view.host.querySelectorAll('.finding-title');
    await click(titles[0]);
    await click(titles[1]);
    expect(onShowType.mock.calls).toEqual([['email']]);
    expect(onSelect.mock.calls).toEqual([['person:J']]);
  });
  it('failed checks of one item: the reason once, one button for all of them', async () => {
    const onRetry = vi.fn();
    const bad = (m) => f(m, { kind: 'module_failed', severity: 'check', params: { module: m, code: 'offline', message: 'no route' } });
    view = await show([bad('x.a'), bad('x.b'), bad('x.c')], { onRetry });
    expect(view.host.querySelectorAll('.finding')).toHaveLength(1);
    expect(view.host.textContent.split(en('err.code.offline')).length - 1).toBe(1);
    await click(button(en('find.retryAll')));
    expect(onRetry.mock.calls).toEqual([['person:J', ['x.a', 'x.b', 'x.c']]]);
  });
});

describe('Details and the graph', () => {
  it('all failed checks of the item start again with one button', async () => {
    const onRetry = vi.fn();
    serve({ 'GET /api/cases/c/entities/': { id: 'domain:a.example', type: 'domain', value: 'a.example', attrs: {}, sources: [], notes: [] } });
    view = await mount(<Inspector caseName="c" entityId="domain:a.example" modules={[]} onSelect={none} onPivot={none} onRun={none} onOpenExternal={none} onShowEvidence={none}
      failed={[{ params: { module: 'infra.dns' } }, { params: { module: 'infra.rdap' } }]} onRetry={onRetry} />);
    await tick(10);
    await click(button(en('find.retryAll')));
    expect(onRetry).toHaveBeenCalledWith('domain:a.example', ['infra.dns', 'infra.rdap']);
  });
  it('an item that was removed leaves the graph, with its connections', async () => {
    const node = (v) => [`domain:${v}`, { id: `domain:${v}`, type: 'domain', value: v, trust: 'untrusted' }];
    const graph = (names, edges) => <GraphView graph={{ nodes: new Map(names.map(node)), edges: new Map(edges), reset: false }} selected={null} onSelect={none} onOpenInspector={none} onPivot={none} reduceMotion positions={new Map()} />;
    let set;
    const Host = () => { const [g, s] = useState(graph(['a.example', 'b.example'], [['e', { id: 'e', src: 'domain:a.example', dst: 'domain:b.example', kind: 'links_to' }]])); set = s; return g; };
    view = await mount(<Host />);
    await tick(20);
    expect(stage.cy.elements()).toHaveLength(3);
    await act(async () => set(graph(['a.example'], [])));
    await tick(20);
    expect(stage.cy.elements().map((x) => x.id())).toEqual(['domain:a.example']);
  });
});

describe('the table', () => {
  it('shows one type and says how many', async () => {
    const nodes = new Map([['email', 'a@b.c'], ['email', 'd@b.c'], ['domain', 'b.c']].map(([ty, v]) => [`${ty}:${v}`, { id: `${ty}:${v}`, type: ty, value: v, trust: 'collected' }]));
    view = await mount(<TableView graph={{ nodes }} onSelect={none} modules={[]} type="email" setType={none} />);
    expect(view.host.querySelectorAll('tbody tr')).toHaveLength(2);
    expect(view.host.querySelector('.table-tools').textContent).toContain(en('table.shown', { n: 2 }));
    await view.done();
    view = await mount(<TableView graph={{ nodes }} onSelect={none} modules={[]} type="geo" setType={none} />);
    expect(view.host.querySelectorAll('tbody tr')).toHaveLength(3);
  });

  it('opens an item wherever its row is clicked, and once only', async () => {
    const got = [];
    const nodes = new Map([['email:a@b.c', { id: 'email:a@b.c', type: 'email', value: 'a@b.c', trust: 'collected' }]]);
    view = await mount(<TableView graph={{ nodes }} onSelect={(id) => got.push(id)} modules={[]} />);
    await act(async () => view.host.querySelector('tbody td').click());
    expect(got).toEqual(['email:a@b.c']);
    await act(async () => view.host.querySelector('tbody button').click());
    expect(got).toHaveLength(2);
  });
});

describe('the map', () => {
  it('brings the place that was asked for to the middle, near enough to see where it is', async () => {
    const geo = (v) => [`geo:${v}`, { id: `geo:${v}`, type: 'geo', value: v, attrs: {} }];
    const graph = { nodes: new Map([geo('37.5,127'), geo('-30,-60')]), edges: new Map() };
    view = await mount(<MapView graph={graph} selected="geo:37.5,127" onSelect={none} aim={{ id: 'geo:37.5,127' }} />);
    await tick(5);
    expect(view.host.querySelector('.map-mark.on').getAttribute('transform')).toBe('translate(400.0 250.0)');
    expect(Number(/scale\(([\d.]+)\)/.exec(view.host.querySelector('svg > g').getAttribute('transform'))[1])).toBeGreaterThan(0.2);
  });
});

describe('the server does not answer', () => {
  it('Evidence says so and does not claim that there is none', async () => {
    let up = false;
    serve({ 'GET ': () => (up ? [] : new TypeError('Failed to fetch')) });
    view = await mount(<EvidencePage caseName="c" modules={[]} onSelectEntity={none} onOpenExternal={none} />);
    await tick(5);
    expect(view.host.textContent).toContain(en('why.noAnswer'));
    expect(view.host.textContent).not.toContain('Failed to fetch');
    expect(view.host.textContent).not.toContain(en('ev.empty'));
    up = true;
    await click(button(en('common.retry')));
    await tick(5);
    expect(view.host.textContent).toContain(en('ev.empty'));
  });
  it('has words for what is known and keeps our own sentences', () => {
    expect(problem(new TypeError('Load failed'), en)).toBe(en('why.noAnswer'));
    expect(problem({ status: 409, code: 'run_active', message: 'x' }, en)).toBe(en('why.running'));
    expect(problem(new Error('Our sentence'), en)).toBe('Our sentence');
  });
});

describe('the keyboard', () => {
  it('is not thrown to the start of the page when its element goes away', async () => {
    document.body.innerHTML = '<div id="r"><div id="box"><button id="a">a</button><button id="b">b</button></div><button id="z">z</button></div>';
    const get = (id) => document.getElementById(id);
    const stop = guardFocus(get('r'), () => get('z'));
    get('a').focus();
    get('a').remove();
    await tick(5);
    expect(document.activeElement.id).toBe('b');
    get('box').remove();
    await tick(5);
    expect(document.activeElement.id).toBe('z');
    get('r').innerHTML = '<div id="page"><button id="old">o</button><main id="z" tabindex="-1"></main><button id="last">l</button></div>';
    get('old').focus();
    get('old').remove();             // nothing near is left: the page, not whatever comes last in it
    await tick(5);
    expect(document.activeElement.id).toBe('z');
    stop();
  });
});

describe('results', () => {
  const run = (value, end) => [{ kind: 'started', data: { input: value, entity: { id: `username:${value}`, type: 'username', value }, modules: ['p.x'] } },
    { kind: 'module_started', module: 'p.x', data: {} }, ...end, { kind: 'module_finished', module: 'p.x', data: { outcome: 'nothing', notes: [] } }]
    .reduce((r, e, i) => reduceRun(r, { ts: i, ...e }), newRun('r', 'c', value));
  it('a user name found nowhere is followed by what can be done next', async () => {
    const next = { more: vi.fn(), tools: vi.fn(), again: vi.fn() };
    view = await mount(<RunResults runs={[run('kim.lee99', [])]} modules={[]} onSelect={none} onClose={none} next={next} />);
    await click(button(en('next.more')));
    await click(button(en('next.tools')));
    await click(button(en('next.spelling', { name: 'kimlee99' })));
    expect(next.more).toHaveBeenCalledWith('username:kim.lee99');
    expect(next.tools).toHaveBeenCalled();
    expect(next.again).toHaveBeenCalledWith('kimlee99');
  });
  it('other spellings are never the same one again', () => {
    expect(spellings('kim')).toEqual([]);
    expect(spellings('kim_99')).not.toContain('kim_99');
  });
  it('a check that asked nothing is "not checked", never "nothing found"', () => {
    const r = run('x y', [{ kind: 'log', module: 'p.x', data: { level: 'info', message: 'm', code: 'not_a_name_there' } }]);
    r.checks['p.x'] = { ...r.checks['p.x'], outcome: '', notes: [{ code: 'not_a_name_there', level: 'info', message: 'm' }] };
    expect(checkResults(r)[0].state).toBe('not_checked');
    expect(en('note.not_a_name_there')).toContain('nothing was asked');
  });
});

describe('new checks (A1, A2)', () => {
  const WORDS = readFileSync('../tools/osint_os/modules/media/_notes.py', 'utf8');
  const english = (code) => [...WORDS.split(`"${code}": (`)[1].split('),\n')[0].split('\n').filter((l) => /^\s+"/.test(l) && !/[가-힣]/.test(l)).join('').matchAll(/"([^"]*)"/g)].map((m) => m[1]).join('');
  const values = { time: '2024-01-02 03:04:05 UTC', host: 'a.example', names: 'igsh, si', messages: 12, people: 3, format: 'Telegram', first: '2024-01-01 00:00:00', last: '2024-02-01 00:00:00', zone: 'UTC', left: 4, kept: 200, count: 7 };
  const codes = [...WORDS.matchAll(/^ {4}"((?:link|chat)_\w+)": \(/gm)].map((m) => m[1]);
  it('have words of ours for every note, with the values that the module said', () => {
    expect(codes.length).toBeGreaterThan(25);
    for (const code of codes) {
      const message = english(code).replace(/\{(\w+)\}/g, (_, k) => values[k] ?? '1');
      const got = noteWords({ code, message });
      expect([code, got && en(...got)]).not.toEqual([code, null]);
      for (const lang of ['en', 'ko']) {
        expect(translate(lang, ...got)).not.toMatch(/[{}]|^note\./);
        if (Object.keys(got[1]).length) expect(translate(lang, ...got)).toContain(String(Object.values(got[1])[0]));
      }
    }
    expect(noteWords({ code: 'link_time_x_post', message: 'something else' })).toBeNull();
    expect(noteWords({ code: 'link_target', message: 'address at a\u202eb. It' })[1].host).not.toContain('\u202e');
  });
  it('an ordinary file is not reported as "not completed" because it is no chat export', () => {
    const notes = [{ code: 'chat_unsupported', level: 'info', message: 'x' }];
    for (const outcome of ['nothing', 'not_checked', '']) {
      const r = { ...newRun('r', 'c', 1), checks: { 'media.chat_export': { state: 'done', n: 0, items: [], facts: false, notes, code: '', message: '', lists: null, outcome } } };
      expect(checkResults(r)[0]).toMatchObject({ state: 'not_checked', incomplete: false });
    }
    expect(notesIncomplete(notes, 'not_checked')).toBe(false);
    expect(notesIncomplete(notes, 'failed')).toBe(true);
  });
  it('a text file is no failed picture, but a video that cannot be read is one', () => {
    const file = (value, code) => checkResults({ ...newRun('r', 'c', 1), entity: { id: `file:${value}`, type: 'file', value },
      checks: { x: { state: 'done', n: 0, items: [], facts: false, notes: [{ code, level: 'info', message: '' }], code: '', message: '', lists: null, outcome: 'not_checked' } } })[0];
    expect(file('a.pdf', 'picture_unsupported')).toMatchObject({ state: 'not_checked', incomplete: false });
    expect(file('a.pdf', 'video_unsupported').incomplete).toBe(false);
    expect(file('a.flv', 'video_unsupported').incomplete).toBe(true);
    expect(file('a.pdf', 'text_too_long').incomplete).toBe(true);
  });
  it('say in the details when a link was made, and by what it was wrapped', () => {
    const link = facts({ type: 'url', value: 'https://x.com/a/status/1', attrs: { link_info: { times: [{ kind: 'tiktok_video', time: '2024-01-02T03:04:05Z', unconfirmed: true }], parts: [{ name: 'igsh', person: true }, { name: 'utm_source' }], leads_through: ['Google'] } } }, en, 'en');
    expect(Object.fromEntries(link.map((f) => [f.key, f.value]))).toEqual({ linkMade: '2024-01-02 03:04 (UTC) · TikTok video · unconfirmed', linkThrough: 'Google', linkSharer: 'igsh', linkTracking: 'utm_source' });
    const chat = facts({ type: 'file', value: 'c.json', attrs: { chat_export: { format: 'WhatsApp', messages: 5, people_total: 2, first: '2024-01-01T00:00:00', last: '2024-01-02T00:00:00', zone: 'local' } } }, en, 'en');
    expect(chat.find((f) => f.key === 'chatPeriod').value).toContain(en('chat.zone.local'));
    expect(relationLabel('mentions', en, 'participant')).toBe('took part');
    expect(incomingLabel('mentions', en, 'participant')).toBe('took part in');
  });
});

describe('removing and deleting (A3)', () => {
  it('a run on a removed item is named as such in the history', async () => {
    serve({ 'GET /api/cases/c/runs': { live: [], history: [{ run_id: 'r', id: 'r', input: '', entity_id: null, status: 'done', started: 1, finished: 2, modules: [], stats: {} }] } });
    view = await mount(<RunHistory caseName="c" modules={[]} />);
    await tick(5);
    expect(view.host.textContent).toContain(en('log.removed'));
  });
  it('says what goes and what stays, and sends nothing before the answer', async () => {
    const id = 'domain:a.example';
    const sent = serve({ 'DELETE ': { removed: { relations: 2, notes: 1, evidence: 0, wiped: true } }, 'GET ': { id, relations: [1, 2], notes: [1] } });
    const onDone = vi.fn();
    view = await mount(<RemoveItemDialog caseName="c" entityId={id} watched onClose={none} onDone={onDone} />);
    await tick(5);
    expect(document.activeElement.textContent).toBe(en('common.cancel'));
    for (const x of [en('remove.relations', { n: 2 }), en('remove.notes', { n: 1 }), en('remove.watch'), en('remove.stays')]) expect(view.host.textContent).toContain(x);
    expect(sent.filter(([m]) => m === 'DELETE')).toEqual([]);
    await click(button(en('remove.do')));
    expect(sent.find(([m]) => m === 'DELETE')[1]).toBe('/api/cases/c/entities/domain%3Aa.example');
    expect(onDone.mock.calls[0][0].removed.relations).toBe(2);
  });
  it('deletes a case only after its name was typed, and sends the folder name', async () => {
    const c = { name: 'case-1', title: '한글 사건' };
    let busy = true;
    const sent = serve({ 'DELETE ': () => (busy ? json({ detail: 'x', code: 'run_active' }, 409) : null) });
    const onDone = vi.fn();
    view = await mount(<DeleteCaseDialog c={c} onClose={none} onDone={onDone} />);
    expect(view.host.textContent).toContain(en('delCase.notErase'));
    const go = button(en('delCase.do'));
    expect(go.disabled).toBe(true);
    await type(view.host.querySelector('#delete-word'), '한글');
    expect(go.disabled).toBe(true);
    await type(view.host.querySelector('#delete-word'), '한글 사건'.normalize('NFD'));
    await click(go);
    expect(view.host.querySelector('[role=alert]').textContent).toContain(en('why.running'));
    expect(onDone).not.toHaveBeenCalled();
    busy = false;
    await click(button(en('delCase.do')));
    expect(sent.at(-1)).toEqual(['DELETE', '/api/cases/case-1', { confirm: 'case-1' }]);
    expect(onDone).toHaveBeenCalled();
  });
  it('asks for the folder name when the title cannot be typed', () => {
    expect(wordToType({ name: 'n', title: 'Plain' })).toBe('Plain');
    expect(wordToType({ name: 'n', title: 'a\u202eb' })).toBe('n');
    expect(wordToType({ name: 'n', title: 'x'.repeat(80) })).toBe('n');
  });
});

describe('the finished report (A4)', () => {
  it('opens in a frame that may do nothing, and JSON is only saved', async () => {
    serve({ 'GET /api/cases/c/reports': [{ name: 'r.json', size: 1, mtime: 1 }, { name: 'r.html', size: 1, mtime: 2 }], 'GET /api/cases/c/report/draft': {} });
    view = await mount(<ReportsPage caseName="c" />);
    await tick(10);
    const open = [...view.host.querySelectorAll('.previous button')];
    expect(open).toHaveLength(1);
    open[0].focus();
    await click(open[0]);
    const frame = view.host.querySelector('iframe');
    expect(frame.getAttribute('sandbox')).toBe('');
    expect(frame.getAttribute('src')).toBe('/api/cases/c/reports/r.html/view');
    await click(button(`← ${en('rep.back')}`));
    await tick(10);
    expect(document.activeElement.id).toBe('rep-open-r.html');
  });
});
