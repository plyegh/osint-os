// 0.6.0: map, checks that are repeated, export, import. Untrusted text stays text.
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { CasesPage } from '../src/components/Cases.jsx';
import { ExportSection } from '../src/components/Export.jsx';
import { MapView } from '../src/components/Map.jsx';
import { NavRail } from '../src/components/Shell.jsx';
import { AutoCheck, ChangesView, WatchDialog } from '../src/components/Watch.jsx';
import { MAX_UPLOAD } from '../src/lib/api.js';
import { byCheck, differences, subject } from '../src/lib/changes.js';
import { STRINGS } from '../src/lib/i18n.js';
import { newRun, reduceRun } from '../src/lib/run.js';
import { click, json, key, mount, tick, type } from './helpers.jsx';

const EVIL = '<img src=x onerror="window.__pwned=1">';
let view;
let calls;
let replies;
beforeEach(() => {
  calls = [];
  replies = {};
  globalThis.fetch = vi.fn(async (url, init = {}) => {
    calls.push([init.method, url, typeof init.body === 'string' ? JSON.parse(init.body) : init.body]);
    const r = replies[`${init.method} ${url.split('?')[0]}`];
    return r === undefined ? json({ detail: 'no' }, 404) : r === null ? new Response(null, { status: 204 }) : r instanceof Response ? r : json(r);
  });
});
afterEach(async () => { await view?.done(); view = null; });
const $ = (s) => view.host.querySelector(s);
const $$ = (s) => [...view.host.querySelectorAll(s)];
const button = (text) => [...document.querySelectorAll('button')].find((b) => b.textContent.trim().startsWith(text));

function geoGraph(n) {
  const nodes = new Map([['image:x', { id: 'image:x', type: 'image', value: EVIL }], ['geo:-33.8,151.2', { id: 'geo:-33.8,151.2', type: 'geo', value: '-33.8,151.2', attrs: {} }]]);
  for (let i = 0; i < n; i += 1) { const v = `35.1,129.${String(100000 + i)}`; nodes.set(`geo:${v}`, { id: `geo:${v}`, type: 'geo', value: v, attrs: { name: `Shop ${i}` } }); }
  return { nodes, edges: new Map([['e', { id: 'e', src: 'image:x', dst: 'geo:-33.8,151.2', kind: 'located_at' }]]) };
}

describe('MapView', () => {
  it('stays usable with many places at one spot: one marker, then their list', async () => {
    const onSelect = vi.fn();
    view = await mount(<MapView graph={geoGraph(300)} selected={null} onSelect={onSelect} />);
    await tick();
    expect($$('.map-mark')).toHaveLength(2);
    expect($$('.map-row')).toHaveLength(200);
    expect(view.host.textContent).toContain('101 more');
    expect($('img')).toBeNull();
    expect($('.map-list').textContent).toContain(EVIL);
    const many = $$('.map-mark').find((m) => m.querySelector('text'));
    await act(async () => { many.dispatchEvent(new MouseEvent('click', { bubbles: true })); });
    await tick(5);
    expect($('.map-list h2').textContent).toContain('300 places');
    expect(document.activeElement.classList.contains('map-row')).toBe(true);
    await type($('#map-find'), 'Shop 299');
    await click($('.map-row'));
    expect(onSelect).toHaveBeenCalledWith('geo:35.1,129.100299');
    await click(button('Show all places'));
    expect($('.map-list h2').textContent).toBe('Places (301)');
    expect(fetch).not.toHaveBeenCalled();
  });
  it('is moved and zoomed with the keyboard and says that the list has the same places', async () => {
    view = await mount(<MapView graph={geoGraph(1)} selected={null} onSelect={() => {}} />);
    const map = $('.map-canvas');
    const at = () => $('svg > g').getAttribute('transform');
    expect(map.getAttribute('aria-label')).toContain('list');
    expect(map.tabIndex).toBe(0);
    for (const k of ['+', 'ArrowLeft', 'ArrowDown', '-', '0', 'f']) {
      const was = at();
      await key(map, k);
      if (k !== '0') expect([k, at()]).not.toEqual([k, was]);
    }
  });
  it('says where places come from when there are none', async () => {
    view = await mount(<MapView graph={{ nodes: new Map(), edges: new Map() }} onSelect={() => {}} />);
    expect(view.host.textContent).toContain('No places yet');
  });
});

describe('changes', () => {
  const change = (id, kind, subj, x = {}) => ({ id, watch_id: 1, entity_id: 'domain:a.example', run_id: 'r', ts: 100, module: 'infra.dns', kind, subject: subj, attr: '', old: null, new: null, ...x });
  const nodes = new Map([['ip:1.2.3.4', { id: 'ip:1.2.3.4', type: 'ip', value: '1.2.3.4' }]]);
  it('names only what is different', () => {
    expect(differences('ports', [80, 22], [80, 443])).toEqual([{ key: 'ports', was: '22', now: '443', list: true }]);
    expect(differences('a.b', null, 'x')).toEqual([{ key: 'a.b', was: '', now: 'x' }]);
    expect(differences('m', { a: 1, b: { c: 2 } }, { a: 1, b: { c: 3 } })).toEqual([{ key: 'c', was: '2', now: '3' }]);
    expect(subject('domain:a -resolves_to-> ip:1', nodes)).toEqual({ src: 'domain:a', kind: 'resolves_to', dst: 'ip:1' });
    expect(subject('ip:1.2.3.4', nodes)).toEqual({ id: 'ip:1.2.3.4' });
    const [g] = byCheck([change(1, 'changed', 'x:y', { attr: 'a', old: 1, new: 2 }), change(2, 'changed', 'x:y', { attr: 'b', old: 1, new: 2 })]);
    expect(g.items).toHaveLength(1);
    expect(g.items[0].diffs).toHaveLength(2);
  });
  for (const lang of ['en', 'ko']) {
    it(`says what is new, gone and different, and what was not checked (${lang})`, async () => {
      replies['GET /api/cases/c/changes'] = [change(9, 'added', 'ip:1.2.3.4'), change(8, 'removed', 'ip:9.9.9.9'),
        change(7, 'changed', 'domain:a.example', { attr: 'rdap.registrar', old: 'Old Ltd', new: EVIL }), change(6, 'added', 'domain:a.example -resolves_to-> ip:1.2.3.4')];
      replies['POST /api/cases/c/changes/seen'] = null;
      replies['GET /api/watch/auto'] = { enabled: false, available: true };
      const onSeen = vi.fn();
      const watches = { list: [{ id: 1, entity_id: 'domain:a.example', modules: ['infra.dns', 'infra.crtsh'], every: 'daily', last_run: 90, unseen: 4,
        not_checked: [{ module: 'infra.crtsh', code: 'timeout', message: EVIL }, { module: 'infra.dns', code: 'empty_answer', message: EVIL }] }], reload: () => {} };
      view = await mount(<ChangesView caseName="c" graph={{ nodes, edges: new Map() }} modules={[]} watches={watches} onRun={() => {}} onSelect={() => {}} onSeen={onSeen} />, lang);
      await tick();
      const s = STRINGS[lang];
      const text = view.host.textContent;
      for (const w of [s['chg.added'], s['chg.removed'], s['chg.changed'], s['fact.registrar'], 'Old Ltd', EVIL, 'infra.crtsh', s['err.code.timeout'], s['watch.emptyAnswer'], s['watch.autoOff'], '1970-01-01'])
        expect(text).toContain(w);
      expect($('img')).toBeNull();
      expect($$('.change')).toHaveLength(4);
      expect(calls).toContainEqual(['POST', '/api/cases/c/changes/seen', { up_to: 9 }]);
      expect(onSeen).toHaveBeenCalled();
      await click($$('.filter-chip')[2]);
      expect($$('.change')).toHaveLength(1);
    });
  }
  it('changes the interval with the same modules, so that it stays the same watch', async () => {
    replies['GET /api/cases/c/changes'] = [];
    replies['POST /api/cases/c/watches'] = {};
    const watches = { list: [{ id: 1, entity_id: 'domain:a', modules: ['m'], every: 'manual', last_run: null, unseen: 0, not_checked: [] }], reload: vi.fn() };
    view = await mount(<ChangesView caseName="c" graph={{ nodes, edges: new Map() }} modules={[]} watches={watches} onRun={() => {}} onSelect={() => {}} />);
    await act(async () => {
      const sel = $('.watch-buttons select');
      sel.value = 'weekly';
      sel.dispatchEvent(new Event('change', { bubbles: true }));
    });
    expect(calls).toContainEqual(['POST', '/api/cases/c/watches', { entity_id: 'domain:a', modules: ['m'], every: 'weekly' }]);
    expect(watches.reload).toHaveBeenCalled();
  });
  it('keeps what the check says at its end', () => {
    const r = reduceRun(newRun('c', 'r'), { kind: 'finished', data: { status: 'partial', changes: 2, baseline: [], not_checked: [{ module: 'm' }] } });
    expect(r.watch).toEqual({ changes: 2, first: 0, missed: 1 });
    expect(reduceRun(newRun('c', 'r'), { kind: 'finished', data: { status: 'ok' } }).watch).toBeUndefined();
  });
  it('are announced at the history entry of the menu', async () => {
    const go = vi.fn();
    view = await mount(<NavRail route="cases" go={go} hasCase news={3} />);
    expect($('.nav-news').textContent).toContain('3 new changes');
    await click(button('≡'));
    expect(go).toHaveBeenCalledWith('timeline', 'changes');
  });
});

describe('WatchDialog', () => {
  it('says what the sources learn and why there is nothing to repeat', async () => {
    replies['GET /api/watch/auto'] = { enabled: false, available: true };
    replies['POST /api/cases/c/watches'] = json({ detail: 'no source has given anything for this entity yet' }, 400);
    view = await mount(<WatchDialog caseName="c" entityId="domain:a" onClose={() => {}} onAdded={() => {}} onSettings={() => {}} />);
    expect(view.host.textContent).toContain('The sources see that the same thing is asked again');
    expect(view.host.textContent).not.toContain('switched off');
    await click($('input[value=daily]'));
    expect(view.host.textContent).toContain('switched off');
    await click(button('Remember and check'));
    await tick();
    expect(calls.at(-1)).toEqual(['POST', '/api/cases/c/watches', { entity_id: 'domain:a', every: 'daily' }]);
    expect($('[role=alert]').textContent).toContain('nothing to repeat');
  });
});

describe('AutoCheck', () => {
  it('is off until it is switched on, next to the sentence about privacy', async () => {
    replies['GET /api/watch/auto'] = { enabled: false, available: true };
    replies['PUT /api/watch/auto'] = { enabled: true, available: true };
    view = await mount(<AutoCheck />);
    await tick();
    const sw = $('[role=switch]');
    expect(sw.checked).toBe(false);
    expect(document.getElementById(sw.getAttribute('aria-describedby').split(' ')[0]).textContent).toContain('tell the sources what you are watching');
    await click(sw);
    expect(calls.at(-1)).toEqual(['PUT', '/api/watch/auto', { enabled: true }]);
    expect($('[role=switch]').checked).toBe(true);
  });
  it('cannot be switched on where there is no timer', async () => {
    replies['GET /api/watch/auto'] = { enabled: false, available: false };
    view = await mount(<AutoCheck />);
    await tick();
    expect($('[role=switch]').disabled).toBe(true);
  });
});

describe('export', () => {
  it('makes a file and offers it as a download', async () => {
    replies['POST /api/cases/c/exports'] = { name: EVIL, url: '/api/cases/c/exports/x.csv.zip', size: 2048 };
    view = await mount(<ExportSection caseName="c" hasPlaces={false} />);
    expect($$('.export-row')).toHaveLength(5);
    expect($$('.export-row')[4].querySelector('button').disabled).toBe(true);
    await click($$('.export-row')[1].querySelector('button'));
    await tick();
    expect(calls[0]).toEqual(['POST', '/api/cases/c/exports', { format: 'csv' }]);
    expect($('a[download]').getAttribute('href')).toBe('/api/cases/c/exports/x.csv.zip');
    expect($('img')).toBeNull();
  });
});

describe('an archive that could not be imported again', () => {
  const CASES = { hash: ['exp.noImport', 'hash'], audit: ['exp.noImport', 'audit'], too_large: ['exp.noImport', 'large'], bad_data: ['exp.noImport', 'data'], new_code: ['exp.noImport', 'data'],
    upload_too_large: ['exp.notHere', 'upload'], unchecked: ['exp.unsure', 'unchecked'] };
  for (const lang of ['en', 'ko']) {
    it(`is announced as an alert, with the reason (${lang})`, async () => {
      view = await mount(<ExportSection caseName="acme" hasPlaces={false} />, lang);
      const row = () => $$('.export-row')[0];
      for (const [code, [title, word]] of Object.entries(CASES)) {
        replies['POST /api/cases/acme/exports'] = { name: 'a.tar.zst', url: '/api/cases/acme/exports/a.tar.zst', size: 9, import_problem: { code, message: EVIL } };
        await click(row().querySelector('button.secondary'));
        await tick();
        const box = row().querySelector('[role=alert]');
        expect([code, box.textContent.includes(STRINGS[lang][title]), box.textContent.includes(STRINGS[lang][`exp.bad.${word}`])]).toEqual([code, true, true]);
        expect(box.querySelector('details').open).toBe(false);
        expect($('img')).toBeNull();
        expect(row().querySelector('a[download]')).not.toBeNull();      // it can still be saved
        if (code === 'hash') expect(box.textContent).toContain('osint case verify acme');
        await view.done();
        view = await mount(<ExportSection caseName="acme" hasPlaces={false} />, lang);
      }
    });
  }
  it('says nothing when it can be', async () => {
    replies['POST /api/cases/c/exports'] = { name: 'a.tar.zst', url: '/x', size: 9, import_problem: null };
    view = await mount(<ExportSection caseName="c" hasPlaces={false} />);
    await click($$('.export-row')[0].querySelector('button'));
    await tick();
    expect($('a[download]')).not.toBeNull();
    expect($('[role=alert]')).toBeNull();
  });
});

describe('import', () => {
  const pick = async (file) => {
    const input = $('[data-testid=import-case]');
    Object.defineProperty(input, 'files', { value: [file], configurable: true });
    Object.defineProperty(input, 'value', { value: '', writable: true, configurable: true });
    await act(async () => { input.dispatchEvent(new Event('change', { bubbles: true })); });
    await tick();
  };
  const page = (onImported) => <CasesPage cases={[]} onOpen={() => {}} onNew={() => {}} onImported={onImported} />;
  it('sends the file as it is and opens the new case', async () => {
    replies['POST /api/cases/import'] = { name: 'case-1' };
    const onImported = vi.fn();
    view = await mount(page(onImported));
    const file = new File(['x'], 'a.tar.zst');
    await pick(file);
    expect(calls).toEqual([['POST', '/api/cases/import', file]]);
    expect(onImported).toHaveBeenCalledWith('case-1');
  });
  // every code of core/importer.py and studio/server.py
  const CODES = { not_an_archive: 'other_file', damaged: 'damaged', too_large: 'unpacked', no_space: 'no_space', bad_name: 'altered', bad_member: 'altered', manifest: 'altered',
    hash: 'hash', schema: 'altered', newer: 'newer', bad_data: 'bad_data', audit: 'audit', empty: 'other_file', cut_off: 'damaged', busy: 'busy', new_code: 'other' };
  it('explains every refusal in words and keeps the original message closed', async () => {
    view = await mount(page(() => {}), 'ko');
    for (const [code, word] of Object.entries(CODES)) {
      replies['POST /api/cases/import'] = json({ detail: EVIL, code }, 422);
      await pick(new File(['x'], `${EVIL}.zst`));
      const box = $('.import-error');
      expect(box.getAttribute('role')).toBe('alert');
      expect([code, box.textContent.includes(STRINGS.ko[`imp.err.${word}`])]).toEqual([code, true]);
      expect(box.querySelector('details').open).toBe(false);
      expect($('img[src=x]')).toBeNull();
    }
  });
  it('does not begin to send a file that is too large', async () => {
    view = await mount(page(() => {}));
    const big = new File(['x'], 'big.tar.zst');
    Object.defineProperty(big, 'size', { value: MAX_UPLOAD + 1 });
    await pick(big);
    expect(calls).toEqual([]);
    expect($('.import-error').textContent).toContain('osint case import');
  });
});
