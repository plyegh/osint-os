// 0.6.0: map, checks that are repeated, export, import. Untrusted text stays text.
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { caseLabel, CasesPage } from '../src/components/Cases.jsx';
import { ActorBadge, ImportedNote } from '../src/components/common.jsx';
import { ExportSection } from '../src/components/Export.jsx';
import { TableView } from '../src/components/Graph.jsx';
import { Inspector } from '../src/components/Inspector.jsx';
import { MapView } from '../src/components/Map.jsx';
import { RunHistory } from '../src/components/RunLog.jsx';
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
  for (let i = 0; i < n; i += 1) { const v = `35.1,129.1${String(1000000 + i)}`; nodes.set(`geo:${v}`, { id: `geo:${v}`, type: 'geo', value: v, attrs: { name: `Shop ${i}` } }); }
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
    expect($('.map-list h2').textContent).toBe('300 of 301 places');
    expect(document.activeElement.classList.contains('map-row')).toBe(true);
    expect(view.host.textContent).toContain('too close together');
    await type($('#map-find'), 'Shop 299');
    expect([$('.map-list h2').textContent, $$('.map-mark').length]).toEqual(['1 of 301 places', 1]);      // the map follows the filter
    await click($('.map-row'));
    expect(onSelect).toHaveBeenCalledWith('geo:35.1,129.11000299');
    await type($('#map-find'), '-33.8');         // the filter looks everywhere, not only at that spot
    expect($('.map-list h2').textContent).toBe('1 of 301 places');
    await type($('#map-find'), '');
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
  it('shows two places of one city apart, without outlines that would be wrong there', async () => {
    const pts = { a: '37.5665,126.978', b: '37.5547,126.9707' };
    const nodes = new Map(Object.entries(pts).map(([id, value]) => [id, { id, type: 'geo', value, attrs: {} }]));
    view = await mount(<MapView graph={{ nodes, edges: new Map() }} selected={null} onSelect={() => {}} />, 'ko');
    expect($$('.map-mark')).toHaveLength(1);
    expect($('.map-veil')).toBeNull();
    await act(async () => { $('.map-mark').dispatchEvent(new MouseEvent('click', { bubbles: true })); });
    expect($$('.map-mark')).toHaveLength(2);
    expect($('.map-veil').getAttribute('opacity')).toBe('1');
    expect($('.map-deep').textContent).toBe(STRINGS.ko['map.deep']);
    expect($('.map-scale').textContent).toMatch(/^\d+ m$/);
    await click(button(STRINGS.ko['map.fit']));
    expect($$('.map-mark')).toHaveLength(1);
  });
  it('does not stretch the first view to a place that was stored as zero', async () => {
    const node = (id, value, attrs = {}) => [id, { id, type: 'geo', value, attrs }];
    const at = () => $('svg > g').getAttribute('transform');
    view = await mount(<MapView graph={{ nodes: new Map([node('a', '37,127')]), edges: new Map() }} selected={null} onSelect={() => {}} />);
    const alone = at();
    await view.done();
    view = await mount(<MapView graph={{ nodes: new Map([node('a', '37,127'), node('z', '0,0', { suspect: true })]), edges: new Map() }} selected={null} onSelect={() => {}} />);
    expect(at()).toBe(alone);
    expect($$('.map-row')).toHaveLength(2);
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
    expect(differences('d', '2026-12-30T00:00:00Z', '2027-12-30T00:00:00Z')).toEqual([{ key: 'd', was: '2026-12-30 00:00 UTC', now: '2027-12-30 00:00 UTC' }]);
    expect(differences('d', '2026-12-30T00:00:01Z', '2026-12-30T00:00:02Z')[0].was).toBe('2026-12-30T00:00:01Z');       // never "changed" to the same text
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
        not_checked: [{ module: 'infra.crtsh', code: 'timeout', message: EVIL }, { module: 'infra.dns', code: 'empty_answer', message: EVIL },
          { module: 'infra.dns', code: 'too_many_changes', message: EVIL }, { module: 'infra.dns', code: 'too_many_items', message: EVIL }, { module: 'infra.dns', code: 'changing_pool', message: EVIL }],
        waiting: ['ip:5.6.7.8'] }], reload: () => {} };
      view = await mount(<ChangesView caseName="c" graph={{ nodes, edges: new Map() }} modules={[]} watches={watches} onRun={() => {}} onSelect={() => {}} onSeen={onSeen} />, lang);
      await tick();
      const s = STRINGS[lang];
      const text = view.host.textContent;
      for (const w of [s['chg.added'], s['chg.removed'], s['chg.changed'], s['fact.registrar'], 'Old Ltd', EVIL, 'infra.crtsh', s['err.code.timeout'], s['watch.emptyAnswer'], s['watch.tooManyChanges'], s['watch.tooManyItems'], s['watch.changingPool'], s['watch.waiting'].replace('{names}', '5.6.7.8'), s['watch.autoOff'], '1970-01-01'])
        expect(text).toContain(w);
      expect($('img')).toBeNull();
      expect($$('.change')).toHaveLength(4);
      expect(calls).toContainEqual(['POST', '/api/cases/c/changes/seen', { up_to: 9 }]);
      expect(onSeen).toHaveBeenCalled();
      await click($$('.filter-chip')[2]);
      expect($$('.change')).toHaveLength(1);
    });
  }
  it('says what a thing was to the watched item, in the right direction', async () => {
    replies['GET /api/cases/c/changes'] = [change(9, 'removed', 'domain:ns1.example', { role: 'name_server' }), change(8, 'added', 'domain:www.a.example', { role: 'subdomain_of' })];
    const e = (id, src, dst, kind) => [id, { id, src, dst, kind }];
    const edges = new Map([e('1', 'domain:a.example', 'domain:ns1.example', 'name_server'), e('2', 'domain:www.a.example', 'domain:a.example', 'subdomain_of')]);
    const watches = { list: [{ id: 1, entity_id: 'domain:a.example', modules: ['infra.dns'], every: 'manual', last_run: 1, unseen: 0, not_checked: [] }], reload: () => {} };
    view = await mount(<ChangesView caseName="c" graph={{ nodes, edges }} modules={[]} watches={watches} onRun={() => {}} onSelect={() => {}} />, 'ko');
    await tick();
    const text = $$('.change-text').map((x) => x.textContent.replace(/도메인: /g, '').replace(/\s+/g, ' ').trim());
    expect(text).toEqual(['네임서버 ns1.example', 'www.a.example 상위 도메인 a.example']);
    expect(view.host.textContent).toContain('다시 물어볼 출처 (1): infra.dns');
  });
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
    const r = reduceRun(newRun('c', 'r'), { kind: 'finished', data: { status: 'partial', changes: 2, baseline: [], not_checked: [{ module: 'm' }, { module: 'm' }], waiting: ['ip:1.1.1.1'] } });
    expect(r.watch).toEqual({ changes: 2, first: 0, missed: 1, waiting: 1 });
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
  const SOURCES = [{ module: 'infra.dns', resolves_target: true, chosen: true, why: '' }, { module: 'infra.rdap', resolves_target: false, chosen: true, part: true, why: '' },
    { module: 'infra.crtsh', resolves_target: false, chosen: false, why: 'not_connected' }, { module: 'infra.http', resolves_target: true, chosen: false, why: 'above_level' },
    { module: 'new.module', resolves_target: false, chosen: false, why: 'not_installed' }];
  const dialog = async (sources, props = {}, lang = 'en') => {
    replies['GET /api/watch/auto'] = { enabled: false, available: true };
    replies['GET /api/cases/c/watches/sources'] = sources;
    view = await mount(<WatchDialog caseName="c" entityId="domain:a/b" onClose={() => {}} onAdded={() => {}} {...props} />, lang);
    await tick();
  };
  const box = (m) => $(`input[value="${m}"]`);
  for (const lang of ['en', 'ko']) {
    it(`lists the sources, those left out with the reason, and DNS only when it is chosen (${lang})`, async () => {
      await dialog(SOURCES, {}, lang);
      const s = STRINGS[lang];
      expect(calls.some(([, u]) => u === '/api/cases/c/watches/sources?entity_id=domain%3Aa%2Fb')).toBe(true);
      expect([box('infra.dns').checked, box('infra.rdap').checked, box('infra.crtsh').checked, box('infra.http')]).toEqual([true, true, false, null]);
      for (const w of ['infra.http', s['watch.why.above_level'], 'new.module', s['watch.why.not_installed'], s['watch.why.not_connected'], s['watch.part'], s['watch.partNote'], s['watch.privacy'], s['watch.dns'], s['watch.first']]) expect(view.host.textContent).toContain(w);
      await click(box('infra.dns'));
      expect(view.host.textContent).not.toContain(s['watch.dns']);
      await click(box('infra.rdap'));
      expect(view.host.textContent).not.toContain(s['watch.partNote']);
      expect(view.host.textContent).toContain(s['watch.pickOne']);
      await click(button(s['watch.start']));
      expect(calls.some(([m]) => m === 'POST')).toBe(false);
    });
  }
  it('switches the automatic check on here, so that no choice is lost', async () => {
    const onAdded = vi.fn();
    await dialog(SOURCES, { onAdded });
    replies['POST /api/cases/c/watches'] = { id: 3 };
    expect(view.host.textContent).not.toContain('switched off');
    await click($('input[value=daily]'));
    expect(view.host.textContent).toContain('switched off');
    await click($('[role=switch]'));
    expect(view.host.textContent).toContain(STRINGS.en['auto.how']);
    expect(calls.some(([m]) => m === 'PUT')).toBe(false);                  // only when it is saved
    replies['PUT /api/watch/auto'] = { enabled: true, available: true };
    await click(button('Remember and check'));
    await tick();
    expect(calls.slice(-2)).toEqual([['POST', '/api/cases/c/watches', { entity_id: 'domain:a/b', modules: ['infra.dns', 'infra.rdap'], every: 'daily' }],
      ['PUT', '/api/watch/auto', { enabled: true }]]);
    expect(onAdded).toHaveBeenCalledWith({ id: 3 }, false);
  });
  it('says why nothing can be repeated, and that a running check comes first', async () => {
    await dialog([{ module: 'media.sun', resolves_target: false, chosen: false, why: 'cannot_change' }], { busy: true });
    expect(view.host.textContent).toContain(STRINGS.en['watch.nothing']);
    expect(view.host.textContent).toContain(STRINGS.en['watch.firstLater']);
    expect(view.host.textContent).not.toContain(STRINGS.en['watch.first']);
    expect(button('Remember and check').getAttribute('aria-disabled')).toBe('true');
  });
});

describe('what left its source', () => {
  const gone = { 'ip:1.1.1.1': { since: 86400 * 20000, module: 'infra.dns', watch_id: 1 } };
  const graph = { nodes: new Map([['ip:1.1.1.1', { id: 'ip:1.1.1.1', type: 'ip', value: '1.1.1.1', trust: 'untrusted' }], ['ip:2.2.2.2', { id: 'ip:2.2.2.2', type: 'ip', value: '2.2.2.2', trust: 'untrusted' }]]), edges: new Map() };
  it('is marked in the table', async () => {
    view = await mount(<TableView graph={graph} onSelect={() => {}} modules={[]} utc gone={gone} />, 'ko');
    expect($$('.gone-mark').map((x) => x.textContent)).toEqual(['2024-10-04 확인부터 infra.dns에 나오지 않음']);
  });
  it('is marked in the details, also at the connection, and a registrar is not called the owner', async () => {
    replies['GET /api/cases/c/entities/domain%3Aa'] = { id: 'domain:a', type: 'domain', value: 'a', attrs: {}, relations: [
      { id: 'r1', src: 'domain:a', dst: 'ip:1.1.1.1', kind: 'resolves_to', attrs: {} }, { id: 'r2', src: 'domain:a', dst: 'organization:R', kind: 'registered_by', attrs: { role: 'registrar' } },
      { id: 'r3', src: 'domain:www.a', dst: 'domain:a', kind: 'subdomain_of', attrs: {} }] };
    // www.a is gone from another source, but this connection to it is current
    const watches = { list: [], gone: { r1: gone['ip:1.1.1.1'], 'domain:www.a': gone['ip:1.1.1.1'], 'domain:a': gone['ip:1.1.1.1'] }, reload: () => {} };
    view = await mount(<Inspector caseName="c" entityId="domain:a" modules={[]} watches={watches} onSelect={() => {}} utc />, 'ko');
    await tick();
    expect($$('.gone-mark')).toHaveLength(2);
    expect($$('.rel-group > .muted').map((x) => x.textContent)).toEqual(['IP 주소', '등록 기관', '상위 도메인 (이 항목을 가리킴)']);
  });
});

describe('an imported case', () => {
  const came = { at: 86400 * 20000, sha256: 'x', missing_evidence: 2 };
  const row = (name, x = {}) => ({ name, title: '한성', entities: 1, runs: 1, updated: 1, imported: came, ...x });
  it('says so on its card and is told apart from its twin', async () => {
    const cases = [row('a', { imported: null }), row('b'), row('c', { imported: { ...came, at: came.at + 5 } })];
    view = await mount(<CasesPage cases={cases} onOpen={() => {}} utc />, 'ko');
    expect($$('.case-name').map((x) => x.textContent)).toEqual(['한성', '한성 (가져옴 1)', '한성 (가져옴 2)']);
    expect($$('.case-card')[1].textContent).toContain('2024-10-04에 가져옴');
    expect(caseLabel(row('b'), [row('b')], (k) => k)).toBe('한성');
  });
  it('says how much evidence is missing and what came with the file', async () => {
    view = await mount(<><ImportedNote imported={came} utc /><ActorBadge actor="gui" before /><ActorBadge actor="imported:gui" /><ActorBadge actor="system" /></>, 'ko');
    expect($('.imported-note').textContent).toContain('없는 증거 파일: 2개');
    expect($$('.actor-badge').map((x) => x.textContent)).toEqual(['gui · 가져온 파일의 기록', 'gui · 가져온 파일의 기록', '자동']);
  });
});

it('the history names a repeated check and what it came to', async () => {
  const run = (id, watch) => ({ id, started: 100, finished: 101, actor: 'system', input: 'domain:a.example', entity_id: 'domain:a.example', level_max: 'passive', status: 'ok', stats: { entities: 9 }, results: [], watch });
  replies['GET /api/cases/c/runs'] = { live: [], history: [run('1', { changes: 7, first: 0, missed: 0 }), run('2', { changes: 0, first: 2, missed: 1 })] };
  replies['GET /api/cases/c/timeline'] = [];
  view = await mount(<RunHistory caseName="c" version={0} modules={[]} utc />, 'ko');
  await tick();
  const [a, b] = $$('.run-row').map((x) => x.textContent);
  expect(a).toContain('다시 확인 · a.example');
  expect(a).toContain('변경 7개');
  expect(b).toContain('상태를 기억함 · 못 한 것 1개');
  expect(a + b).not.toContain('결과 9개');
});

describe('AutoCheck', () => {
  it('is off until it is switched on, next to the sentence about privacy', async () => {
    replies['GET /api/watch/auto'] = { enabled: false, available: true, scheduled: { cases: 2, items: 5 } };
    replies['PUT /api/watch/auto'] = { enabled: true, available: true };
    view = await mount(<AutoCheck />);
    await tick();
    expect(view.host.textContent).toContain('5 items (cases: 2)');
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
    expect(onImported).toHaveBeenCalledWith({ name: 'case-1' });
  });
  // every code of core/importer.py and studio/server.py
  const CODES = { not_an_archive: 'other_file', damaged: 'damaged', too_large: 'unpacked', no_space: 'no_space', bad_name: 'altered', bad_member: 'altered', manifest: 'altered',
    hash: 'hash', schema: 'altered', newer: 'newer', bad_data: 'bad_data', audit: 'audit', empty: 'other_file', cut_off: 'damaged', new_code: 'other' };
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
