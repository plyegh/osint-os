// 0.5.0 review: no all-clear for what was not checked, candidates stay candidates, hints for a value that does not fit.
import { createRef } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../src/App.jsx';
import { FindingsView } from '../src/components/Findings.jsx';
import { Inspector } from '../src/components/Inspector.jsx';
import { OmniInput } from '../src/components/Omni.jsx';
import { ReportsPage } from '../src/components/Report.jsx';
import { RunLogView } from '../src/components/RunLog.jsx';
import { RunResults } from '../src/components/RunResults.jsx';
import { SourcesSection } from '../src/components/Settings.jsx';
import { facts } from '../src/lib/attrs.js';
import { translate } from '../src/lib/i18n.js';
import { misfit } from '../src/lib/input.js';
import { checkResults, newRun, reduceRun, totals } from '../src/lib/run.js';
import { click, json, key, mount, tick, type } from './helpers.jsx';

const T = (lang) => (k, p) => translate(lang, k, p);
const ev = (kind, module, data = {}) => ({ kind, module, data, ts: 100 });
const play = (input, modules, events) => [ev('started', '', { input: input.value, entity: input, modules }), ...events, ev('finished', '', { status: 'ok' })]
  .reduce(reduceRun, newRun('c', 'r1', 1));
const person = { id: 'person:J', type: 'person', value: 'J' };
const none = (reason) => ['OFAC SDN', 'UN', 'UK'].map((list) => ({ list, reason }));
const sanctions = (check) => ev('entity', 'person.sanctions', { ...person, attrs: { sanctions_check: check } });
const finished = (m, ...notes) => ev('module_finished', m, { notes });
const nolists = () => play(person, ['person.sanctions'], [sanctions({ candidates: 0, refs: [], lists: [], not_checked: none('missing'), left_out: 0 }),
  finished('person.sanctions', { level: 'warning', message: 'raw words', code: 'list_missing' })]);
let view;
const button = (text) => [...document.querySelectorAll('button')].find((b) => b.textContent.trim() === text);
beforeEach(() => { Element.prototype.scrollTo ||= () => {}; });
afterEach(async () => { await view?.done(); view = null; });

describe('result of every check (X4)', () => {
  const state = (run) => checkResults(run).map((c) => c.state);
  it('tells found, nothing, not checked and failed apart', () => {
    expect(state(nolists())).toEqual(['not_checked']);
    const run = play({ id: 'aircraft:1', type: 'aircraft', value: '1' }, ['a.found', 'b.none', 'c.fail', 'd.skip', 'e.private', 'f.facts', 'g.never'], [
      ev('entity', 'a.found', { id: 'geo:1,2', type: 'geo', value: '1,2' }), finished('a.found'),
      finished('b.none', { level: 'info', message: 'x', code: 'not_heard_adsb' }),
      ev('module_error', 'c.fail', { code: 'offline', message: 'x' }),
      ev('log', 'd.skip', { level: 'warning', message: 'x', skipped: true, code: 'needs_key' }),
      finished('e.private', { level: 'info', message: 'x', code: 'private_not_sent' }),
      ev('entity', 'f.facts', { id: 'aircraft:1', type: 'aircraft', value: '1' }), finished('f.facts')]);
    expect(Object.fromEntries(checkResults(run).map((c) => [c.module, c.state]))).toEqual({
      'a.found': 'found', 'b.none': 'nothing', 'c.fail': 'failed', 'd.skip': 'not_checked', 'e.private': 'not_checked', 'f.facts': 'facts', 'g.never': 'not_checked' });
    expect(totals([run])).toEqual({ f: 1, e: 4, z: 1 });
  });
  it('a check that missed one list is incomplete, also when the others had nothing', () => {
    const run = play(person, ['person.sanctions'], [sanctions({ candidates: 0, refs: [], lists: [{ list: 'UN', hits: 0 }], not_checked: [{ list: 'UK', reason: 'damaged' }], left_out: 0 }),
      finished('person.sanctions', { level: 'warning', message: 'x', code: 'list_missing' })]);
    expect(checkResults(run)[0]).toMatchObject({ state: 'nothing', incomplete: true });
    expect(totals([run]).e).toBe(1);
  });
  it('takes the outcome of the engine, and "partial" as a doubt only without finds', () => {
    const part = { level: 'warning', message: 'x', code: 'partial' };
    const run = play(person, ['a', 'b', 'c'], [ev('entity', 'a', { id: 'url:1', type: 'url', value: '1' }), ev('module_finished', 'a', { outcome: 'found', notes: [part] }),
      ev('module_finished', 'b', { outcome: 'nothing', notes: [part] }), ev('entity', 'c', person), ev('module_finished', 'c', { outcome: 'not_checked', notes: [] })]);
    expect(Object.fromEntries(checkResults(run).map((c) => [c.module, [c.state, c.incomplete]]))).toEqual({ a: ['found', false], b: ['nothing', true], c: ['not_checked', true] });
  });
  it('uses the messages of the run when the engine sends no notes', () => {
    const run = play(person, ['m'], [ev('log', 'm', { level: 'info', message: 'nobody here', code: 'no_result' }), ev('module_finished', 'm', {})]);
    expect(checkResults(run)[0].notes).toEqual([{ level: 'info', message: 'nobody here', code: 'no_result' }]);
  });
  it('is shown in words, with the limit, and raw text closed', async () => {
    const run = play({ id: 'vessel:1', type: 'vessel', value: '1' }, ['media.vessel', 'x.odd'], [
      finished('media.vessel', { level: 'info', message: 'RAW1', code: 'not_seen_baltic' }), finished('x.odd', { level: 'info', message: '<img src=x>RAW2' })]);
    view = await mount(<RunResults runs={[run]} modules={[]} onSelect={() => {}} onClose={() => {}} />, 'ko');
    expect(view.host.textContent).toContain('발트해');
    expect(view.host.textContent).not.toContain('RAW1');
    expect(view.host.querySelector('details.raw-note').open).toBe(false);
    expect(view.host.querySelector('img')).toBeNull();
  });
  it('names a position that was found and opens it', async () => {
    const onSelect = vi.fn();
    const run = play({ id: 'vessel:1', type: 'vessel', value: '1' }, ['media.vessel'], [ev('entity', 'media.vessel', { id: 'geo:59.3,24.1', type: 'geo', value: '59.3,24.1' }), finished('media.vessel')]);
    view = await mount(<RunResults runs={[run]} modules={[]} onSelect={onSelect} onClose={() => {}} />);
    await click([...view.host.querySelectorAll('button')].find((b) => b.textContent.includes('59.3,24.1')));
    expect(onSelect).toHaveBeenCalledWith('geo:59.3,24.1');
  });
  it('puts checks that ended the same way on one line', async () => {
    const private_ = { level: 'info', message: 'x', code: 'private_not_sent' };
    view = await mount(<RunResults runs={[play({ id: 'ip:1', type: 'ip', value: '10.0.0.1' }, ['a', 'b'], [finished('a', private_), finished('b', private_)])]} modules={[]} onSelect={() => {}} onClose={() => {}} />);
    expect(view.host.querySelectorAll('.result-lines li')).toHaveLength(1);
    expect(view.host.querySelector('.result-name').textContent).toBe('a, b');
  });
  it('shows no green tick when nothing was checked', async () => {
    view = await mount(<RunResults runs={[nolists()]} modules={[]} onSelect={() => {}} onClose={() => {}} />);
    expect(view.host.querySelector('.state-ok')).toBeNull();
    expect(view.host.textContent).toContain('not checked');
  });
});

describe('findings about lists', () => {
  const f = (kind, params, more = {}) => ({ id: kind, kind, severity: 'check', params, status: 'open', entity_id: 'person:J', module: 'person.sanctions', evidence: [], ...more });
  const show = async (list, lang, more = {}) => {
    view = await mount(<FindingsView findings={{ list, setStatus: vi.fn(async () => {}) }} graph={{ nodes: new Map([['person:J', { value: 'J' }]]) }} modules={[]}
      onSelect={() => {}} onRetry={() => {}} onInvestigate={() => {}} {...more} />, lang);
    return view.host;
  };
  it('list_missing says so, gives the command and no verdict', async () => {
    for (const [lang, words] of [['en', 'were not checked'], ['ko', '확인하지 못했어요']]) {
      const host = await show([f('list_missing', { input: 'J', lists: ['OFAC SDN', 'UN'], reason: 'missing' })], lang);
      expect(host.textContent).toContain(words);
      expect(host.textContent).toContain('OFAC SDN, UN');
      expect(host.querySelector('code.command').textContent).toBe('osint data update sanctions');
      expect(host.querySelector('.command + button').getAttribute('aria-label')).toBe(translate(lang, 'lists.copy'));
      expect(button(translate(lang, 'find.confirm'))).toBeUndefined();
      await view.done();
      view = null;
    }
  });
  it('is said once for many items', async () => {
    const host = await show(['1', '2', '3'].map((id) => f('list_missing', { input: id, lists: ['UN'], reason: 'missing' }, { id })).concat(f('list_missing', { input: '4', lists: ['UK'], reason: 'missing' }, { id: '4' })), 'en');
    expect(host.querySelectorAll('.view-pad > .findings > li')).toHaveLength(2);
    expect(host.querySelector('details.failed-checks').textContent).toContain('(2)');
  });
  it('offers no download when the lists cannot answer', async () => {
    const host = await show([f('list_missing', { input: 'J', lists: ['UN'], reason: 'unsupported' })], 'en');
    expect(host.querySelector('.command')).toBeNull();
  });
  it('asks "same or different subject" and opens the candidate', async () => {
    const onSelect = vi.fn();
    const p = { input: 'J', matched_name: 'J', list: 'UN', ref: '1', score: 90, candidate_id: 'person:J [UN 1]' };
    let host = await show([f('sanctions_candidate', p)], 'ko', { onSelect });
    expect(button('같은 대상으로 판단')).toBeTruthy();
    expect(button('다른 대상')).toBeTruthy();
    expect(button('확인함')).toBeUndefined();
    await click(host.querySelector('.finding-title'));
    expect(onSelect).toHaveBeenCalledWith('person:J [UN 1]');
    await view.done();
    host = await show([f('sanctions_candidate', p, { status: 'confirmed' })], 'en');
    expect(host.textContent).toContain('You judged this to be the same subject');
    expect(host.textContent).not.toContain('Confirmed by you');
    expect(host.querySelector('.state-ok')).toBeNull();
  });
  it('an empty list of findings is no all-clear', () => {
    expect(translate('en', 'find.emptyItems', { n: 3 })).toContain('not mean');
    expect(translate('ko', 'find.emptyItems', { n: 3 })).toContain('뜻은 아니에요');
  });
});

describe('facts of the sanctions check', () => {
  const lists = [{ list: 'OFAC SDN', list_date: '2026-12-01', hits: 2 }, { list: 'UN', list_date: '2026-12-02', hits: 0 }];
  const get = (c) => Object.fromEntries(facts({ type: 'person', attrs: { sanctions_check: c } }, T('en'), 'en').map((f) => [f.key, f.value]));
  it('names only the lists with hits, the others apart', () => {
    const got = get({ candidates: 2, lists, not_checked: [{ list: 'UK', reason: 'damaged' }], left_out: 0 });
    expect(got.sanctions).toContain('OFAC SDN');
    expect(got.sanctions).not.toContain('UN');
    expect(got.sanctionsNone).toBe('UN (downloaded 2026-12-02)');
    expect(got.sanctionsNot).toBe('UK (file damaged)');
  });
  it('never says "no similar name" while matches were left out', () => {
    const got = get({ candidates: 2, lists, not_checked: [], left_out: 12 });
    expect(got.sanctionsNone).toBeUndefined();
    expect(got.sanctionsLeftOut).toContain('12');
    expect(got.sanctionsLeftOut).toContain('UN');
  });
});

describe('details of a candidate', () => {
  const open = async (ent) => {
    globalThis.fetch = vi.fn(async () => json({ trust: 'untrusted', sources: [], evidence: [], relations: [], notes: [], ...ent }));
    view = await mount(<Inspector caseName="c" entityId={ent.id} modules={[]} onSelect={() => {}} onPivot={() => {}} />);
    await tick();
    return view.host;
  };
  it('shows what the list says about it', async () => {
    const host = await open({ id: 'person:x', type: 'person', value: 'Q [UN 1]', attrs: { match: { score: 88, matched_name: 'QU', list: 'UN', list_date: '2026-12-01', ref: '1' },
      listed_as: 'person', program: 'DPRK', details: 'born 1960', note: 'x' } });
    const text = host.querySelector('.attrs').textContent;
    for (const w of ['born 1960', 'DPRK', 'UN', '2026-12-01', '88', 'QU']) expect(text).toContain(w);
    expect(host.querySelector('.warn-chips').textContent).toContain('same name');
  });
  it('warns on a Wikidata item too', async () => {
    const host = await open({ id: 'url:w', type: 'url', value: 'https://www.wikidata.org/wiki/Q42', attrs: { match: { score: 100, matched_name: 'QU', list: 'Wikidata' }, wikidata: { description: 'writer', born: '1952-03-11' } } });
    expect(host.querySelector('.warn-chips').textContent).toContain('same name');
    expect(host.querySelector('.attrs').textContent).toContain('1952-03-11');
  });
});

describe('a value that does not fit the type', () => {
  it('is known without asking the server', () => {
    const bad = [['geo', '서울시청'], ['geo', '95, 10'], ['aircraft', 'HL7611'], ['aircraft', 'KE901'], ['vessel', 'imo:9074728'], ['vessel', '9074728'], ['ip', '1.2.3'], ['email', 'abc'],
      ['phone', 'abc'], ['domain', '서울시청'], ['url', 'x y'], ['hash', 'zz'], ['asn', 'x'], ['netblock', 'x'], ['username', 'a b']];
    for (const [ty, v] of bad) expect([ty, v, misfit(ty, v, [{ type: 'keyword', value: v }])]).toEqual([ty, v, true]);
    const good = [['geo', '37.5, 127'], ['aircraft', '71C0DE'], ['aircraft', 'icao: 71c0de'], ['vessel', 'IMO 9074729'], ['vessel', '9074729'], ['vessel', '440123456'], ['email', 'a@b.example'], ['phone', '010-1234-5678'],
      ['domain', '한국.example'], ['url', 'a.example'], ['hash', 'ABCDEF12'], ['asn', 'AS1'], ['netblock', '10.0.0.0/8'], ['username', '@홍길동'], ['person', '?'], ['organization', '1'], ['crypto_address', 'x']];
    for (const [ty, v] of good) expect([ty, v, misfit(ty, v, [])]).toEqual([ty, v, false]);
    expect(misfit('ip', '::1', [{ type: 'ip', value: '::1' }])).toBe(false);
  });
  const mod = (name, ...input_types) => ({ name, title: name, description: '', level: 'passive', input_types, available: true, missing: [] });
  const modules = [mod('m.air', 'aircraft'), mod('m.ship', 'vessel'), mod('m.key', 'keyword')];
  const open = async (lang) => {
    globalThis.fetch = vi.fn(async (url) => json(String(url).includes('/api/detect') ? [{ type: 'keyword', value: 'x' }] : []));
    const ref = createRef();
    const onRun = vi.fn();
    view = await mount(<OmniInput ref={ref} modules={modules} ceiling="passive" onRun={onRun} onOpenExternal={() => {}} onPhoneCountry={() => {}} />, lang);
    return { input: view.host.querySelector('input[type=text]'), ref, onRun };
  };
  it('gets a hint and does not start', async () => {
    const { act } = await import('react');
    for (const lang of ['en', 'ko']) {
      const { input, ref, onRun } = await open(lang);
      await act(async () => ref.current.choose(['aircraft']));
      await type(input, 'HL7611');
      await tick(260);
      expect(view.host.querySelector('#omni-hint').textContent).toContain(translate(lang, 'bad.aircraft'));
      expect(input.getAttribute('aria-describedby')).toBe('omni-hint');
      await key(input, 'Enter');
      await key(input, 'Enter', { ctrlKey: true });
      expect(onRun).not.toHaveBeenCalled();
      await type(input, '71c0de');
      await tick(260);
      expect(view.host.querySelector('#omni-hint')).toBeNull();
      await key(input, 'Enter');
      expect(onRun).toHaveBeenCalledTimes(1);
      await view.done();
      view = null;
    }
  });
  it('a mistyped IMO number is no keyword search', async () => {
    const { input, onRun } = await open('en');
    await type(input, 'imo:9074728');
    await key(input, 'Enter');
    await tick(260);
    expect(onRun).not.toHaveBeenCalled();
    expect(view.host.querySelector('#omni-hint').textContent).toContain('IMO');
  });
});

describe('run log and settings', () => {
  it('has words for known codes and keeps raw text closed', async () => {
    globalThis.fetch = vi.fn(async (url) => json(String(url).endsWith('/runs')
      ? { live: [], history: [{ id: 'r', results: [{ module: 'person.sanctions', outcome: 'not_checked', notes: [{ level: 'warning', message: 'RAWNOTE', code: 'list_missing' }] }], started: 1, finished: 2, status: 'ok', input: 'J', level_max: 'passive', actor: 'gui', stats: {} }] }
      : [{ kind: 'module.finish', run_id: 'r', module: 'person.sanctions', ts: 2 },
        { kind: 'module.error', run_id: 'r', module: 'm2', ts: 2, code: 'offline', message: 'RAWERR' }]));
    view = await mount(<RunLogView results={[]} caseName="c" modules={[]} />, 'ko');
    await tick();
    expect(view.host.querySelector('.state-ok')).toBeNull();
    expect(view.host.textContent).toContain('연결 안 됨');
    expect(view.host.textContent).toContain(translate('ko', 'note.list_missing'));
    for (const d of view.host.querySelectorAll('details.raw-note')) expect(d.open).toBe(false);
    expect(view.host.querySelector('details.raw-note').textContent).toContain('RAWERR');
  });
  it('describes the source keys in Korean', async () => {
    globalThis.fetch = vi.fn(async () => json([{ name: 'github_token', description: 'EN words', set: false }, { name: 'other_key', description: 'EN other', set: false }]));
    view = await mount(<SourcesSection />, 'ko');
    await tick();
    expect(view.host.textContent).not.toContain('EN words');
    expect(view.host.textContent).toContain('EN other');
  });
  it('asks for the report in the language of the screen', async () => {
    globalThis.fetch = vi.fn(async () => json([]));
    view = await mount(<ReportsPage caseName="c" />, 'ko');
    await click(button(translate('ko', 'rep.export')));
    expect(globalThis.fetch.mock.calls.some(([u]) => u === '/api/cases/c/report?lang=ko')).toBe(true);
  });
});

describe('App', () => {
  let es;
  const start = async ({ width = 1280, findings = [] } = {}) => {
    window.innerWidth = width;
    window.location.hash = '#/investigate';
    globalThis.EventSource = class { constructor() { this.l = {}; es = this; } addEventListener(k, f) { this.l[k] = f; } close() {} };
    globalThis.EventSource.CLOSED = 2;
    globalThis.fetch = vi.fn(async (u, init) => {
      const url = String(u);
      if (url === '/api/prefs') return json({ lang: 'en', lastCase: 'c' });
      if (url === '/api/cases') return json([{ name: 'c', title: 'c' }]);
      if (url === '/api/cases/c') return json({ name: 'c', title: 'c', counts: { entities: 1 } });
      if (url.includes('/detect')) return json([{ type: 'person', value: 'J' }]);
      if (url === '/api/modules') return json([{ name: 'person.sanctions', title: 'Lists', description: '', level: 'passive', input_types: ['person'], available: true }]);
      if (url.includes('/entities?')) return json([{ ...person, attrs: {}, sources: [] }]);
      if (url.includes('/entities/')) return json({ ...person, attrs: {}, sources: [] });
      if (url.endsWith('/graph')) return json({ nodes: [], edges: [] });
      if (url.endsWith('/findings')) return json(findings);
      if (url.endsWith('/runs')) return json(init?.method === 'POST' ? { run_id: 'r1' } : { live: [], history: [] });
      if (url === '/api/health') return json({ version: 'x' });
      return json([]);
    });
    view = await mount(<App />);
    await tick(5);
  };
  const run = async (events) => {
    const { act } = await import('react');
    const input = view.host.querySelector('.omni input');
    await type(input, 'J');
    await tick(260);
    await key(input, 'Enter');
    await tick(5);
    await act(async () => { events.forEach((e, i) => es.l.run({ data: JSON.stringify(e), lastEventId: String(i) })); es.l.end({ data: '{"status":"ok"}' }); });
    await tick(10);
  };
  const events = [ev('started', '', { input: 'J', entity: person, modules: ['person.sanctions'] }),
    sanctions({ candidates: 0, refs: [], lists: [], not_checked: none('missing'), left_out: 0 }), finished('person.sanctions', { level: 'warning', message: 'x', code: 'list_missing' })];
  it('says what was not checked: toast, result line and announcement', async () => {
    await start();
    await run(events);
    expect(view.host.querySelector('.toast-ok')).toBeNull();
    expect(view.host.querySelector('.toast').textContent).toContain('1 not completed');
    expect(view.host.querySelector('.run-results').textContent).toContain('not checked');
    expect(view.host.querySelector('.sr-only[role=status]').textContent).toBe(translate('en', 'run.announceEnd', { f: 0, e: 1, z: 0 }));
  });
  it('translates bad_value of the server', async () => {
    await start();
    const inner = globalThis.fetch;
    globalThis.fetch = vi.fn(async (u, init) => (init?.method === 'POST' && String(u).endsWith('/runs')
      ? json({ detail: 'the value does not fit the chosen type', code: 'bad_value', type: 'person' }, 422) : inner(u, init)));
    const input = view.host.querySelector('.omni input');
    await type(input, 'J');
    await tick(260);
    await key(input, 'Enter');
    await tick(10);
    expect(view.host.querySelector('.toast-error').textContent).toContain(translate('en', 'bad.other'));
  });
  it('does not cover the result with Details on a narrow window', async () => {
    const quiet = [events[0], finished('person.sanctions')];
    await start({ width: 1024 });
    await run(quiet);
    expect(view.host.querySelector('.dock')).toBeNull();
    await view.done();
    await start({ width: 1280 });
    await run(quiet);
    expect(view.host.querySelector('.dock')).toBeTruthy();
  });
  it('shows the tiles again on request, until something starts', async () => {
    await start();
    expect(view.host.querySelector('.start')).toBeNull();
    await click(view.host.querySelector('.more-tiles'));
    expect(view.host.querySelectorAll('.start-tile').length).toBeGreaterThan(10);
    await run(events);
    expect(view.host.querySelector('.start')).toBeNull();
  });
});
