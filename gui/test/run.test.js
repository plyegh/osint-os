// Run state, notices, history and finding sentences: pure functions.
import { describe, expect, it } from 'vitest';
import { facts, nextLinks } from '../src/lib/attrs.js';
import { describeFinding, findingGroup } from '../src/lib/findings.js';
import { duration, groupByDay, historyItems } from '../src/lib/history.js';
import { translate } from '../src/lib/i18n.js';
import { checkResults, elapsed, inputName, mergeRuns, newRun, reduceRun, runNotice } from '../src/lib/run.js';

const ev = (kind, module, data = {}) => ({ kind, module, data, ts: 100 });
const play = (events) => events.reduce(reduceRun, newRun('c', 'r1', 1));
const started = ev('started', '', { input: '/c/files/a.jpg', entity: { id: 'image:a.jpg' }, modules: ['m1', 'm2'] });

describe('reduceRun', () => {
  it('counts distinct finds without its own input and tracks what runs now', () => {
    let r = play([started, ev('module_started', 'm1'), ev('module_started', 'm2'), ev('entity', 'm1', { id: 'image:a.jpg' }),
      ev('entity', 'm1', { id: 'geo:1,2' }), ev('entity', 'm2', { id: 'geo:1,2' })]);
    expect(r.found).toEqual(['geo:1,2']);
    expect(r.active).toEqual(['m1', 'm2']);
    r = reduceRun(r, ev('module_finished', 'm2'));
    expect(r.active).toEqual(['m1']);
    expect([r.modules_done, r.modules_total, r.started]).toEqual([1, 2, 100]);
  });

  it('puts unknown error codes under "error"', () => {
    expect(play([started, ev('module_error', 'm1', { code: '<x>' })]).codes).toEqual({ error: 1 });
  });
});

describe('runNotice', () => {
  const offline = (n, more = []) => play([started, ...['m1', 'm2'].slice(0, n).map((m) => ev('module_error', m, { code: 'offline' })), ...more]);
  it('knows nothing to run, offline and partly offline', () => {
    expect(runNotice({ ...play([started]), status: 'nothing_to_run' })).toBe('nothing_to_run');
    expect(runNotice(offline(2))).toBe('offline');
    expect(runNotice(offline(1))).toBe('offline_partly');
    expect(runNotice(offline(2, [ev('entity', 'm3', { id: 'ip:1' })]))).toBe('offline_partly');
    expect(runNotice({ ...offline(2), status: 'cancelled' })).toBeNull();
    expect(runNotice({ ...play([started]), status: 'partial' })).toBeNull();
    expect(runNotice(play([started, ev('run_error', '', { message: 'boom' })]))).toBe('failed');
  });

  it('merges a queue into one result', () => {
    const ok = { ...play([started, ev('entity', 'm1', { id: 'ip:1' })]), status: 'ok' };
    const none = { ...play([started]), status: 'nothing_to_run' };
    expect(mergeRuns([none, ok]).status).toBe('ok');
    expect(mergeRuns([none, none]).status).toBe('nothing_to_run');
    const all = mergeRuns([ok, ok, offline(2)]);
    expect([all.found.length, all.modules_total, all.codes.offline]).toEqual([1, 6, 2]);
    expect(runNotice(all)).toBe('offline_partly');
  });
});

it('elapsed and input names', () => {
  expect([elapsed(5), elapsed(65), elapsed(3700), elapsed(-3)]).toEqual(['0:05', '1:05', '1:01:40', '0:00']);
  expect([inputName('/home/a/files/사진.jpg'), inputName('https://a.example/x'), inputName('a/b')]).toEqual(['사진.jpg', 'https://a.example/x', 'a/b']);
});

describe('history', () => {
  it('is one row per run with the last state of every check', () => {
    const runs = [{ id: 'r1', started: 10, finished: 75 }, { id: 'r2', started: 90000, finished: null }];
    const items = historyItems(runs, [
      { kind: 'module.start', run_id: 'r1', module: 'm1', ts: 11 }, { kind: 'module.error', run_id: 'r1', module: 'm1', ts: 12, message: 'x', code: 'offline' },
      { kind: 'note', ts: 50, entity_id: 'ip:1' }, { kind: 'module.start', run_id: 'gone', module: 'm', ts: 1 }]);
    expect(items.map((x) => x.kind)).toEqual(['run', 'note', 'run']);
    expect(items[2].modules).toEqual([{ module: 'm1', state: 'error', message: 'x', code: 'offline' }]);
    expect(groupByDay(items, (ts) => (ts > 80000 ? 'b' : 'a')).map((d) => [d.day, d.items.length])).toEqual([['b', 1], ['a', 2]]);
    const t = (k, p) => translate('en', k, p);
    expect([duration(runs[0], t), duration(runs[1], t)]).toEqual(['1 min 5 s', '']);
  });
});

describe('describeFinding', () => {
  const ctx = (lang) => ({ t: (k, p) => translate(lang, k, p), lang, nodes: new Map(), modules: [], utc: true });
  const f = (kind, params, more = {}) => ({ id: '1', severity: 'info', kind, params, entity_id: 'image:a.jpg', module: 'm', evidence: [], status: 'open', ...more });
  it('uses the parameters of the engine (core/findings.py)', () => {
    for (const lang of ['en', 'ko']) {
      const say = (x) => { const d = describeFinding(x, ctx(lang)); return [d.title, ...d.sub].join(' | '); };
      const text = [
        [f('ai_generated', { file: 'a.jpg', tool: 'Midjourney', basis: 'C2PA' }), 'Midjourney'],
        [f('type_mismatch', { file: 'a.jpg', detail: 'png' }), 'png'],
        [f('module_failed', { module: 'x.y', code: 'offline', message: '', input: 'a' }), translate(lang, 'err.code.offline')],
        [f('hidden_text', { value: 'v', characters: ['U+200B'], text: '' }), 'U+200B'],
        [f('disposable_email', { email: 'a@b.example' }), 'a@b.example'],
        [f('location', { file: 'a.jpg', lat: '37.5', lon: '127.0', source_id: 'image:a.jpg' }), '37.5, 127.0'],
        [f('document_field', { file: 'a.pdf', label: 'Name', value: 'Tomos', group: 'person' }), 'Name: Tomos'],
        [f('ocr_text', { file: 'a.jpg', text: 'HELLO', confidence: 81 }), '81'],
        [f('date', { file: 'a.pdf', date: '07/12/2024', readings: ['2024-12-07', '2024-07-12'] }), '2024-07-12'],
        [f('contacts', { type: 'email', count: 7, values: ['a@b.example'] }), 'a@b.example, …'],
        [f('edited_with', { file: 'a.jpg', tool: 'GIMP', date: '2024' }), 'GIMP'],
        [f('email_suspicious', { file: 'm.eml', signs: [{ code: 'from_decoy', shown: 'help@bank.example', real: 'x@evil.example' }, { code: 'nope' }, null] }), 'help@bank.example'],
        [f('email_suspicious', { file: 'm.eml', signs: [{ code: 'link_text', shown: 'bank.example', real: 'evil.example' }] }), 'evil.example'],
        [f('dangerous_attachment', { file: 'm.eml', name: 'a.pdf.exe', flags: ['double_extension', 'x'] }), translate(lang, 'finding.flag.double_extension')],
        [f('same_business_number', { number: '124-81-00998', domains: ['a.example', 'b.example'], count: 7 }), 'a.example, b.example, …'],
        [f('shared_certificate', { domains: ['a.example', 'b.example'], certificate: 'x', since: '2026-04-01' }), '2026-04-01'],
        [f('young_domain', { domain: 'a.example', registered: '2026-11-24', days: 35 }), '35'],
        [f('shared_ip', { domains: ['a.example', 'b.example'], ips: ['93.184.216.34'] }), '93.184.216.34'],
        [f('same_favicon', { domains: ['a.example', 'b.example'] }), 'a.example, b.example'],
        [f('same_picture', { file: 'a.jpg', domains: ['a.example', 'b.example'] }), 'a.example, b.example | a.jpg'],
        [f('same_picture', { file: 'a.jpg', domains: ['a.example', 'b.example'], distance: 4 }), '64'], [f('same_picture', {}), '?'],
        [f('shared_certificate', { domains: 5 }), ''], [f('same_business_number', {}), ''], [f('shared_ip', null), ''],
        [f('brand_new_kind', { value: 'zz' }), 'zz'],
      ];
      for (const [x, part] of text) {
        expect(say(x)).toContain(part);
        expect(say(x)).not.toMatch(/undefined|\[object|\{|finding\./);
      }
    }
  });
  it('survives odd parameters and groups labelled fields', () => {
    expect(describeFinding(f('email_suspicious', { signs: 'x' }), ctx('en')).title).toContain('phishing');
    expect(describeFinding(f('dangerous_attachment', { flags: 5 }), ctx('en')).title).toContain('?');
    expect(describeFinding(f('contacts', null), ctx('en')).title).toBeTruthy();
    expect(describeFinding(f('ocr_text', { text: { a: 1 } }), ctx('en')).title).not.toContain('object');
    expect(findingGroup(f('document_field', { group: 'place' }))).toBe('place');
    expect(findingGroup(f('document_field', { group: 'person' }))).toBe('text');
    expect(findingGroup(f('young_domain', {}))).toBe('site');
  });
});

describe('nextLinks', () => {
  it('finds the links of the nested link packs and skips anything that is no web address', () => {
    const { links } = nextLinks({
      search_links: { google: 'https://g.example/?q=a' },
      korea_links: { links: { naver: 'https://n.example/?q=a' }, open_and_search: { dart: 'https://d.example/' } },
      field_links: { aircraft: { links: { adsb: 'https://a.example/' } }, bad: { links: { x: 'javascript:alert(1)' } } },
    });
    expect(links.map((l) => l.label)).toEqual(['Google', 'Naver', 'Dart', 'Adsb']);
    expect(links.filter((l) => l.manual).map((l) => l.label)).toEqual(['Dart']);
  });
});

describe('facts of the sanctions check', () => {
  const t = (k, v) => (v ? `${k}:${JSON.stringify(v)}` : k);
  it('never reads as an all-clear when no list was checked', () => {
    const f = facts({ type: 'person', attrs: { sanctions_check: { candidates: 0, lists: [], not_checked: ['OFAC', 'UN'] } } }, t, 'en');
    expect(f).toEqual([{ key: 'sanctionsNot', value: 'OFAC, UN' }]);
  });
});

describe('checks that were not asked', () => {
  it('a private name counts as not checked, not as an error', () => {
    let r = reduceRun(newRun('c', 'r'), { kind: 'started', data: { modules: ['infra.crtsh'] } });
    r = reduceRun(r, { kind: 'log', module: 'infra.crtsh', data: { skipped: true, code: 'private_not_sent', level: 'info', message: 'x' } });
    const [c] = checkResults(r);
    expect([c.state, c.incomplete, c.notes[0].code]).toEqual(['not_checked', true, 'private_not_sent']);
  });
});
