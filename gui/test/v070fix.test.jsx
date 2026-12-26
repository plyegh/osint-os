// 0.7.0, first review: drafts that cannot be saved, blocked checks, times with their zone, the same value again.
import { act, createRef } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { GuidesPage } from '../src/components/Guides.jsx';
import { Inspector } from '../src/components/Inspector.jsx';
import { OmniInput } from '../src/components/Omni.jsx';
import { ReportsPage } from '../src/components/Report.jsx';
import { RunResults } from '../src/components/RunResults.jsx';
import { ToolsPage } from '../src/components/Tools.jsx';
import { facts, fileDate, sunTable } from '../src/lib/attrs.js';
import { describeFinding } from '../src/lib/findings.js';
import { STRINGS, translate } from '../src/lib/i18n.js';
import { hostOf } from '../src/lib/input.js';
import { reason } from '../src/lib/errors.js';
import { SAVE_AFTER, tooLong } from '../src/lib/report.js';
import { newRun, reduceRun } from '../src/lib/run.js';
import { ownTools } from '../src/lib/tools.js';
import { click, json, key, mount, tick, type } from './helpers.jsx';

const ko = (k, p) => translate('ko', k, p);
let view;
let sent;
let routes;
beforeEach(() => {
  sent = [];
  routes = {};
  globalThis.fetch = vi.fn(async (u, init = {}) => {
    const k = `${init.method || 'GET'} ${u}`;
    sent.push([k, init.body && JSON.parse(init.body)]);
    const hit = Object.keys(routes).find((x) => k.startsWith(x));
    const v = hit ? routes[hit](k) : [];
    return v instanceof Response ? v : v === null ? new Response(null, { status: 204 }) : json(v);
  });
});
afterEach(async () => { await view?.done(); view = null; });
const button = (text) => [...view.host.querySelectorAll('button')].find((b) => b.textContent.trim() === text);
const write = (el, value) => act(async () => {
  Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(el, value);
  el.dispatchEvent(new Event('input', { bubbles: true }));
});

describe('a draft of the report', () => {
  const DRAFT = { title: 'T', author: '', summary: '', sections: ['summary'], appendix: [], mask: [] };
  const long = '가'.repeat(135);
  it('is saved without the field that is too long, which says so and is not cut', async () => {
    routes = { 'GET /api/cases/long/report/draft': () => DRAFT, 'PUT ': () => null };
    view = await mount(<ReportsPage caseName="long" />, 'ko');
    await tick();
    await type(view.host.querySelector('#rep-title'), long);
    await write(view.host.querySelector('#rep-summary'), '긴 결론');
    expect(view.host.querySelector('#rep-title').value).toBe(long);
    expect(view.host.querySelector('#rep-title-long').textContent).toContain('135');
    await tick(SAVE_AFTER + 50);
    const body = sent.at(-1)[1];
    expect(body.summary).toBe('긴 결론');
    expect('title' in body).toBe(false);
    expect(view.host.querySelector('.draft-state').textContent).toContain(ko('why.long'));
    await click(button(ko('rep.export')));                          // goes to the field instead of failing
    expect(document.activeElement.id).toBe('rep-title');
    expect(sent.some(([k]) => k.startsWith('POST'))).toBe(false);
    await type(view.host.querySelector('#rep-title'), '짧은 제목');
    await tick(SAVE_AFTER + 50);
    expect(sent.at(-1)[1].title).toBe('짧은 제목');
    expect(view.host.querySelector('.draft-state').textContent).toContain(ko('rep.draft.saved'));
  });
  it('that could not be saved is there again when the page is opened again', async () => {
    let ok = false;
    const onKept = vi.fn();
    routes = { 'GET /api/cases/kept/report/draft': () => DRAFT, 'PUT ': () => (ok ? null : json({ detail: 'English text', code: 'no_space' }, 507)) };
    view = await mount(<ReportsPage caseName="kept" onKept={onKept} />, 'ko');
    await tick();
    await write(view.host.querySelector('#rep-summary'), '사라지면 안 되는 글');
    await tick(SAVE_AFTER + 50);
    expect(view.host.textContent).toContain(ko('why.space'));
    expect(view.host.textContent).toContain(ko('rep.draft.here'));
    expect(view.host.textContent).not.toContain('English text');
    await view.done();
    await tick();
    expect(onKept.mock.calls).toEqual([[false]]);
    view = await mount(<ReportsPage caseName="kept" onKept={onKept} />, 'ko');
    await tick();
    expect(view.host.querySelector('#rep-summary').value).toBe('사라지면 안 되는 글');
    ok = true;
    await click(button(ko('common.retry')));
    await tick();
    expect(sent.at(-1)[1].summary).toBe('사라지면 안 되는 글');
    expect(view.host.querySelector('.draft-state').textContent).toContain(ko('rep.draft.saved'));
    expect(onKept.mock.calls).toEqual([[false], [true]]);
  });
  it('names the reason in our words', () => {
    expect([undefined, 404, 409, 422, 503, 507, 500].map((status) => reason({ status }))).toEqual(['noAnswer', 'gone', 'damaged', 'refused', 'busy', 'space', 'other']);
    for (const s of ['noAnswer', 'gone', 'damaged', 'refused', 'busy', 'space', 'other', 'long']) expect(STRINGS.ko).toHaveProperty([`why.${s}`]);
    expect(tooLong({ title: '😀'.repeat(120), author: '', summary: 'x'.repeat(100_001) })).toEqual(['summary']);
  });
});

describe('times and values', () => {
  it('keep the clock and the zone they were written with', () => {
    expect(fileDate('2026:11:28 18:12:05+09:00')).toBe('2026-11-28 18:12 (+09:00)');
    expect(fileDate('2026-11-28T09:12:05.123Z')).toBe('2026-11-28 09:12 (UTC)');
    expect(fileDate('2026:11:28 18:12:05')).toBe('2026-11-28 18:12');
    expect(fileDate('2026-11-28')).toBe('2026-11-28');
    expect(fileDate('0000:00:00 00:00:00')).toBe('');
    const img = { type: 'image', value: 'a.jpg', attrs: { exif: { DateTimeOriginal: '2026:11:28 18:12:05', OffsetTimeOriginal: '+09:00' } } };
    expect(facts(img, ko, 'ko').find((f) => f.key === 'taken').value).toBe('2026-11-28 18:12 (+09:00)');
  });
  const hour = (utc, el) => ({ utc, azimuth_deg: 135, elevation_deg: el, ...(el > 1 ? { shadow_azimuth_deg: 315, shadow_ratio: 1.234 } : {}) });
  const sun = { date: '2026-11-28', time_from: 'time', hours: [hour('2026-11-27T15:00:00Z', -40), hour('2026-11-28T00:00:00Z', 20), hour('2026-11-28T09:00:00Z', -9)], at: hour('2026-11-28T00:12:00Z', 21) };
  it('the sun table has the hours of daylight in the time of the place', async () => {
    const seoul = { id: 'geo:1', type: 'geo', value: '37.5,126.97', attrs: { sun }, sources: [] };
    expect(sunTable(seoul)).toMatchObject({ zone: '+09:00', guessed: false, rows: [{ time: '09:00', length: '1.2' }], at: { time: '09:12' } });
    expect(sunTable({ ...seoul, value: '48.8,2.3' })).toMatchObject({ zone: '+00:00', guessed: true });
    expect(sunTable({ ...seoul, value: '48.8,2.3', attrs: { sun, time: '2026:11:28 01:12:00+01:00' } })).toMatchObject({ zone: '+01:00', guessed: false });
    expect(sunTable({ ...seoul, attrs: { sun: { hours: [null, { utc: 'x' }] } } }).rows).toEqual([]);
    routes = { 'GET /api/cases/c/entities/': () => seoul };
    view = await mount(<Inspector caseName="c" entityId="geo:1" modules={[]} onSelect={() => {}} />, 'ko');
    await tick();
    expect(view.host.querySelectorAll('.sun-table tbody tr')).toHaveLength(1);
    expect(view.host.textContent).toContain('남동 135°');
    expect(view.host.textContent).not.toContain(ko('insp.nothing'));
  });
  it('a video and satellite images say what was found', () => {
    const got = (attrs, ty = 'url') => Object.fromEntries(facts({ type: ty, value: 'x', attrs }, ko, 'ko').map((f) => [f.key, f.value]));
    expect(got({ media: { title: 'V', channel: 'C', upload_date: '2026-11-28', duration: 3725, view_count: 1234 } }))
      .toEqual({ title: 'V', channel: 'C', uploaded: '2026-11-28', length: '1:02:05', views: '1,234' });
    expect(got({ gallery: { files: 2, post_metadata: [{ title: 'P', authors: ['a', 'b'] }] } })).toEqual({ files: '2', title: 'P', channel: 'a, b' });
    expect(got({ satellite_scenes: { days: 30, found: 12, newest: '2026-12-20T02:00:00Z' } }, 'geo')).toEqual({ scenes: '최근 30일 동안 12장', sceneNewest: '2026-12-20 02:00 (UTC)' });
  });
  it('a place says when', () => {
    expect(facts({ type: 'geo', value: '1,2', attrs: { time: '2026:11:28 18:12:03+09:00' } }, ko, 'ko')).toEqual([{ key: 'time', value: '2026-11-28 18:12 (+09:00)' }]);
  });
  it('an unknown tool is said in words', () => {
    const d = describeFinding({ kind: 'ai_generated', params: { tool: '', basis: 'IPTC' } }, { t: ko, lang: 'ko' });
    expect(d.sub[0]).toBe('도구 알 수 없음 · IPTC 표시, 서명 미검증');
  });
});

it('a check that only added details leads to them', async () => {
  const onSelect = vi.fn();
  const ev = (kind, module, data) => ({ kind, module, data });
  const run = [ev('started', null, { input: '1,2', entity: { id: 'geo:1,2' }, modules: ['media.sun'] }), ev('entity', 'media.sun', { id: 'geo:1,2', type: 'geo', value: '1,2' }),
    ev('module_finished', 'media.sun', { outcome: 'found' })].reduce(reduceRun, newRun('c', 'r'));
  view = await mount(<RunResults runs={[run]} modules={[]} onSelect={onSelect} onClose={() => {}} />, 'ko');
  await click(button(ko('result.facts')));
  expect(onSelect).toHaveBeenCalledWith('geo:1,2');
});

describe('the input', () => {
  const MODS = [{ name: 'infra.rdap', title: 'RDAP', level: 'passive', input_types: ['domain'], available: true },
    { name: 'infra.web', title: 'Web visit', title_ko: '직접 확인', level: 'direct', input_types: ['domain'], available: true }];
  const open = async (props = {}) => {
    const ref = createRef();
    const onRun = vi.fn();
    routes = { 'GET /api/detect': (u) => { const q = decodeURIComponent(u.split('q=')[1]); return [q.includes('/') ? { type: 'url', value: q } : { type: 'domain', value: q }]; } };
    view = await mount(<OmniInput ref={ref} modules={MODS} ceiling="passive" hasCase onRun={onRun} onOpenExternal={() => {}} onPhoneCountry={() => {}} {...props} />, 'ko');
    return { onRun, input: view.host.querySelector('input[type=text]'), choose: (mods) => act(async () => ref.current.choose(['domain'], mods)) };
  };
  it('says at once that the case does not allow the check, and leads to the setting', async () => {
    const onCaseSettings = vi.fn();
    const { choose } = await open({ onCaseSettings });
    await choose(['infra.web']);
    const banner = view.host.querySelector('.suggestion-panel').firstElementChild;
    expect(banner.textContent).toContain('직접 확인');
    expect(banner.textContent).toContain('대상에 접속');
    await click(button(ko('sugg.toSettings')));
    expect(onCaseSettings).toHaveBeenCalled();
    expect(view.host.querySelector('.suggestion-panel')).toBeNull();
  });
  it('offers a case when there is none, and nothing when the check is allowed', async () => {
    const onNewCase = vi.fn();
    const { choose } = await open({ hasCase: false, onNewCase });
    await choose(['infra.web']);
    await click(button(ko('top.newCase')));
    expect(onNewCase).toHaveBeenCalled();
    await choose(['infra.rdap']);
    expect(view.host.querySelector('.suggestion-panel')).toBeNull();
  });
  it('says that a check is not installed', async () => {
    const { choose } = await open({ modules: [{ ...MODS[0], available: false }] });
    await choose(['infra.rdap']);
    expect(view.host.querySelector('.suggestion-panel').textContent).toBe(ko('sugg.absent', { names: 'RDAP' }));
  });
  it('keeps the value for the next step about the same type', async () => {
    const { choose, input, onRun } = await open();
    await choose(['infra.rdap']);
    await type(input, 'example.com');
    await tick(260);
    await key(input, 'Enter');
    await choose(['infra.web']);
    expect(input.value).toBe('example.com');
    expect(view.host.querySelector('.banner.warn')).toBeTruthy();
    await choose(['infra.rdap']);
    await key(input, 'Enter');
    expect(onRun).toHaveBeenCalledTimes(2);
    expect(onRun.mock.calls[1][0]).toMatchObject({ input: 'example.com', type: 'domain', modules: ['infra.rdap'] });
  });
  it('offers the host of an address where a domain is wanted', async () => {
    const { choose, input, onRun } = await open();
    await choose(['infra.rdap']);
    await type(input, 'https://www.example.com/a?b');
    await tick(260);
    await click(button(ko('omni.useHost')));
    expect(input.value).toBe('www.example.com');
    await tick(260);
    await key(input, 'Enter');
    expect(onRun.mock.calls[0][0]).toMatchObject({ input: 'www.example.com', type: 'domain', modules: ['infra.rdap'] });
  });
  it('finds a host only where there is one', () => {
    expect([['domain', 'example.com/x'], ['domain', 'https://1.2.3.4/'], ['domain', 'https://[::1]/'], ['domain', '서울시청'], ['domain', 'a@b.example/'], ['ip', 'https://a.example/'], ['domain', 'javascript:alert(1)']]
      .map(([a, b]) => hostOf(a, b))).toEqual(['example.com', '', '', '', '', '', '']);
  });
  it('an IMO number needs no prefix', async () => {
    const { onRun, input } = await open({ modules: [{ name: 'media.vessel', title: 'V', level: 'passive', input_types: ['vessel'], available: true }] });
    routes = { 'GET /api/detect': () => [{ type: 'keyword', value: '9074729' }] };
    await type(input, '9074729');
    await tick(260);
    await click(view.host.querySelector('.type-chip'));
    await click([...view.host.querySelectorAll('.type-menu button')].find((b) => b.textContent.includes('선박')));
    await key(input, 'Enter');
    expect(onRun.mock.calls[0][0]).toMatchObject({ input: 'imo:9074729', type: 'vessel' });
  });
});

describe('tools and guides', () => {
  const OWN = [{ name: 'media.vessel', title: 'Ship', title_ko: '선박 위치', level: 'passive', input_types: ['vessel'], available: true },
    { name: 'infra.gleif', title: 'GLEIF', level: 'passive', input_types: ['organization'], available: true }];
  const props = { group: '', word: '', modules: OWN, ceiling: 'passive', caseName: 'c', onGroup: () => {}, onWord: () => {}, onRun: () => {}, onPickFile: () => {}, onOpenExternal: () => {}, onNewCase: () => {}, onAdded: () => {}, toast: () => {} };
  it('built-in tools follow what the server says the words are about', async () => {
    expect(ownTools(OWN, '', '배 위치', 'ko')).toEqual([]);
    expect(ownTools(OWN, '', '배 위치', 'ko', ['vessel']).map((m) => m.name)).toEqual(['media.vessel']);
    routes = { 'GET /api/catalog': () => ({ total: 0, items: [], groups: {}, types: ['organization'], ignored: ['우리'], none: 'no_tool' }) };
    view = await mount(<ToolsPage {...props} word="우리 회사 확인" />, 'ko');
    await tick(270);
    expect(view.host.querySelector('.tool-row').textContent).toContain('GLEIF');
    expect(view.host.textContent).toContain('빼고 찾은 말: 우리');
    expect(view.host.textContent).toContain(ko('tools.none.no_tool'));
  });
  it('say when something is left out on purpose', async () => {
    routes = { 'GET /api/catalog': () => ({ total: 0, items: [], groups: {}, types: [], ignored: [], none: 'policy' }) };
    view = await mount(<ToolsPage {...props} word="얼굴 검색" />, 'ko');
    await tick(270);
    expect(view.host.textContent).toContain(ko('tools.none.policy'));
  });
  it('the way back leads to the step', async () => {
    const step = (id) => ({ id, title: id, help: 'h', action: { kind: 'findings' } });
    routes = { 'GET /api/guides': () => [{ id: 'g', title: 'G', about: 'A', start_types: [], steps: [step('one'), step('two')] }], 'GET /api/cases/c/guides': () => ({}) };
    const onAction = vi.fn();
    const guide = (backTo) => <GuidesPage id="g" backTo={backTo} caseName="c" onAction={onAction} onOpen={() => {}} onNewCase={() => {}} nodes={new Map()} />;
    view = await mount(guide(null), 'ko');
    await tick();
    expect(document.activeElement.tagName).toBe('H1');
    await click(view.host.querySelectorAll('.guide-step > button')[1]);
    expect(onAction.mock.calls[0][2]).toBe('two');
    await view.done();
    view = await mount(guide('two'), 'ko');
    await tick();
    expect(document.activeElement.textContent).toContain('two');
  });
});
