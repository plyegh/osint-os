// 1.0.0: what is not shown is said, a full disk is not damage, times in the chosen zone, Tor and live sessions, About.
import { act } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import App from '../src/App.jsx';
import { AboutSection } from '../src/components/About.jsx';
import { CasesPage } from '../src/components/Cases.jsx';
import { ExternalLinkDialog, openInShell } from '../src/components/common.jsx';
import { ExportSection } from '../src/components/Export.jsx';
import { ROWS, TableView } from '../src/components/Graph.jsx';
import { SettingsPage } from '../src/components/Settings.jsx';
import { problem, reason } from '../src/lib/errors.js';
import { mostConnected } from '../src/lib/graph.js';
import { translate } from '../src/lib/i18n.js';
import { loadItems, PART } from '../src/lib/items.js';
import { formatDay, formatTs } from '../src/lib/safe.js';
import { zoneOf, zones } from '../src/lib/zones.js';
import { click, json, key, mount, tick, type } from './helpers.jsx';

const none = () => {};
let view;
afterEach(async () => { await view?.done(); view = null; window.location.hash = ''; document.body.innerHTML = ''; });
const button = (text) => [...document.querySelectorAll('button')].find((b) => b.textContent.trim() === text || b.getAttribute('aria-label') === text);
const item = (i, ty = 'domain') => ({ id: `${ty}:d${i}`, type: ty, value: `d${i}`, trust: 'untrusted', sources: [], last_seen: 1 });
const graphOf = (items, total = items.length) => ({ nodes: new Map(items.map((x) => [x.id, x])), edges: new Map(), total });

/** A server with `all` items. */
const serve = (all, more = {}) => vi.fn(async (u) => {
  const url = new URL(u, 'http://x');
  const q = url.searchParams;
  const hits = all.filter((x) => x.value.includes(q.get('q') || '') && (!q.get('type') || x.type === q.get('type')));
  if (url.pathname in more) return json(more[url.pathname]);
  if (url.pathname.endsWith('/entities/count')) return json({ total: hits.length });
  if (url.pathname.endsWith('/entities')) return json(hits.slice(Number(q.get('offset') || 0)).slice(0, Number(q.get('limit'))));
  if (url.pathname.endsWith('/graph')) return json({ nodes: [], edges: [] });
  if (url.pathname.endsWith('/runs')) return json({ live: [], history: [] });
  return json([]);
});

describe('items of a large case (E1)', () => {
  it('are read in parts, up to the limit, and the number of all is known', async () => {
    const all = Array.from({ length: PART * 2 + 5 }, (_, i) => item(i));
    globalThis.fetch = serve(all);
    const got = await loadItems('c');
    expect([got.items.length, got.total]).toEqual([PART * 2 + 5, PART * 2 + 5]);
    expect(new Set(got.items.map((x) => x.id)).size).toBe(PART * 2 + 5);
    globalThis.fetch = serve(Array.from({ length: PART * 6 }, (_, i) => item(i)));
    const cut = await loadItems('c');
    expect([cut.items.length, cut.total]).toEqual([50_000, 60_000]);
    expect(await loadItems('c', () => false)).toBeNull();
  });
  it('the table says how many rows it shows', async () => {
    view = await mount(<TableView caseName="c" graph={graphOf(Array.from({ length: ROWS + 1 }, (_, i) => item(i)))} onSelect={none} modules={[]} />);
    expect(view.host.querySelectorAll('tbody tr').length).toBe(ROWS);
    expect(view.host.querySelector('[role=status]').textContent).toContain('first 2,000 of 2,001 rows');
  });
  it('the filter asks the server when not everything is here', async () => {
    const all = [item(1), item(2), item(77, 'email')];
    globalThis.fetch = serve(all);
    view = await mount(<TableView caseName="c" graph={graphOf(all.slice(0, 1), 3)} onSelect={none} modules={[]} />);
    await type(document.getElementById('table-find'), 'd77');
    await tick(400);
    expect(view.host.querySelector('tbody').textContent).toContain('d77');
    globalThis.fetch = vi.fn(async () => json({ detail: 'x' }, 500));
    await type(document.getElementById('table-find'), 'd7');
    await tick(400);
    expect(view.host.querySelector('[role=alert]').textContent).toContain('did not work');
    expect(view.host.textContent).not.toContain('No item matches');
  });
  it('a case that could not be read does not look empty', async () => {
    const base = serve([], { '/api/prefs': { lang: 'en', lastCase: 'c' }, '/api/health': { ok: true, version: '1', live: true }, '/api/cases/c': { name: 'c', title: 'C', counts: { entities: 3 } } });
    globalThis.fetch = vi.fn(async (u) => (String(u).includes('/entities') ? json({ detail: 'x', code: 'case_unavailable' }, 503) : base(u)));
    window.location.hash = '#/investigate?case=c&view=table';
    view = await mount(<App />);
    await tick(50);
    expect(document.querySelector('.main [role=alert]').textContent).toContain('cannot be opened now');
    expect(document.querySelector('.main').textContent).not.toContain('No items yet');
    expect(document.querySelector('.statusbar').textContent).toContain('Live');
    expect(document.querySelector('.statusbar').textContent).toContain('UTC');
    const tab = document.querySelector('.view-switch [aria-selected=true]');
    tab.focus();
    await key(tab, 'ArrowRight');
    expect(document.activeElement.textContent).toBe('Run log');
    expect(document.activeElement.getAttribute('aria-selected')).toBe('true');
    await key(document.activeElement, 'ArrowRight');
    expect(document.activeElement.textContent).toBe('Key findings');
    await click(button('Help: keyboard shortcuts (?)'));
    expect(document.querySelector('[role=dialog]').textContent).toContain('Keyboard shortcuts');
  });
  it('the graph draws those with the most connections', () => {
    const g = { ...graphOf([item(1), item(2), item(3)]), edges: new Map([['a', { id: 'a', src: 'domain:d3', dst: 'domain:d2' }], ['b', { id: 'b', src: 'domain:d3', dst: 'domain:d1' }]]) };
    expect([...mostConnected(g, 1).nodes.keys()]).toEqual(['domain:d3']);
    expect(mostConnected(g, 3)).toBe(g);
  });
});

describe('a case that cannot be opened now (E4)', () => {
  it('is not called damaged, and nobody is sent to a backup', async () => {
    const e = { status: 503, code: 'case_unavailable', message: 'x' };
    for (const lang of ['en', 'ko']) {
      const words = `${problem(e, (k, p) => translate(lang, k, p))} ${translate(lang, 'cases.unavailableHint')}`;
      expect(words).not.toMatch(/damaged|backup|restore|손상|백업|복원/);
    }
    expect(reason(e)).toBe('unavailable');
    const retry = vi.fn();
    view = await mount(<CasesPage cases={[{ name: 'c', title: 'Mine', unavailable: true }]} onOpen={none} onDelete={none} onRetry={retry} />);
    expect(view.host.textContent).toContain('Cannot be opened now');
    expect(view.host.querySelector('.case-delete')).toBeNull();
    await click(button('Retry'));
    expect(retry).toHaveBeenCalled();
  });
});

describe('time (U5)', () => {
  it('is shown in the zone that is asked for, summer time too, and names it', () => {
    expect(formatTs(1765289551, 'Asia/Seoul')).toBe('2025-12-09 23:12:31 KST');
    expect(formatTs(1765289551, 'Asia/Kolkata')).toBe('2025-12-09 19:42:31 UTC+05:30');
    expect(formatTs(1765289551, 'America/New_York')).toBe('2025-12-09 09:12:31 UTC-05:00');
    expect(formatTs(1783000000, 'America/New_York')).toContain('UTC-04:00');
    expect(formatTs(1765289551, 'Europe/London')).toContain('UTC+00:00');
    expect(formatTs(1765289551, 'No/Where')).toBe('2025-12-09 14:12:31 UTC');
    expect(formatDay(1765321200, 'Asia/Seoul')).toBe('2025-12-10');
  });
  it('the zone of nobody\'s choice follows the language', () => {
    expect(['ko', 'en'].map((lang) => zoneOf({ lang, tz: null }))).toEqual(['Asia/Seoul', 'UTC']);
    expect(zoneOf({ lang: 'ko', tz: 'UTC' })).toBe('UTC');
    const all = zones('Etc/GMT-3');
    expect(all[0]).toBe('UTC');
    expect(all).toEqual(expect.arrayContaining(['Asia/Seoul', 'Asia/Kolkata', 'Etc/GMT-3']));
    expect(all).not.toContain('Asia/Calcutta');       // unknown to the Python of the image
  });
  it('is chosen in the settings', async () => {
    const set = vi.fn();
    view = await mount(<SettingsPage section="appearance" setSection={none} prefs={{ lang: 'ko', theme: 'dark', tz: null }} setPrefs={set} />, 'ko');
    const box = document.getElementById('tz');
    expect(box.selectedOptions[0].textContent).toBe('자동 (Asia/Seoul)');
    await act(async () => { box.value = 'Europe/Kyiv'; box.dispatchEvent(new Event('change', { bubbles: true })); });
    expect(set).toHaveBeenCalledWith({ tz: 'Europe/Kyiv' });
  });
});

describe('before a page is opened in Firefox (U1)', () => {
  it.each([['tor', 'Firefox는 Tor를 쓰지 않아요', false], ['tor-strict', 'Firefox로 페이지를 열 수 없어요', true], ['direct', '내 실제 IP 주소를 볼 수 있어요', false]])('%s', async (mode, words, off) => {
    window.open = vi.fn();
    view = await mount(<ExternalLinkDialog url="https://example.com/" netMode={mode} onClose={none} />, 'ko');
    expect(view.host.textContent).toContain(words);
    expect(button('Firefox에서 열기').disabled).toBe(off);
  });
});

it('warns of letters that only look like others in a link', async () => {
  view = await mount(<ExternalLinkDialog url={'https://p\u0430ypal.com/login'} netMode="direct" onClose={none} />, 'ko');
  expect(view.host.querySelector('.warn-chip')).not.toBeNull();
  expect(view.host.textContent).toContain('p\u0430ypal.com');
  expect(view.host.textContent).toContain('xn--pypal-4ve.com');
});

it('no shortcut reaches the page behind an open dialog', async () => {
  globalThis.fetch = serve([]);
  view = await mount(<App />);
  await tick();
  const press = (k, more = {}) => act(async () => { window.dispatchEvent(new KeyboardEvent('keydown', { key: k, bubbles: true, cancelable: true, ...more })); });
  await press('?');
  expect(document.querySelector('.scrim')).not.toBeNull();
  const hash = window.location.hash;
  await press('/');
  await press('k', { ctrlKey: true });
  await press('2', { altKey: true });
  expect(document.activeElement.closest('[role="dialog"]')).not.toBeNull();
  expect(window.location.hash).toBe(hash);
});

describe('opening a link inside the shell, which asks by itself (U1)', () => {
  const agent = (v) => vi.spyOn(navigator, 'userAgent', 'get').mockReturnValue(v);
  it.each([
    ['OSINT-Studio/1 (WebKitGTK) x', 'https://example.com/', true],
    ['Mozilla/5.0', 'https://example.com/', false],                       // a browser: only the page can ask
    ['OSINT-Studio/1 (WebKitGTK) x', 'https://p\u0430ypal.com/', false],     // a Cyrillic letter: only the page explains it
    ['OSINT-Studio/1 (WebKitGTK) x', 'file:///etc/passwd', false],
  ])('%s %s', (ua, url, opened) => {
    const spy = agent(ua);
    window.open = vi.fn();
    expect(openInShell(url)).toBe(opened);
    expect(window.open).toHaveBeenCalledTimes(opened ? 1 : 0);
    spy.mockRestore();
  });
});

it.each([['Tor', 'Firefox와 다른 프로그램은 내 IP 주소가 그대로 보여요'], ['Tor 전용', 'Firefox도 막혀요']])('changing to %s says what happens to Firefox', async (label, words) => {
  view = await mount(<SettingsPage section="network" setSection={none} net={{ mode: 'direct', available: true }} prefs={{}} setPrefs={none} />, 'ko');
  await click(button(label));
  expect(document.querySelector('[role="dialog"]').textContent).toContain(words);
});

describe('export and About (U3, U7)', () => {
  it('says where the archive is and that it goes with the case', async () => {
    globalThis.fetch = vi.fn(async () => json({ name: 'C.tar.zst', size: 5, url: '/x', path: '/home/a/cases/c/exports/c.tar.zst', import_problem: null }, 201));
    view = await mount(<ExportSection caseName="c" hasPlaces />);
    await click(button('Create: Whole case'));
    await tick();
    expect(view.host.textContent).toContain('It goes when the case is deleted');
    expect(view.host.textContent).toContain('/home/a/cases/c/exports/c.tar.zst');
  });
  it('shows only guides that are there, in a closed frame', async () => {
    globalThis.fetch = vi.fn(async (u) => (u === '/third-party.txt' ? new Response('react 1 (MIT)') : json(['GUIDE'])));
    const open = vi.fn();
    view = await mount(<AboutSection version="1.0.0" onOpenExternal={open} onKeys={none} />, 'ko');
    await tick();
    expect(button('설치 설명서')).toBeUndefined();
    await click(button('소스 코드 열기…'));
    expect(open).toHaveBeenCalledWith('https://github.com/plyegh/osint-os');
    const box = view.host.querySelector('details');
    await act(async () => { box.open = true; box.dispatchEvent(new Event('toggle')); });
    await tick();
    expect(box.textContent).toContain('react 1 (MIT)');
    await click(button('사용 설명서'));
    const frame = view.host.querySelector('iframe');
    expect(frame.getAttribute('sandbox')).toBe('');
    expect(frame.getAttribute('src')).toBe('/api/docs/GUIDE/view?lang=ko');
    await click(button('← 정보로 돌아가기'));
    await tick(5);
    expect(document.activeElement.textContent).toBe('사용 설명서');
  });
});
