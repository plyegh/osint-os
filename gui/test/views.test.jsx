// Findings, details, cases and security status: untrusted text stays text, verdicts reach the API.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { CasesPage, NewCaseDialog } from '../src/components/Cases.jsx';
import { FindingsView } from '../src/components/Findings.jsx';
import { fileHashes } from '../src/components/Graph.jsx';
import { Inspector } from '../src/components/Inspector.jsx';
import { SecuritySection } from '../src/components/Settings.jsx';
import { click, json, mount, tick, type } from './helpers.jsx';

const EVIL = '<img src=x onerror="window.__pwned=1">';
let view;
afterEach(async () => { await view?.done(); view = null; });
const button = (text) => [...view.host.ownerDocument.querySelectorAll('button')].find((b) => b.textContent.trim() === text);
const graph = { nodes: new Map([['image:a.jpg', { id: 'image:a.jpg', type: 'image', value: 'a.jpg' }]]), edges: new Map() };

describe('FindingsView', () => {
  const finding = (id, kind, severity, params, status = 'open') => ({ id, kind, severity, params, status, entity_id: 'image:a.jpg', module: 'media.ocr', evidence: [] });
  it('lists what to check first, keeps untrusted text as text and sends the verdict', async () => {
    const setStatus = vi.fn(async () => {});
    const list = [finding('1', 'ocr_text', 'info', { text: EVIL }), finding('2', 'ai_generated', 'check', { tool: 'X' }), finding('3', 'date', 'info', { date: 'd' }, 'rejected')];
    view = await mount(<FindingsView findings={{ list, setStatus }} graph={graph} modules={[]} onSelect={() => {}} onRetry={() => {}} onInvestigate={() => {}} />);
    const titles = [...view.host.querySelectorAll('.finding-title')].map((x) => x.textContent);
    expect(titles[0]).toContain('AI');
    expect(titles[1]).toContain(EVIL);
    expect(view.host.querySelector('img')).toBeNull();
    expect(view.host.querySelector('details.rejected').open).toBe(false);
    await click(button('Confirm'));
    expect(setStatus).toHaveBeenCalledWith('2', 'confirmed');
  });
  it('calls a sanctions hit a possible match and names the update command for an old list', async () => {
    const list = [finding('1', 'sanctions_candidate', 'check', { input: 'J', matched_name: EVIL, list: 'UN', list_date: '2026-11-01', ref: 'QDi.1', score: 91, by: 'name' }),
      finding('2', 'list_outdated', 'info', { input: 'J', list: 'UN', list_date: '2026-11-01', days: 53 })];
    for (const [lang, words] of [['en', ['Possible match', 'check it', '91 of 100', '53 days old']], ['ko', ['확인해 보세요', '91/100', '53일 지났어요']]]) {
      view = await mount(<FindingsView findings={{ list, setStatus: vi.fn() }} graph={graph} modules={[]} onSelect={() => {}} onRetry={() => {}} onInvestigate={() => {}} />, lang);
      for (const w of [...words, EVIL, 'QDi.1', 'osint data update sanctions']) expect(view.host.textContent).toContain(w);
      expect(view.host.querySelector('img')).toBeNull();
      await view.done();
      view = null;
    }
  });
});

describe('Inspector', () => {
  it('shows facts, warnings and closed raw values, all as text', async () => {
    globalThis.fetch = vi.fn(async () => json({ id: 'image:a.jpg', type: 'image', value: 'a.jpg', trust: 'untrusted', sources: ['media.ocr'],
      attrs: { path: '/c/files/a.jpg', ocr_text: EVIL, ai_generated: { tool: 'X' }, sha256: 'a'.repeat(64), odd: { [EVIL]: EVIL } },
      evidence: [], relations: [], notes: [{ id: 1, ts: 1, text: EVIL }] }));
    view = await mount(<Inspector caseName="c" entityId="image:a.jpg" modules={[]} onSelect={() => {}} onPivot={() => {}} />);
    await tick();
    const imgs = [...view.host.querySelectorAll('img')];
    expect(imgs.map((i) => i.getAttribute('src'))).toEqual(['/api/cases/c/thumbnails/image%3Aa.jpg']);
    expect(view.host.querySelector('.warn-chip').textContent).toContain('AI');
    expect(view.host.querySelector('.attrs').textContent).toContain(EVIL);
    const raw = [...view.host.querySelectorAll('details')].at(-1);
    expect(raw.open).toBe(false);
    expect(raw.textContent).toContain('odd');
  });
});

describe('cases', () => {
  it('shows a damaged case that cannot be opened', async () => {
    const onOpen = vi.fn();
    view = await mount(<CasesPage cases={[{ name: 'broken', title: 'broken', damaged: true }, { name: 'ok', title: EVIL, entities: 1, runs: 1, updated: 1 }]} onOpen={onOpen} />);
    expect(view.host.querySelector('.damaged').querySelector('button')).toBeNull();
    expect(view.host.querySelector('.damaged').textContent).toContain('Damaged');
    await click(view.host.querySelector('button.case-card'));
    expect(onOpen).toHaveBeenCalledWith('ok');
  });
  it('asks only for a title', async () => {
    const onCreate = vi.fn(async () => {});
    view = await mount(<NewCaseDialog onCreate={onCreate} onClose={() => {}} />);
    expect(document.querySelector('details.advanced').open).toBe(false);
    await type(document.querySelector('#nc-title'), '실종자 조사');
    await click(button('Create case'));
    expect(onCreate.mock.calls[0][0]).toMatchObject({ title: '실종자 조사', allow_external_llm: false });
    expect(onCreate.mock.calls[0][0].name).toBeUndefined();
  });
});

describe('SecuritySection', () => {
  it('puts problems first and never counts skipped or information lines', async () => {
    const checks = [{ id: 'a.skip', state: 'skip', detail: '' }, { id: 'a.info', state: 'info', detail: '' }, { id: 'a.ok', state: 'ok', detail: '' },
      { id: 'auth.default_password', state: 'problem', detail: 'x' }];
    view = await mount(<SecuritySection system={{ doctor: { checked_at: 1, overall: 'problem', checks } }} refresh={async () => {}} />);
    const rows = [...view.host.querySelectorAll('h3 + .status-rows .status-row')];
    expect(rows).toHaveLength(1);
    expect(rows[0].textContent).toContain('default password');
    expect(rows[0].textContent).toContain('auth.default_password');
  });
  it('says in words that the check took too long', async () => {
    const checks = [{ id: 'selftest.timeout', state: 'unknown', detail: 'not finished in time' }];
    view = await mount(<SecuritySection system={{ doctor: { checked_at: 1, overall: 'unknown', checks } }} refresh={async () => {}} />, 'ko');
    expect(view.host.querySelector('.status-row').textContent).toContain('점검이 제시간에 끝나지 않았어요');
  });
});

it('hashes that only repeat a file fingerprint are hidden, others are not', () => {
  const nodes = new Map([['file:a', { type: 'file' }], ['hash:1', { type: 'hash' }], ['hash:2', { type: 'hash' }], ['hash:3', { type: 'hash' }], ['url:u', { type: 'url' }]]);
  const edges = new Map([['1', { src: 'hash:1', dst: 'file:a', kind: 'derived_from' }], ['2', { src: 'hash:2', dst: 'file:a', kind: 'derived_from' }],
    ['3', { src: 'url:u', dst: 'hash:2', kind: 'mentions' }]]);
  expect([...fileHashes({ nodes, edges })]).toEqual(['hash:1']);
});
