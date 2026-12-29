// 1.6.0: the summary that an AI leaves in the case.
import { afterEach, expect, it, vi } from 'vitest';
import { act } from 'react';
import { useAiNotes } from '../src/components/AiNotes.jsx';
import { AiSummary } from '../src/components/AiSummary.jsx';
import { STRINGS, translate } from '../src/lib/i18n.js';
import { click, json, mount, tick } from './helpers.jsx';

let view;
afterEach(async () => { await view?.done(); view = null; vi.useRealTimers(); });
const none = () => {};
const EVIL = '<img src=x onerror=alert(1)>';
const SUMMARY = { actor: 'mcp:claude', ts: 1000, sources: ['https://s.example/', 'javascript:alert(1)'], blocks: [
  { kind: 'heading', level: 1, spans: [{ text: 'Result' }] },
  { kind: 'text', lines: [[{ text: `a \u202e${EVIL} ` }, { bold: 'sure' }, { url: 'https://a.example/' }], [{ url: 'https://u:p@a.example/' }]] },
  { kind: 'list', ordered: true, start: 3, depth: 1, items: [[{ text: 'one' }], [{ text: 'two' }]] },
  { kind: 'list', ordered: false, start: 1, depth: 0, items: [[{ text: 'dot' }]] },
  { kind: 'table', head: [[{ text: 'H' }]], rows: [[[{ text: 'cell' }]]] }, { kind: 'script', text: 'x' }] };
const OLD = { actor: 'imported:mcp:codex', ts: 500, sources: [], blocks: [{ kind: 'text', lines: [[{ text: 'before the end' }]] }] };

for (const lang of ['en', 'ko']) {
  const s = STRINGS[lang];
  const button = (text, root = view.host) => [...root.querySelectorAll('button')].find((b) => b.textContent.includes(text));

  it(`is shown as text of an AI, without live links (${lang})`, async () => {
    globalThis.fetch = vi.fn(async (url) => json({ summary: SUMMARY, earlier: [String(url).endsWith('?earlier=true') ? OLD : { actor: OLD.actor, ts: OLD.ts }] }));
    const onOpen = vi.fn();
    view = await mount(<AiSummary caseName="c" at={1000} onOpen={onOpen} onRemoved={none} />, lang);
    await tick();
    const { host } = view;
    expect(host.querySelector('h2').textContent).toBe(s['aisum.title']);
    expect(host.querySelector('.actor-ai').textContent).toBe(s['ainote.by']);
    expect(host.textContent).toContain('Claude Code · 1970-01-01');
    expect(host.textContent).toContain(`⟨U+202E⟩${EVIL}`);
    expect(host.querySelector('img, a, script')).toBe(null);
    expect(host.querySelector('strong').textContent).toBe('sure');
    expect(host.querySelector('ol.d1').getAttribute('start')).toBe('3');
    expect(host.querySelector('td').textContent).toBe('cell');
    expect([...host.querySelectorAll('.note-source')].map((b) => b.textContent)).toEqual(['https://a.example/…', 'https://s.example/…']);
    await click(host.querySelector('.note-source'));
    expect(onOpen).toHaveBeenCalledWith('https://a.example/');
    const old = host.querySelector('details');
    expect(old.textContent).toContain(translate(lang, 'aisum.earlier', { n: 1 }));
    // the texts of the earlier ones are asked for and drawn only when they are opened
    const open = (el) => act(async () => { el.open = true; el.dispatchEvent(new Event('toggle')); });
    expect(globalThis.fetch).toHaveBeenCalledTimes(1);
    await open(old);
    await tick();
    expect(globalThis.fetch.mock.calls[1][0]).toBe('/api/cases/c/ai-summary?earlier=true');
    expect(old.textContent).toContain(`Codex · ${s['imported.before']}`);
    expect(old.textContent).not.toContain('before the end');
    await open(old.querySelector('details'));
    expect(old.textContent).toContain('before the end');
  });

  it(`the investigator removes it, after a question (${lang})`, async () => {
    let ok = false;
    globalThis.fetch = vi.fn(async (_, o) => (o.method !== 'DELETE' ? json({ summary: SUMMARY, earlier: [] }) : ok ? new Response(null, { status: 204 }) : json({ detail: 'x' }, 500)));
    const onRemoved = vi.fn();
    view = await mount(<AiSummary caseName="c" at={1000} onOpen={none} onRemoved={onRemoved} />, lang);
    await tick();
    const deleted = () => globalThis.fetch.mock.calls.filter(([, o]) => o.method === 'DELETE').map(([u]) => u);
    await click(button(s['aisum.remove']));
    const dialog = document.querySelector('[role=dialog]');
    expect(dialog.textContent).toContain(s['aisum.removeText']);
    expect(deleted()).toEqual([]);
    await click([...dialog.querySelectorAll('button')].find((b) => b.textContent === s['remove.do']));
    await tick();
    expect(dialog.querySelector('[role=alert]').textContent).toContain(s['aisum.removeFailed']);
    expect(onRemoved).not.toHaveBeenCalled();
    ok = true;
    await click([...dialog.querySelectorAll('button')].find((b) => b.textContent === s['remove.do']));
    await tick();
    expect(deleted()[1]).toBe('/api/cases/c/ai-summary');
    expect(onRemoved).toHaveBeenCalledTimes(1);
    expect(document.querySelector('[role=dialog]')).toBe(null);
  });
}

it('without one nothing is asked and nothing is there; a failure has words', async () => {
  globalThis.fetch = vi.fn(async () => json({ detail: 'x' }, 500));
  view = await mount(<AiSummary caseName="c" at={0} onOpen={none} onRemoved={none} />);
  expect(view.host.innerHTML).toBe('');
  expect(globalThis.fetch).not.toHaveBeenCalled();
  await view.done();
  view = await mount(<AiSummary caseName="c" at={5} onOpen={none} onRemoved={none} />);
  await tick();
  expect(view.host.querySelector('[role=alert]').textContent).toContain(STRINGS.en['aisum.failed']);
});

it('a new summary is noticed while the case is open, also when no note is new', async () => {
  vi.useFakeTimers();
  let at = 0;
  globalThis.fetch = vi.fn(async () => json({ total: 0, items: [], someone_else: [], refused: [], summary_at: at }));
  const onNew = vi.fn();
  let got;
  const Probe = () => { got = useAiNotes('c', 0, onNew); return null; };
  view = await mount(<Probe />);
  const wait = (ms) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
  await wait(10_000);
  expect(got.summaryAt).toBe(0);
  expect(onNew).not.toHaveBeenCalled();
  at = 77.5;
  await wait(20_000);
  expect(onNew).toHaveBeenCalledTimes(1);
});
