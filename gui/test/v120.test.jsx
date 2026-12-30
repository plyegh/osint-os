// 1.2.0: what an AI wrote into the case, and what an account shows of itself.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { act } from 'react';
import { AiNotesPanel, useAiNotes } from '../src/components/AiNotes.jsx';
import { GraphView, TableView } from '../src/components/Graph.jsx';
import { Inspector } from '../src/components/Inspector.jsx';
import { aiProgram, byAi, readAiNote } from '../src/lib/ainotes.js';
import { profileOf } from '../src/lib/attrs.js';
import { describeFinding } from '../src/lib/findings.js';
import { STRINGS, translate } from '../src/lib/i18n.js';
import { moduleTitle } from '../src/lib/modules.js';
import { noteWords } from '../src/lib/run.js';
import { click, json, mount, tick } from './helpers.jsx';

const stage = vi.hoisted(() => ({ cy: null }));
vi.mock('cytoscape', async (original) => {
  const real = (await original()).default;
  return { default: ({ container, ...o }) => {
    const cy = real({ ...o, headless: true, styleEnabled: true });
    cy.width = () => 1200;
    cy.height = () => 680;
    stage.cy = cy;
    return cy;
  } };
});

let view;
afterEach(async () => { await view?.done(); view = null; vi.useRealTimers(); });
const none = () => {};
const ID = 'account:https://github.com/gil';
const EVIL = '<img src=x onerror=alert(1)>';
const note = (id, text, actor = 'mcp:claude', entity_id = ID) => ({ id, entity_id, ts: 1000 + id, actor, text });
const node = (id, trust = 'untrusted') => [id, { id, type: id.split(':')[0], value: id.slice(id.indexOf(':') + 1), trust, sources: [] }];

describe('a note of an AI', () => {
  it('is told by its author, not by its text', () => {
    expect(['ai:xai', 'mcp:claude', 'imported:mcp:codex'].map(byAi)).toEqual([true, true, true]);
    expect(['gui', 'cli', 'imported:gui', 'xmcp:a', null, undefined].some(byAi)).toBe(false);
    expect(['mcp:claude', 'mcp:codex', 'ai:xai', 'mcp:local', 'mcp:osint-ai', 'mcp:constructor', 'imported:ai:anthropic'].map(aiProgram)).toEqual(['Claude Code', 'Codex', 'Grok', '', '', 'constructor', 'Claude']);
  });
  it('is split into certainty, text and addresses; only a whole web address is a link', () => {
    expect(readAiNote('[someone_else] a cafe\nin Busan\nhttps://a.example/x\nfile sha 12')).toEqual({ said: 'someone_else', parts: [{ text: 'a cafe\nin Busan' }, { url: 'https://a.example/x' }, { text: 'file sha 12' }] });
    for (const bad of ['javascript:alert(1)', 'https://a.example/x …[truncated]', 'see https://a.example', 'https://u:p@a.example/', 'file:///etc/passwd', 'data:text/html,x']) {
      expect(readAiNote(`[sure] x\n${bad}`).parts).toEqual([{ text: `x\n${bad}` }]);
    }
    expect(readAiNote('[certain] x').said).toBe('');
    expect(readAiNote(null)).toEqual({ said: '', parts: [] });
  });
});

const PROFILE = {
  fields: [{ name: 'Web', value: 'https://gil.example', verified_at: '2024-02-03T00:00:00Z' }, { name: 'Pronoun', value: EVIL }],
  repos: Array.from({ length: 7 }, (_, i) => ({ name: `repo${i}`, description: i ? '' : EVIL, homepage: i ? 'javascript:alert(1)' : 'https://r.example/', language: 'Rust', stars: 1200 + i, pushed: '2026-01-02T03:04:05Z' })),
  languages: ['Rust', 'Go'], posts: [{ date: '2026-03-04T05:06:07Z', text: 'p'.repeat(400), url: 'https://m.example/@gil/1' }], readme: `Hi ${EVIL}`,
};

it('an item that an AI put into the case names its source', async () => {
  for (const [lang, name] of [['en', 'Written by an AI'], ['ko', 'AI가 적음']]) {
    expect(moduleTitle('ai', lang, [])).toBe(name);
    globalThis.fetch = vi.fn(async () => json({ id: ID, type: 'account', value: 'https://github.com/gil', attrs: {}, sources: ['ai', 'person.x'], relations: [], evidence: [], notes: [] }));
    view = await mount(<Inspector caseName="c" entityId={ID} modules={[]} onSelect={none} />, lang);
    await tick();
    expect(view.host.textContent).toContain(`${name}, person.x`);
    await view.done();
  }
  view = null;
});

it('the consent says that the AI may search the web and where the words go', () => {
  expect(STRINGS.en['asst.web']).toContain('search the web');
  expect(STRINGS.en['case.webHint']).toContain('search words go to their company');
  expect(STRINGS.ko['asst.web']).toContain('웹 검색');
  expect(STRINGS.en['case.webHint']).toContain('pictures and documents of pages into the case');
  expect(STRINGS.ko['case.webHint']).toContain('장소, 시각, 글자를 읽어요');
  expect(STRINGS.en['remove.stays']).toContain("the AI's summary");
  expect(STRINGS.ko['remove.stays']).toContain('AI가 쓴 요약');
  expect(STRINGS.ko['case.webHint']).toContain('검색어는 그 AI 회사로 가요');
});

it('odd attributes of an account break nothing', () => {
  const empty = { fields: [], repos: [], languages: '', posts: [], readme: '' };
  for (const a of [null, {}, { fields: { a: 1 }, repos: 3, languages: 'x', posts: 12, readme: { a: 1 } }, { repos: [null, 'x', [1]], posts: [{}], fields: [{}] }]) expect(profileOf(a)).toEqual(empty);
});

for (const lang of ['en', 'ko']) {
  const s = STRINGS[lang];
  const t = (k, p) => translate(lang, k, p);
  const button = (text) => [...view.host.querySelectorAll('button')].find((b) => b.textContent.includes(text));

  describe(`in the details (${lang})`, () => {
    const inspect = async (ent, props) => {
      globalThis.fetch = vi.fn(async () => json({ id: ID, type: 'account', value: 'https://github.com/gil', attrs: {}, sources: [], relations: [], evidence: [], notes: [], ...ent }));
      view = await mount(<Inspector caseName="c" entityId={ID} modules={[]} onSelect={none} {...props} />, lang);
      await tick();
    };
    it('a note of an AI is marked, one of the investigator is not', async () => {
      const onOpenExternal = vi.fn();
      await inspect({ notes: [note(1, 'mine https://a.example/', 'gui'), note(2, `[likely] ${EVIL}\nhttps://a.example/?q=1\njavascript:alert(1)`), note(3, '[sure] x', 'imported:mcp:local')] }, { onOpenExternal });
      const [mine, ai, theirs] = view.host.querySelectorAll('.note');
      expect(mine.classList.contains('note-ai')).toBe(false);
      expect(mine.querySelector('button')).toBe(null);
      expect(ai.querySelector('.actor-ai').textContent).toBe(s['ainote.by']);
      expect(ai.querySelector('.said').textContent).toBe(s['ainote.said.likely']);
      expect(ai.textContent).toContain('Claude Code');
      expect(ai.textContent).toContain(EVIL);
      expect(ai.textContent).not.toContain('[likely]');
      expect(view.host.querySelector('img, a')).toBe(null);
      expect(ai.querySelectorAll('button').length).toBe(1);
      await click(ai.querySelector('button'));
      expect(onOpenExternal).toHaveBeenCalledWith('https://a.example/?q=1');
      expect(theirs.textContent).toContain(s['imported.before']);
    });
    it('an account shows its repositories, posts and fields as short lists', async () => {
      const onOpenExternal = vi.fn();
      await inspect({ attrs: PROFILE }, { onOpenExternal });
      const list = (id) => view.host.querySelector(`section[aria-labelledby=${id}]`);
      expect(list('repos-h').querySelectorAll('li').length).toBe(5);
      expect(list('repos-h').querySelectorAll('.note-source').length).toBe(1);
      expect(list('repos-h').textContent).toContain(t('profile.pushed', { date: '2026-01-02' }));
      await click(button(t('profile.more', { n: 2 })));
      await tick();
      expect(list('repos-h').querySelectorAll('li').length).toBe(7);
      expect(document.activeElement).toBe(list('repos-h').querySelectorAll('li')[5]);
      expect(list('fields-h').textContent).toContain(t('profile.verified', { date: '2024-02-03' }));
      await click(list('fields-h').querySelector('button'));
      expect(onOpenExternal).toHaveBeenCalledWith('https://gil.example');
      expect(list('posts-h').textContent).not.toContain('p'.repeat(300));
      await click(button(s['profile.whole']));
      expect(list('posts-h').textContent).toContain('p'.repeat(400));
      expect(list('readme-h').textContent).toContain(EVIL);
      expect(view.host.querySelector('img, a')).toBe(null);
      expect(view.host.textContent).not.toContain(s['insp.onlyRaw']);
    });
  });

  describe(`the overview (${lang})`, () => {
    const show = async (items, props = {}) => { view = await mount(<AiNotesPanel notes={{ items, total: items.length, others: new Set(), error: null, retry: none }} nodes={new Map([node(ID)])} onSelect={none} {...props} />, lang); };
    it('is not there without a conclusion', async () => {
      await show([]);
      expect(view.host.innerHTML).toBe('');
    });
    it('is grouped by certainty, somebody else last, and leads to the item', async () => {
      const onSelect = vi.fn();
      await show([note(9, '[someone_else] z', 'mcp:claude', 'url:https://b.example/'), note(8, 'no word'), note(7, '[weak] w'), ...[6, 5, 4, 3].map((i) => note(i, `[sure] ${EVIL} ${i}\nhttps://a.example/`))], { onSelect });
      expect([...view.host.querySelectorAll('.ai-group')].map((g) => g.querySelector('.said').textContent)).toEqual(['sure', 'weak', 'none', 'someone_else'].map((k) => s[`ainote.said.${k}`]));
      expect(view.host.querySelector('.actor-ai').textContent).toBe(s['ainote.unchecked']);
      const first = view.host.querySelector('.ai-group');
      expect(first.querySelectorAll('li').length).toBe(3);
      await click(button(t('ainote.all', { n: 4 })));
      await tick();
      expect(first.querySelectorAll('li').length).toBe(4);
      expect(document.activeElement).toBe(first.querySelectorAll('li')[3].querySelector('button'));
      expect(view.host.querySelector('img')).toBe(null);
      await click(view.host.querySelector('details .finding-title'));
      expect(onSelect).toHaveBeenCalledWith('url:https://b.example/');
    });
    it('says when a later note takes it back, when it is cut, and when it could not be read', async () => {
      const notes = { items: [note(2, '[someone_else] a'), note(1, '[sure] b')], total: 5, others: new Set([ID]), error: null };
      await show([], { notes });
      expect([...view.host.querySelectorAll('li')].map((li) => li.textContent.includes(s['ainote.later']))).toEqual([true, false]);
      expect(view.host.textContent).toContain(t('ainote.cut', { n: 2, total: 5 }));
      await view.done();
      await show([], { notes: { ...notes, error: new Error('x') } });
      expect(view.host.querySelector('[role=alert]').textContent).toContain(s['ainote.failed']);
    });
  });

  it(`somebody else has words in the contacts, the table and the legend (${lang})`, async () => {
    const d = describeFinding({ kind: 'contacts', params: { type: 'account', count: 1, values: ['a'], someone_else: ['b', 'c'] } }, { t, lang, nodes: new Map() });
    expect(d.sub).toEqual(['a', t('finding.contacts.else', { list: 'b, c' })]);
    expect(describeFinding({ kind: 'contacts', params: { type: 'account', count: 1, values: ['a'] } }, { t, lang, nodes: new Map() }).sub).toEqual(['a']);
    const graph = { nodes: new Map([node(ID), node('domain:a.example')]), edges: new Map(), total: 2 };
    const props = { caseName: 'c', graph, selected: null, onSelect: none, modules: [], others: new Set([ID]) };
    view = await mount(<TableView {...props} />, lang);
    expect([...view.host.querySelectorAll('tbody tr')].map((r) => r.textContent.includes(s['ainote.elseTag']))).toEqual([true, false]);
    await view.done();
    view = await mount(<GraphView {...props} onOpenInspector={none} onPivot={none} />, lang);
    await tick(50);
    expect(stage.cy.nodes('.other').map((n) => n.id())).toEqual([ID]);
    expect(view.host.querySelector('.legend').textContent).toContain(s['ainote.legend']);
  });

  it(`the notes of person.mastodon have words (${lang})`, () => {
    for (const code of ['posts_opted_out', 'posts_not_read', 'copy_of_account']) expect(s[noteWords({ code, message: 'x' })[0]]).toBeTruthy();
  });
}

it('a note that an AI writes while the case is open is noticed', async () => {
  vi.useFakeTimers();
  let total = 1;
  globalThis.fetch = vi.fn(async () => json({ total, items: [note(1, '[sure] a')], someone_else: [ID] }));
  const onNew = vi.fn();
  let got;
  const Probe = () => { got = useAiNotes('c', 0, onNew); return null; };
  view = await mount(<Probe />);
  const wait = (ms) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
  await wait(0);
  expect(got.total).toBe(1);
  expect([...got.others]).toEqual([ID]);
  await wait(10_000);
  expect(onNew).not.toHaveBeenCalled();
  total = 2;
  await wait(20_000);
  expect(onNew).toHaveBeenCalledTimes(1);
});
