// 1.7.0: prepared questions, OpenAI's web search in the chat, sources that nobody opened.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AIPanel } from '../src/components/AIPanel.jsx';
import { AiNote, AiNotesPanel } from '../src/components/AiNotes.jsx';
import { readAiNote } from '../src/lib/ainotes.js';
import { chats, dropDrafts } from '../src/lib/drafts.js';
import { STRINGS, translate } from '../src/lib/i18n.js';
import { questionsFor, questionText } from '../src/lib/questions.js';
import { click, json, mount, tick } from './helpers.jsx';

let view;
afterEach(async () => { await view?.done(); view = null; chats.clear(); dropDrafts('q'); delete globalThis.webkit; });
const none = () => {};
const map = (...nodes) => new Map(nodes.map(([type, value, trust = 'untrusted']) => [`${type}:${value}`, { id: `${type}:${value}`, type, value, trust }]));
const kinds = (nodes, chosen) => questionsFor(nodes, chosen).map((q) => q.kind);

describe('which questions are offered', () => {
  const full = map(['image', 'a.jpg'], ['domain', 'shop.example', 'analyst'], ['username', 'kim', 'analyst'], ['email', 'a@b.example'], ['person', 'Kim'], ['url', 'https://news.example/1']);
  it('at most three, by what the case holds', () => {
    expect(kinds(new Map())).toEqual(['site', 'claim', 'username']);
    expect(kinds(full)).toEqual(['picture', 'site', 'username']);
    expect(kinds(map(['person', 'Kim']))).toEqual(['claim']);
    expect(kinds(map(['geo', '1,2'], ['image', 'a.jpg']))).toEqual(['picture', 'claim']);
  });
  it('only the fitting ones for the chosen item', () => {
    expect(questionsFor(full, 'image:a.jpg')).toEqual([{ kind: 'picture', value: 'image:a.jpg' }]);
    expect(kinds(full, 'domain:shop.example')).toEqual(['site']);
    expect(questionsFor(full, 'url:https://news.example/1')).toEqual(['site', 'claim'].map((kind) => ({ kind, value: 'https://news.example/1' })));
    expect(kinds(full, 'person:Kim')).toEqual(kinds(full));
  });
  it('a collected value is filled in only when it was chosen, and "about me" never by itself', () => {
    expect(questionsFor(full).map((q) => q.value)).toEqual(['', 'shop.example', 'kim']);
    expect(questionsFor(full, 'username:kim')).toEqual([{ kind: 'username', value: 'kim' }, { kind: 'footprint', value: '' }]);
    expect(kinds(full, 'email:a@b.example')).not.toContain('footprint');
    for (const bad of ['a\nb', 'x\u202ey', 'z'.repeat(201)]) expect(questionsFor(map(['organization', bad]), `organization:${bad}`)[0].value).toBe('');
  });
});

describe.each(['en', 'ko'])('prepared questions (%s)', (lang) => {
  const s = STRINGS[lang];
  const t = (k, p) => translate(lang, k, p);
  const nodes = map(['domain', 'shop.example', 'analyst']);
  const panel = async ({ provider = {}, info = {}, pane = { open: '', case: '' } } = {}) => {
    const one = { id: 'openai', name: 'OpenAI', local: false, configured: true, enabled: true, web_search: true, ...provider };
    globalThis.fetch = vi.fn(async () => json([one]));
    view = await mount(<AIPanel caseInfo={{ name: 'q', allow_external_llm: true, ai_web: true, ai_web_search: true, ...info }} nodes={nodes} approvals={[]} receipts={[]} netMode="direct" active
      pane={pane} onApprovalHint={none} onCaseSaved={none} onOpenExternal={none} />, lang);
    await tick();
  };
  const buttons = () => [...view.host.querySelectorAll('.questions button')];

  it('each asks for a summary, and those about others keep private data out', () => {
    for (const kind of ['site', 'picture', 'claim', 'username', 'footprint']) {
      const text = questionText({ kind, value: '' }, t);
      expect(text).toContain('write_summary');
      expect(text).toContain(s[`q.blank.${kind}`]);
      expect(text).not.toContain('{');
      expect(text.length).toBeLessThan(520);
      if (kind !== 'footprint') expect(text).toMatch(lang === 'ko' ? /빼 주세요/ : /leave (the place )?out|Leave out/i);
    }
  });
  it('one goes into the composer and is not sent; own words are not overwritten', async () => {
    await panel();
    expect(buttons().map((b) => b.textContent)).toEqual([s['q.name.site'], s['q.name.claim']]);
    await click(buttons()[0]);
    const area = view.host.querySelector('#ai-composer');
    expect(area.value).toBe(questionText({ kind: 'site', value: 'shop.example' }, t));
    expect(document.activeElement).toBe(area);
    await click(buttons()[1]);
    expect(area.value).toContain(s['q.blank.claim']);
    expect(globalThis.fetch.mock.calls.some(([u]) => String(u).includes('/ai/chat'))).toBe(false);
    await view.done();
    dropDrafts('q');
    const { keepDraft, draftKey } = await import('../src/lib/drafts.js');
    keepDraft(draftKey('chat', 'q'), 'my own words');
    await panel();
    expect(buttons().every((b) => b.disabled)).toBe(true);
  });
  it('beside an open program they are copied, and offered once', async () => {
    globalThis.webkit = { messageHandlers: { assistant: { postMessage: none } } };
    const writeText = vi.fn(async () => {});
    vi.stubGlobal('navigator', { ...globalThis.navigator, clipboard: { writeText } });
    await panel({ pane: { open: 'codex', case: 'q' } });
    expect(view.host.querySelectorAll('.questions').length).toBe(1);
    await click(buttons()[0]);
    await tick();
    expect(writeText).toHaveBeenCalledWith(questionText({ kind: 'site', value: 'shop.example' }, t));
    expect(view.host.querySelector('.questions').textContent).toContain(s['q.copied']);
    vi.unstubAllGlobals();
  });
  it('none where no outside AI may read the case', async () => {
    await panel({ info: { allow_external_llm: false } });
    expect(buttons()).toEqual([]);
  });
  it('says that OpenAI charges for its searches, only where it searches', async () => {
    await panel();
    expect(view.host.textContent).toContain(s['ai.searchOpenai']);
    await view.done();
    await panel({ info: { ai_web: false } });
    expect(view.host.textContent).not.toContain(s['ai.searchOpenai']);
    await view.done();
    await panel({ info: { ai_web_search: false } });
    expect(view.host.textContent).not.toContain(s['ai.searchOpenai']);
    expect(view.host.textContent).toContain(s['ai.searchOld']);
  });

  it('a source that nobody opened is marked, in the details and in the overview', async () => {
    const note = { id: 1, entity_id: 'domain:shop.example', ts: 1, actor: 'mcp:claude', text: '[likely] x\nhttps://a.example/ [source_not_seen]\nhttps://b.example/' };
    const onOpen = vi.fn();
    view = await mount(<AiNote note={note} onOpen={onOpen} />, lang);
    expect(view.host.textContent.split(s['ainote.unseen']).length).toBe(2);
    expect(view.host.textContent).not.toContain('source_not_seen');
    await click(view.host.querySelector('.note-source'));
    expect(onOpen).toHaveBeenCalledWith('https://a.example/');
    await view.done();
    const show = (n) => mount(<AiNotesPanel notes={{ items: [n], total: 1, others: new Set(), error: null }} nodes={nodes} onSelect={none} />, lang);
    view = await show(note);
    expect(view.host.textContent).toContain(s['ainote.unseen']);
    expect(view.host.textContent).toContain(t('ainote.sources', { n: 2 }));
    await view.done();
    view = await show({ ...note, text: '[likely] x\nhttps://b.example/' });
    expect(view.host.textContent).not.toContain(s['ainote.unseen']);
  });
});

it('the mark counts only at the end of the line of a source', () => {
  expect(readAiNote('[sure] a [source_not_seen]\nb').parts).toEqual([{ text: 'a [source_not_seen]\nb' }]);
  expect(readAiNote('a\nhttps://u:p@b.example/ [source_not_seen]').parts).toEqual([{ text: 'a' }, { text: 'https://u:p@b.example/', unseen: true }]);
});
