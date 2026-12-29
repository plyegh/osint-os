// 1.4.0: the web search of the AI company in Studio's own chat.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { act } from 'react';
import { AIPanel, addPages } from '../src/components/AIPanel.jsx';
import { chats } from '../src/lib/drafts.js';
import { STRINGS } from '../src/lib/i18n.js';
import { click, json, mount, tick } from './helpers.jsx';

let view;
afterEach(async () => { await view?.done(); view = null; chats.clear?.(); });
const none = () => {};
const PAGE = { title: 'Kim\u202e <img src=x>', url: 'https://kim.example/' };

async function ask(lang, name, events, { info = {}, web_search = true, onOpen = none } = {}) {
  const provider = { id: 'anthropic', name: 'Claude', local: false, configured: true, enabled: true, web_search };
  globalThis.fetch = vi.fn(async (url) => (String(url).includes('/ai/chat') ? new Response(events.map((e) => `data: ${JSON.stringify(e)}\n\n`).join('')) : json([provider])));
  view = await mount(<AIPanel caseInfo={{ name, allow_external_llm: true, ai_web: true, ...info }} approvals={[]} receipts={[]} netMode="direct" active pane={{ open: '', case: '' }}
    onApprovalHint={none} onCaseSaved={none} onOpenExternal={onOpen} />, lang);
  await tick();
  if (!events.length) return;
  const area = view.host.querySelector('textarea');
  await act(async () => { Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(area, 'who'); area.dispatchEvent(new Event('input', { bubbles: true })); });
  await click(view.host.querySelector('.composer [type=submit]'));
  await tick(20);
}
const call = (id, query) => ({ type: 'tool_call', id, name: 'web_search', args: { query } });
const result = (id, r) => ({ type: 'tool_result', id, name: 'web_search', result: r });

describe.each(['en', 'ko'])('web search in the chat (%s)', (lang) => {
  const s = STRINGS[lang];

  it('shows the words, what was found and what the answer cites, never as a live link', async () => {
    const onOpen = vi.fn();
    await ask(lang, `s1${lang}`, [call('1', 'kim photo'), result('1', { ok: true, data: { results: [PAGE, { title: 'x', url: 'javascript:alert(1)' }] } }),
      { type: 'delta', text: 'Found.' }, { type: 'sources', items: [PAGE] }, { type: 'sources', items: [PAGE] }], { onOpen });
    const head = view.host.querySelector('.toolcall-head');
    expect(head.textContent).toContain(s['ai.search']);
    expect(head.textContent).toContain('kim photo');
    await click(head);
    expect(view.host.querySelectorAll('.toolcall-body li').length).toBe(1);
    expect(view.host.querySelector('.toolcall-body').textContent).toContain(s['ai.untrusted']);
    const cited = view.host.querySelector('.msg.assistant .cited');
    expect(cited.querySelectorAll('li').length).toBe(1);
    expect(cited.textContent).toContain('⟨U+202E⟩');
    expect(view.host.querySelectorAll('.messages a, .messages img').length).toBe(0);
    await click(cited.querySelector('button'));
    expect(onOpen).toHaveBeenCalledWith(PAGE.url);
  });

  it('says why a search failed', async () => {
    await ask(lang, `s2${lang}`, [call('1', 'a'), result('1', { ok: false, code: 'max_uses_exceeded', error: 'x' }), call('2', 'b'), result('2', { ok: false, code: 'too_many_requests' }),
      call('3', 'c'), result('3', { ok: false, code: 'constructor' })]);
    const heads = [...view.host.querySelectorAll('.toolcall-head')].map((h) => h.textContent);
    ['ai.searchLimit', 'ai.searchBusy', 'ai.searchFailed'].forEach((k, i) => expect(heads[i]).toContain(s[k]));
  });

  it('says once that the company did not accept the search', async () => {
    await ask(lang, `s3${lang}`, [{ type: 'web_search_refused' }, { type: 'web_search_refused' }, { type: 'delta', text: 'ok' }]);
    expect(view.host.textContent.split(s['ai.searchRefused']).length).toBe(2);
  });

  it('says which AI has none, only where web pages are allowed', async () => {
    await ask(lang, `s4${lang}`, [], { web_search: false });
    expect(view.host.textContent).toContain(s['ai.noSearch']);
    await view.done();
    await ask(lang, `s5${lang}`, [], { web_search: false, info: { ai_web: false } });
    expect(view.host.textContent).not.toContain(s['ai.noSearch']);
    await view.done();
    await ask(lang, `s6${lang}`, []);
    expect(view.host.textContent).not.toContain(s['ai.noSearch']);
    expect(view.host.textContent).not.toContain(s['ai.searchOld']);
  });

  it('says why Claude does not search in a case that was allowed before searches were named', async () => {
    await ask(lang, `s7${lang}`, [], { web_search: true, info: { ai_web: true, ai_web_search: false } });
    expect(view.host.textContent).toContain(s['ai.searchOld']);
    await view.done();
    await ask(lang, `s8${lang}`, [], { web_search: true, info: { ai_web: true, ai_web_search: true } });
    expect(view.host.textContent).not.toContain(s['ai.searchOld']);
  });
});

it('cited pages are kept once, and rubbish is left out', () => {
  expect(addPages([PAGE], [PAGE, null, 1, {}, { url: 'https://b.example/' }]).map((p) => p.url)).toEqual([PAGE.url, 'https://b.example/']);
  expect(addPages(undefined, 'x')).toEqual([]);
});
