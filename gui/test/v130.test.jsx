// 1.3.0: the AI may look at pictures, after a consent of its own.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { act } from 'react';
import { useAiNotes } from '../src/components/AiNotes.jsx';
import { AIPanel } from '../src/components/AIPanel.jsx';
import { AiConsent, AiRefused, AssistantCard } from '../src/components/Assistant.jsx';
import { EvidencePage } from '../src/components/Pages.jsx';
import { SettingsPage } from '../src/components/Settings.jsx';
import { chats } from '../src/lib/drafts.js';
import { STRINGS } from '../src/lib/i18n.js';
import { KEPT, keepNewest, takePictures } from '../src/lib/pictures.js';
import { click, json, key, mount, tick } from './helpers.jsx';

let view;
afterEach(async () => { await view?.done(); view = null; delete globalThis.webkit; vi.useRealTimers(); chats.clear?.(); });
const none = () => {};
const CASE = { name: 'demo', allow_external_llm: false };
const SHA = 'a'.repeat(64);
const PIC = { mime: 'image/jpeg', width: 1000, height: 2400, sha256: SHA, data: '/9j/4AAQSkZJRg==' };
const button = (text, from = view.host) => [...from.querySelectorAll('button')].find((b) => b.textContent.includes(text));
const body = (i = 0) => JSON.parse(globalThis.fetch.mock.calls[i][1].body);

describe('pictures of an answer', () => {
  it('are taken out of the text and checked strictly', () => {
    const { result, pictures } = takePictures({ ok: true, data: { a: 1 }, pictures: [PIC] });
    expect(pictures).toEqual([{ src: `data:image/jpeg;base64,${PIC.data}`, width: 1000, height: 2400, sha256: SHA }]);
    expect(JSON.stringify(result)).not.toContain(PIC.data);
    expect(result.data).toEqual({ a: 1 });
    expect(takePictures({ pictures: [{ ...PIC, mime: 'image/png', data: 'iVBORw0KGgoAAAA=' }] }).pictures.length).toBe(1);
    const bad = [{ mime: 'image/svg+xml' }, { mime: 'text/html' }, { mime: 'IMAGE/JPEG' }, { mime: 'image/jpeg;x' }, { mime: 'constructor' }, { mime: ['image/jpeg'] }, { mime: 'image/png' },
      { data: '' }, { data: 'PHN2Zz4=' }, { data: '/9j/"onerror=1' }, { data: '/9j/AAA\n' }, { data: ['/9j/'] }, { data: `/9j/${'A'.repeat(2_000_000)}` },
      { width: 0 }, { height: '5' }, { width: 1e9 }, { sha256: 'x' }, { sha256: null }];
    for (const b of bad) expect(takePictures({ pictures: [{ ...PIC, ...b }] }).pictures).toEqual([]);
    for (const r of [undefined, null, 'x', {}, { pictures: 'x' }, { pictures: {} }, { pictures: [null, 1, 'x'] }]) expect(takePictures(r).pictures).toEqual([]);
  });
  it('only the newest stay in a long chat', () => {
    const tool = (id) => ({ tool: { id, pictures: [{ sha256: String(id) }] } });
    const items = [{ role: 'user', text: 'x' }, ...Array.from({ length: KEPT + 2 }, (_, i) => tool(i))];
    const got = keepNewest(items);
    expect(got.map((x) => !!x.tool?.dropped)).toEqual([false, true, true, ...Array(KEPT).fill(false)]);
    expect(got[0]).toBe(items[0]);
    expect(got.at(-1)).toBe(items.at(-1));
  });
});

it('the consent says that nothing can be hidden, in the agreed words', () => {
  expect(`${STRINGS.en['case.imagesAsk']} ${STRINGS.en['case.imagesHint']}`).toBe('May the AI see the pictures of this case? With an outside AI they go to that company. Nothing in a picture can be hidden: an identity card, a card number or a face is seen as it is. The copy for the AI has no place and time in it, but the AI can read those that are already in the case.');
  expect(`${STRINGS.ko['case.imagesAsk']} ${STRINGS.ko['case.imagesHint']}`).toBe('AI가 이 케이스의 사진을 봐도 될까요? 외부 AI를 쓰면 사진이 그 회사로 가요. 사진 속 내용은 가릴 수 없어서 신분증, 카드 번호, 얼굴도 그대로 보여요. AI가 받는 사본에는 장소와 시각이 없지만, 케이스에 이미 있는 장소와 시각은 AI가 읽을 수 있어요.');
});

it('the ten-second look brings refusals, also when no note is new', async () => {
  vi.useFakeTimers();
  let refused = [];
  globalThis.fetch = vi.fn(async () => json({ total: 0, items: [], someone_else: [], refused }));
  const onNew = vi.fn();
  const Show = () => <p>{useAiNotes('c', 0, onNew).refused.join()}</p>;
  view = await mount(<Show />);
  const wait = (ms) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
  await wait(0);
  expect(view.host.textContent).toBe('');
  refused = ['ai_images'];
  await wait(9000);
  expect(globalThis.fetch).toHaveBeenCalledTimes(1);          // not faster than before
  await wait(1100);
  expect(globalThis.fetch).toHaveBeenCalledTimes(2);
  expect(view.host.textContent).toBe('ai_images');
  expect(onNew).not.toHaveBeenCalled();
});

for (const lang of ['en', 'ko']) {
  const s = STRINGS[lang];

  describe(`the first question (${lang})`, () => {
    const open = async (props) => {
      globalThis.webkit = { messageHandlers: { assistant: { postMessage: none } } };
      globalThis.fetch = vi.fn(async () => json({ ...CASE, allow_external_llm: true }));
      view = await mount(<AssistantCard caseInfo={CASE} netMode="direct" pane={{ open: '', case: '' }} paneTitle="" onCaseSaved={none} onOpened={none} {...props} />, lang);
      if (!props.caseInfo) await click(button('Claude Code'));
    };
    it('says nothing of pictures when the case has none', async () => {
      await open({ hasPictures: false });
      expect(view.host.querySelector('[type=checkbox]')).toBe(null);
      expect(view.host.textContent).not.toContain(s['case.imagesHint']);
    });
    it('has a box that is not ticked; "allow both" alone never means pictures', async () => {
      await open({ hasPictures: true });
      const box = view.host.querySelector('.check input');
      expect(box.checked).toBe(false);
      expect(view.host.textContent).toContain(s['case.imagesHint']);
      await click(button(s['asst.allow']));
      await tick();
      expect(body()).toEqual({ allow_external_llm: true, ai_web: true, ai_images: false });
    });
    it('a ticked box goes with either button', async () => {
      await open({ hasPictures: true });
      await click(view.host.querySelector('.check input'));
      await click(button(s['asst.allowNoWeb']));
      await tick();
      expect(body()).toEqual({ allow_external_llm: true, ai_web: false, ai_images: true });
    });
    it('later the switch asks before it turns on, and turns off at once', async () => {
      await open({ hasPictures: true, caseInfo: { ...CASE, allow_external_llm: true } });
      const last = () => [...view.host.querySelectorAll('[role=switch]')].at(-1);
      await click(last());
      expect(globalThis.fetch).not.toHaveBeenCalled();
      const dialog = view.host.querySelector('[role=dialog]');
      expect(dialog.textContent).toContain(s['case.imagesHint']);
      expect(document.activeElement.textContent).toBe(s['common.cancel']);
      await click(button(s['case.imagesAllow'], dialog));
      await tick();
      expect(body()).toEqual({ ai_images: true });
      expect(view.host.querySelector('[role=dialog]')).toBe(null);
      await view.done();
      await open({ caseInfo: { ...CASE, allow_external_llm: true, ai_images: true } });
      await click(last());
      expect(body()).toEqual({ ai_images: false });
    });
  });

  it(`the case settings have the switch with its words (${lang})`, async () => {
    globalThis.fetch = vi.fn(async () => json({}));
    view = await mount(<SettingsPage section="case" setSection={none} caseInfo={{ name: 'demo', title: 'D', scope: [] }} onCaseSaved={none} prefs={{ ceilings: {} }} setPrefs={none} ceiling="passive" setCeiling={none} refreshSystem={none} />, lang);
    await tick();
    const box = view.host.querySelector('[aria-describedby=cs-images-hint]');
    expect(box.checked).toBe(false);
    expect(box.closest('label').textContent).toBe(s['case.images']);
    expect(document.getElementById('cs-images-hint').textContent).toBe(s['case.imagesHint']);
    await click(box);
    globalThis.fetch.mockClear();
    await click(view.host.querySelector('button[type=submit]'));
    expect(body()).toEqual({ ai_images: true });
  });

  describe(`a program beside the case was refused (${lang})`, () => {
    const show = async (name, props) => { view = await mount(<AiRefused refused={['ai_images', 'ai_web']} caseInfo={{ ...CASE, name }} onCaseSaved={none} {...props} />, lang); };
    it('says so and allows only after the words were shown', async () => {
      const saved = vi.fn();
      globalThis.fetch = vi.fn(async () => json({ ...CASE, ai_images: true }));
      await show(`r1${lang}`, { refused: ['ai_images'], onCaseSaved: saved });
      expect(view.host.textContent).toContain(s['case.imagesRefused']);
      await click(button(s['case.imagesAllow']));
      expect(globalThis.fetch).not.toHaveBeenCalled();
      const dialog = view.host.querySelector('[role=dialog]');
      expect(dialog.textContent).toContain(s['case.imagesHint']);
      await click(button(s['case.imagesAllow'], dialog));
      await tick();
      expect(body()).toEqual({ ai_images: true });
      expect(saved).toHaveBeenCalled();
    });
    it('web pages too; closed stays closed; what is on already is not mentioned', async () => {
      await show(`r2${lang}`);
      expect(view.host.querySelectorAll('.banner').length).toBe(2);
      await click(view.host.querySelector('.banner .icon-btn'));
      expect(view.host.textContent).not.toContain(s['case.webRefused']);
      expect(view.host.textContent).toContain(s['case.imagesRefused']);
      await view.done();
      await show(`r2${lang}`);
      expect(view.host.querySelectorAll('.banner').length).toBe(1);
      await view.done();
      await show(`r3${lang}`, { caseInfo: { ...CASE, name: `r3${lang}`, ai_web: true, ai_images: true } });
      expect(view.host.innerHTML).toBe('');
    });
  });

  it(`the chat asks, and shows what the AI has seen (${lang})`, async () => {
    const events = [{ type: 'tool_call', id: '1', name: 'look', args: { picture: 'image:a' } }, { type: 'tool_result', id: '1', name: 'look', result: { ok: false, code: 'ai_images_off' } }, { type: 'ai_images_required', case: 'demo' },
      { type: 'tool_call', id: '2', name: 'open_page', args: {} }, { type: 'tool_result', id: '2', name: 'open_page', result: { ok: true, pictures: [PIC, { ...PIC, sha256: 'b'.repeat(64), mime: 'image/svg+xml' }] } }];
    globalThis.fetch = vi.fn(async (url) => (String(url).includes('/ai/chat') ? new Response(events.map((e) => `data: ${JSON.stringify(e)}\n\n`).join('')) : json([{ id: 'ollama', name: 'Ollama', local: true, enabled: true }])));
    view = await mount(<AIPanel caseInfo={{ ...CASE, name: `chat${lang}` }} approvals={[]} receipts={[]} netMode="direct" active pane={{ open: '', case: '' }} onApprovalHint={none} onCaseSaved={none} />, lang);
    await tick();
    const area = view.host.querySelector('textarea');
    await act(async () => { Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set.call(area, 'look'); area.dispatchEvent(new Event('input', { bubbles: true })); });
    await click(view.host.querySelector('.composer [type=submit]'));
    await tick(20);
    expect(view.host.textContent).toContain(s['case.imagesHint']);
    const imgs = view.host.querySelectorAll('.toolcall img');
    expect(imgs.length).toBe(1);
    expect(imgs[0].getAttribute('src')).toBe(`data:image/jpeg;base64,${PIC.data}`);
    expect(view.host.querySelector('.seen').textContent).toContain(s['ai.seen']);
    await click(view.host.querySelector('.zoomable'));
    expect(view.host.querySelector('[role=dialog] img').getAttribute('src')).toContain(PIC.data);
    await key(view.host.querySelector('[role=dialog]'), 'Escape');
    expect(view.host.querySelector('[role=dialog]')).toBe(null);
    await click(view.host.querySelectorAll('.toolcall-head')[1]);
    expect(view.host.querySelector('.toolcall-body').textContent).not.toContain(PIC.data);
  });

  it(`after the consent the chat says to go on (${lang})`, async () => {
    view = await mount(<AiConsent kind="ai_images" caseInfo={{ ...CASE, ai_images: true }} onCaseSaved={none} />, lang);
    expect(view.host.textContent).toBe(s['case.imagesOn']);
  });

  it(`evidence that is a picture is shown by its preview (${lang})`, async () => {
    const ev = (sha, content_type) => ({ sha256: sha, module: 'web.page', url: 'https://a.example/', content_type, size: 9, retrieved_at: 1, entity_ids: ['url:https://a.example/'] });
    globalThis.fetch = vi.fn(async () => json([ev(SHA, 'image/png'), ev('b'.repeat(64), 'image/svg+xml')]));
    const page = (sha) => <EvidencePage caseName="c" focusSha={sha} modules={[]} onSelectEntity={none} onOpenExternal={none} />;
    view = await mount(page(SHA), lang);
    await tick();
    const img = view.host.querySelector('.ev-detail img');
    expect(img.getAttribute('src')).toBe(`/api/cases/c/evidence/${SHA}/preview`);
    expect(img.alt).toBe(s['ev.preview']);
    await act(async () => { img.dispatchEvent(new Event('error')); });
    expect(view.host.querySelector('.ev-detail img')).toBe(null);      // no preview: no broken picture
    await view.done();
    view = await mount(page('b'.repeat(64)), lang);
    await tick();
    expect(view.host.querySelector('.ev-detail img')).toBe(null);
  });
}
