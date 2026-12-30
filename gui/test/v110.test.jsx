// 1.1.0: Claude Code and Codex beside the case.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { act } from 'react';
import { AssistantCard, QuestionsHint, useAssistant, WebConsent } from '../src/components/Assistant.jsx';
import { STRINGS } from '../src/lib/i18n.js';
import { click, json, mount, tick } from './helpers.jsx';

let view;
afterEach(async () => { await view?.done(); view = null; delete globalThis.webkit; });

const CASE = { name: 'demo', allow_external_llm: false };
const sent = [];
const shell = () => { sent.length = 0; globalThis.webkit = { messageHandlers: { assistant: { postMessage: (m) => sent.push(m) } } }; };
const card = (props = {}) => <AssistantCard caseInfo={CASE} netMode="direct" pane={{ open: '', case: '' }} paneTitle="" onCaseSaved={() => {}} onOpened={() => {}} {...props} />;
const button = (text) => [...view.host.querySelectorAll('button')].find((b) => b.textContent.includes(text));

for (const lang of ['en', 'ko']) {
  const s = STRINGS[lang];
  describe(`assistant (${lang})`, () => {
    it('the question is three points; the whole text is behind "more", nothing that matters only there', async () => {
      shell();
      view = await mount(card(), lang);
      await click(button('Claude Code'));
      const points = [...view.host.querySelectorAll('.assistant-ask li')].map((x) => x.textContent);
      expect(points).toHaveLength(3);
      expect(points[0]).toContain('Anthropic');
      for (const word of lang === 'ko' ? ['매번 묻지 않고', 'Maigret', 'IP 주소', '요금'] : ['without asking', 'Maigret', 'address of this computer', 'costs extra']) expect(points[1]).toContain(word);
      for (const word of lang === 'ko' ? ['사진, 문서', '얼굴'] : ['pictures and documents', 'faces']) expect(points[2]).toContain(word);
      const more = view.host.querySelector('.assistant-ask details');
      expect(more.open).toBe(false);
      expect(more.textContent).toContain(s['case.webHint']);
    });
    it('without a case it says to open one, with the way there', async () => {
      shell();
      const onCases = vi.fn();
      view = await mount(card({ caseInfo: null, onCases }), lang);
      expect(view.host.textContent).toContain(s['asst.noCase']);
      expect(button('Codex')).toBe(undefined);
      await click(button(s['asst.toCases']));
      expect(onCases).toHaveBeenCalled();
    });
    it('says before the download which account is needed', async () => {
      shell();
      view = await mount(card(), lang);
      for (const word of ['Pro, Max, Team, Enterprise', 'Console', 'ChatGPT', '100']) expect(view.host.textContent).toContain(word);
    });
    it('the line about the prepared questions opens them and can be closed', async () => {
      const onShow = vi.fn();
      const onHide = vi.fn();
      view = await mount(<QuestionsHint onShow={onShow} onHide={onHide} />, lang);
      await click(button(s['asst.showQuestions']));
      expect(onShow).toHaveBeenCalled();
      await click(button('×'));
      expect(onHide).toHaveBeenCalled();
    });

    it('asks before a case that does not allow external AI is opened, and only then changes the case', async () => {
      shell();
      const saved = vi.fn();
      const opened = vi.fn();
      globalThis.fetch = vi.fn(async () => json({ ...CASE, allow_external_llm: true }));
      view = await mount(card({ onCaseSaved: saved, onOpened: opened }), lang);
      await click(button('Claude Code'));
      expect(sent).toEqual([]);
      expect(globalThis.fetch).not.toHaveBeenCalled();
      expect(view.host.textContent).toContain('Anthropic');
      await click(button(s['asst.allow']));
      await tick();
      expect(JSON.parse(globalThis.fetch.mock.calls[0][1].body)).toEqual({ allow_external_llm: true, ai_web: true });
      expect(saved).toHaveBeenCalled();
      expect(opened).toHaveBeenCalled();
      expect(sent).toEqual([{ open: 'claude', case: 'demo' }]);
    });
    it('external AI without web pages is one click too', async () => {
      shell();
      globalThis.fetch = vi.fn(async () => json({ ...CASE, allow_external_llm: true }));
      view = await mount(card(), lang);
      await click(button('Codex'));
      await click(button(s['asst.allowNoWeb']));
      await tick();
      expect(JSON.parse(globalThis.fetch.mock.calls[0][1].body)).toEqual({ allow_external_llm: true, ai_web: false });
    });
    it('opens at once when the case allows it, and says when the pane shows another case', async () => {
      shell();
      view = await mount(card({ caseInfo: { ...CASE, allow_external_llm: true }, pane: { open: 'claude', case: 'old' }, paneTitle: 'Old case' }), lang);
      expect(view.host.textContent).toContain('Old case');
      await click(button('Codex'));
      expect(sent).toEqual([{ open: 'codex', case: 'demo' }]);
      await click(button(s['asst.close']));
      expect(sent[1]).toEqual({ close: true });
    });
    it('Tor only: no button, but the reason', async () => {
      shell();
      view = await mount(card({ netMode: 'tor-strict' }), lang);
      expect(view.host.querySelector('button')).toBe(null);
      expect(view.host.textContent).toContain(s['asst.strict']);
    });
    it('a failed change of the case opens nothing', async () => {
      shell();
      globalThis.fetch = vi.fn(async () => json({ detail: 'no' }, 500));
      view = await mount(card(), lang);
      await click(button('Codex'));
      await click(button(s['asst.allow']));
      await tick();
      expect(sent).toEqual([]);
      expect(view.host.querySelector('[role="alert"]')).not.toBe(null);
    });
    it('one switch lets the AI open pages', async () => {
      shell();
      globalThis.fetch = vi.fn(async () => json({ ...CASE, ai_web: true }));
      view = await mount(card({ caseInfo: { ...CASE, allow_external_llm: true } }), lang);
      await click(view.host.querySelector('[role="switch"]'));
      expect(globalThis.fetch).not.toHaveBeenCalled();                    // first what it means
      expect(document.body.textContent).toContain(s['case.webHint']);
      await click([...document.querySelectorAll('[role="dialog"] button, dialog button')].find((b) => b.textContent === s['case.webAllow']));
      expect(JSON.parse(globalThis.fetch.mock.calls[0][1].body)).toEqual({ ai_web: true });
      expect(sent).toEqual([]);
    });
    it('the chat asks where the AI wanted a page', async () => {
      const saved = vi.fn();
      globalThis.fetch = vi.fn(async () => json({ ...CASE, ai_web: true }));
      view = await mount(<WebConsent caseInfo={CASE} onCaseSaved={saved} />, lang);
      await click(button(s['case.webAllow']));
      await tick();
      expect(saved).toHaveBeenCalled();
    });
    it('without the window of Studio it shows the command', async () => {
      view = await mount(card(), lang);
      expect(view.host.textContent).toContain('osint ai claude --case demo');
    });
  });
}

it('the page learns from the window what is open', async () => {
  const Show = () => { const p = useAssistant(); return <p>{`${p.open}/${p.case}`}</p>; };
  view = await mount(<Show />);
  await act(async () => { window.dispatchEvent(new CustomEvent('osint-assistant', { detail: { open: 'codex', case: 'c1' } })); });
  expect(view.host.textContent).toBe('codex/c1');
});
