// 2.0.0, final review: what Studio says before a yes, and before something is removed.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AssistantCard } from '../src/components/Assistant.jsx';
import { CasesPage } from '../src/components/Cases.jsx';
import { DeleteCaseDialog, FORGET_CONVERSATIONS, RemoveItemDialog } from '../src/components/Remove.jsx';
import { SettingsPage } from '../src/components/Settings.jsx';
import { STRINGS, translate } from '../src/lib/i18n.js';
import { click, json, mount, tick } from './helpers.jsx';

let view;
afterEach(async () => { await view?.done(); view = null; document.body.innerHTML = ''; delete globalThis.webkit; });
const none = () => {};
const CASE = { name: 'kim-1', title: 'Kim', allow_external_llm: false, ai_web: false, ai_images: false };

describe('before the first start', () => {
  for (const lang of ['en', 'ko']) {
    it(`the question says with Tor that the company sees the real address (${lang})`, async () => {
      globalThis.webkit = { messageHandlers: { assistant: { postMessage: vi.fn() } } };
      for (const [mode, said] of [['tor', true], ['direct', false]]) {
        view = await mount(<AssistantCard caseInfo={CASE} netMode={mode} pane={{ open: '', case: '' }} paneTitle="" onCaseSaved={none} onOpened={none} />, lang);
        const open = [...view.host.querySelectorAll('button')].find((b) => b.textContent.includes('Claude Code'));
        await click(open);
        const points = view.host.querySelector('.assistant-points').textContent;
        expect(points.includes(translate(lang, 'asst.tor'))).toBe(said);
        await view.done();
      }
      view = null;
    });
  }
  it('an outside AI: something can be carried from one case into another', () => {
    expect(STRINGS.en['nc.extHint']).toContain('An AI that may read several cases can carry something from one into another.');
    expect(STRINGS.ko['nc.extHint']).toContain('다른 케이스로 옮길 수');
  });
});

describe('what stays', () => {
  it('deleting a case names the conversations of the programs and how to delete them', async () => {
    view = await mount(<DeleteCaseDialog c={{ name: 'c', title: 'C' }} onClose={none} onDone={none} />);
    expect(view.host.textContent).toContain(translate('en', 'delCase.aiHow'));
    expect(view.host.querySelector('.command').textContent).toBe(FORGET_CONVERSATIONS);
    for (const kept of ['.credentials.json', 'settings.json', 'auth.json', 'config.toml']) expect(FORGET_CONVERSATIONS).toContain(`! -name ${kept} `);
  });
  it('removing an item does not promise more than the logs keep', async () => {
    globalThis.fetch = vi.fn(async () => json({ relations: [], notes: [] }));
    view = await mount(<RemoveItemDialog caseName="c" entityId="domain:a.example" onClose={none} onDone={none} />);
    await tick(5);
    for (const word of ['what was asked', 'before version 2.0.0', 'conversations']) expect(view.host.textContent).toContain(word);
  });
});

describe('a description that an AI wrote', () => {
  it('is marked in the list of cases and in the settings of the case, until it is changed', async () => {
    const mark = translate('ko', 'ainote.by');
    const c = { name: 'c', title: 'C', description: 'x', entities: 0, runs: 0, updated: 1 };
    view = await mount(<CasesPage cases={[{ ...c, description_by: 'mcp:claude' }, { ...c, name: 'd', title: 'D' }]} onOpen={none} />, 'ko');
    expect(view.host.textContent.split(mark)).toHaveLength(2);
    await view.done();
    globalThis.fetch = vi.fn(async () => json({}));
    view = await mount(<SettingsPage section="case" setSection={none} system={{}} caseInfo={{ ...c, description_by: 'mcp:claude' }} onCaseSaved={none} prefs={{}} />, 'ko');
    await tick(5);
    expect(view.host.querySelector('#cs-desc-by').textContent).toBe(mark);
  });
});
