// Start screen (contract D4): a tile prepares the input, nothing runs by itself.
import { act, createRef } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { OmniInput } from '../src/components/Omni.jsx';
import { SettingsPage } from '../src/components/Settings.jsx';
import { StartScreen, TILES } from '../src/components/Start.jsx';
import { STRINGS } from '../src/lib/i18n.js';
import { ENTITY_TYPES, typeLabel } from '../src/lib/visual.js';
import { click, json, key, mount, tick, type } from './helpers.jsx';

const mod = (name, ...input_types) => ({ name, title: name, description: '', level: 'passive', input_types, available: true, missing: [] });
const modules = [mod('infra.d', 'domain'), mod('infra.u', 'url'), mod('person.o', 'organization'), mod('media.t', 'aircraft')];
let cands;
let view;
let onRun;
let ref;
beforeEach(() => {
  cands = [];
  globalThis.fetch = vi.fn(async (url) => json(String(url).includes('/api/detect') ? cands : []));
  onRun = vi.fn();
  ref = createRef();
});
afterEach(async () => { await view?.done(); view = null; });
const open = async (lang = 'en') => {
  view = await mount(<OmniInput ref={ref} modules={modules} ceiling="passive" onRun={onRun} onOpenExternal={() => {}} onPhoneCountry={() => {}} />, lang);
  return view.host.querySelector('input[type=text]');
};
const choose = (id) => act(async () => ref.current.choose(TILES.find((x) => x.id === id).types));

describe('StartScreen', () => {
  it('has words, an icon and an example for every tile', () => {
    for (const lang of ['en', 'ko']) {
      for (const { id, types = [], icon } of TILES) {
        expect(STRINGS[lang]).toHaveProperty([`start.${id}`]);
        expect(STRINGS[lang]).toHaveProperty([`start.${id}.sub`]);
        if (types.length) expect(STRINGS[lang]).toHaveProperty([`ex.${types[0]}`]);
        for (const ty of [...types, icon].filter((x) => x && x !== 'unsure')) expect(ENTITY_TYPES).toContain(ty);
      }
    }
    expect([typeLabel('aircraft', 'ko'), typeLabel('vessel', 'en')]).toEqual(['항공기', 'Vessel']);
  });
  it('file tiles open the picker, the others choose a type', async () => {
    const onChoose = vi.fn();
    const onPickFile = vi.fn();
    view = await mount(<StartScreen onChoose={onChoose} onPickFile={onPickFile} />, 'ko');
    const tile = (id) => view.host.querySelector(`[data-tile="${id}"]`);
    await click(tile('photo'));
    await click(tile('document'));
    expect(onPickFile).toHaveBeenCalledTimes(2);
    await click(tile('vessel'));
    await click(tile('unsure'));
    expect(onChoose.mock.calls).toEqual([[['vessel']], [[]]]);
  });
});

describe('a tile and the input', () => {
  it('sets the type, shows an example and runs nothing', async () => {
    const input = await open('ko');
    await choose('aircraft');
    expect(document.activeElement).toBe(input);
    expect(input.value).toBe('');
    expect(input.placeholder).toBe(STRINGS.ko['ex.aircraft']);
    expect(view.host.querySelector('.type-chip').textContent).toContain('항공기');
    await key(input, 'Enter');
    await key(input, 'Enter', { ctrlKey: true });
    expect(onRun).not.toHaveBeenCalled();
    cands = [{ type: 'username', value: '71c0de' }];
    await type(input, '71c0de');
    await tick(260);
    await key(input, 'Enter');
    expect(onRun.mock.calls[0][0]).toMatchObject({ input: '71c0de', type: 'aircraft', modules: ['media.t'] });
    await type(input, '');                                    // the next text starts fresh
    expect(view.host.querySelector('.type-chip')).toBeNull();
  });
  it('the type stays while the field is empty and goes with ✕', async () => {
    const input = await open();
    await choose('organization');
    await type(input, 'x');
    await type(input, '');
    expect(view.host.querySelector('.type-chip').textContent).toContain('Organization');
    await click(view.host.querySelector('.omni-field .icon-btn'));
    expect(view.host.querySelector('.type-chip')).toBeNull();
    expect(input.placeholder).toBe(STRINGS.en['omni.placeholder']);
  });
  it('a website may be a domain or a link', async () => {
    const input = await open();
    await choose('website');
    cands = [{ type: 'url', value: 'https://a.example/x' }, { type: 'domain', value: 'a.example' }];
    await type(input, 'https://a.example/x');
    await tick(260);
    await key(input, 'Enter');
    expect(onRun.mock.calls[0][0]).toMatchObject({ input: 'https://a.example/x', type: 'url' });
  });
  it('keeps a text that was not used yet, clears one that was', async () => {
    const input = await open();
    cands = [{ type: 'username', value: 'acme' }];
    await type(input, 'acme');
    await tick(260);
    await choose('organization');
    expect(input.value).toBe('acme');
    await key(input, 'Enter');
    expect(onRun.mock.calls[0][0]).toMatchObject({ input: 'acme', type: 'organization' });
    await choose('website');
    expect(input.value).toBe('');
  });
  it('never covers an identity number typed afterwards', async () => {
    const input = await open();
    await choose('organization');
    cands = [{ type: 'keyword', value: '900101-1234567', sensitive: 'kr_rrn' }];
    await type(input, '900101-1234567');
    await key(input, 'Enter');
    await tick(260);
    await key(input, 'Enter', { ctrlKey: true });
    expect(onRun).not.toHaveBeenCalled();
    expect(view.host.querySelector('.banner.warn')).toBeTruthy();
  });
});

describe('sanctions lists in Settings', () => {
  it('shows the command that downloads them, even without the key store', async () => {
    globalThis.fetch = vi.fn(async () => json({ detail: 'x' }, 503));
    view = await mount(<SettingsPage section="sources" setSection={() => {}} prefs={{}} />);
    await tick();
    expect(view.host.querySelector('.command').textContent).toBe('osint data update sanctions');
    expect(view.host.querySelector('.lists-card button').getAttribute('aria-label')).toBe('Copy the command');
  });
});
