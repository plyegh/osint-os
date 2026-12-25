// The input at the top: chosen type is sent (C2), Enter never contacts a target, identity numbers wait.
import { createRef } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { OmniInput } from '../src/components/Omni.jsx';
import { click, json, key, mount, tick, type } from './helpers.jsx';

const mod = (name, level, ...input_types) => ({ name, title: name, description: '', level, input_types, available: true, missing: [] });
const modules = [mod('infra.a', 'passive', 'domain'), mod('infra.b', 'direct', 'domain'), mod('person.o', 'passive', 'organization'),
  mod('person.phone', 'passive', 'phone'), mod('infra.d', 'direct', 'ip')];
let cands;
let view;
let onRun;
beforeEach(async () => {
  globalThis.fetch = vi.fn(async (url) => json(String(url).includes('/api/detect') ? cands : []));
  onRun = vi.fn();
});
afterEach(async () => { await view.done(); });
const open = async (more = {}, lang = 'en') => {
  view = await mount(<OmniInput modules={modules} ceiling="direct" onRun={onRun} onOpenExternal={() => {}} onPhoneCountry={() => {}} {...more} />, lang);
  return view.host.querySelector('input[type=text]');
};
const menuItem = (name) => [...view.host.querySelectorAll('[role=menuitemradio]')].find((b) => b.textContent.trim() === name);

describe('OmniInput', () => {
  it('Enter waits for detection, then starts the indirect checks with the type', async () => {
    cands = [{ type: 'domain', value: 'acme.example' }];
    const input = await open();
    await type(input, 'ACME.example');
    await key(input, 'Enter');
    expect(onRun).not.toHaveBeenCalled();
    await tick(260);
    expect(onRun).toHaveBeenCalledTimes(1);
    expect(onRun.mock.calls[0][0]).toMatchObject({ input: 'acme.example', type: 'domain', modules: ['infra.a'], level: 'passive' });
  });

  it('says "Built in" only of what is in the OS', async () => {
    cands = [{ type: 'domain', value: 'a.example' }];
    const row = (id, integration) => ({ id, name: id, category: 'c', url: 'https://x.example/', flags: [], integration });
    const rows = [row('Shipped', { module: 'infra.a', planned: false }), row('Later', { tool: 'y', planned: true }), row('Plain', null)];
    globalThis.fetch = vi.fn(async (url) => json(String(url).includes('/api/detect') ? cands : rows));
    await type(await open(), 'a.example');
    await tick(260);
    await tick();
    const built = [...view.host.querySelectorAll('.catalog-row')].map((r) => [r.querySelector('.catalog-name').textContent, !!r.querySelector('.int-badge')]);
    expect(built).toEqual([['Shipped', true], ['Later', false], ['Plain', false]]);
  });

  it('Enter that ends a Hangul syllable does nothing', async () => {
    cands = [{ type: 'domain', value: 'a.example' }];
    const input = await open();
    await type(input, 'a.example');
    await tick(260);
    await key(input, 'Enter', { isComposing: true });
    expect(onRun).not.toHaveBeenCalled();
  });

  it('Enter opens the panel when only checks that contact the target exist', async () => {
    cands = [{ type: 'ip', value: '192.0.2.1' }];
    const input = await open();
    await type(input, '192.0.2.1');
    await tick(260);
    await key(input, 'Enter');
    await tick(5);
    expect(onRun).not.toHaveBeenCalled();
    expect(view.host.querySelector('.suggestion-panel')).toBeTruthy();
  });

  it('sends the type chosen in the menu', async () => {
    cands = [{ type: 'username', value: 'samsung' }];
    const input = await open();
    await type(input, 'samsung');
    await tick(260);
    await click(view.host.querySelector('.type-chip'));
    expect(view.host.querySelector('.suggestion-panel')).toBeNull();       // nothing covers the menu
    await click(menuItem('Organization'));
    await key(input, 'Enter');
    expect(onRun.mock.calls[0][0]).toMatchObject({ input: 'samsung', type: 'organization', modules: ['person.o'] });
  });

  it('asks for the country of a national phone number and sends it', async () => {
    cands = [{ type: 'phone', value: '01012345678' }];
    const input = await open({}, 'ko');
    await type(input, '010-1234-5678');
    await tick(260);
    expect(view.host.querySelector('#omni-country').value).toBe('KR');
    await key(input, 'Enter');
    expect(onRun.mock.calls[0][0]).toMatchObject({ type: 'phone', options: { phone_country: 'KR' } });
  });

  it('never starts with an identity number unless a person chooses the type', async () => {
    cands = [{ type: 'keyword', value: '900101-1234567', sensitive: 'kr_rrn' }];
    const input = await open();
    await type(input, '900101-1234567');
    await key(input, 'Enter');
    await tick(260);
    expect(onRun).not.toHaveBeenCalled();
    expect(view.host.querySelector('.banner.warn').textContent).toContain('identity or payment number');
    expect(view.host.querySelector('.panel-footer .btn').disabled).toBe(true);
    await key(input, 'Enter', { ctrlKey: true });
    expect(onRun).not.toHaveBeenCalled();
  });

  it('a type chosen for an earlier text does not cover an identity number', async () => {
    const input = await open();
    const choose = async () => {
      cands = [{ type: 'username', value: 'samsung' }];
      await type(input, 'samsung');
      await tick(260);
      await click(view.host.querySelector('.type-chip'));
      await click(menuItem('Organization'));
      cands = [{ type: 'keyword', value: '900101-1234567', sensitive: 'kr_rrn' }];
      await type(input, '900101-1234567');
    };
    await choose();
    await key(input, 'Enter');                          // before and after the text was looked at
    await key(input, 'Enter', { ctrlKey: true });
    expect(onRun).not.toHaveBeenCalled();
    await tick(260);
    expect(view.host.querySelector('.banner.warn')).toBeTruthy();
    await key(input, 'Enter');
    await key(input, 'Enter', { ctrlKey: true });
    expect(onRun).not.toHaveBeenCalled();
    await click(view.host.querySelector('.type-chip'));  // a choice made for this very text counts
    await click(menuItem('Organization'));
    await key(input, 'Enter');
    expect(onRun.mock.calls[0][0]).toMatchObject({ input: '900101-1234567', type: 'organization' });
  });

  it('keeps the chosen type while the text is corrected', async () => {
    cands = [{ type: 'username', value: 'samsun' }];
    const input = await open();
    await type(input, 'samsun');
    await tick(260);
    await click(view.host.querySelector('.type-chip'));
    await click(menuItem('Organization'));
    await type(input, 'samsung');
    await tick(260);
    await key(input, 'Enter');
    expect(onRun.mock.calls[0][0]).toMatchObject({ input: 'samsung', type: 'organization' });
  });

  it('leaves the type to the engine when the text could not be looked at', async () => {
    const input = await open({ modules: [...modules, mod('person.k', 'passive', 'keyword')] });
    cands = [{ type: 'username', value: 'samsung' }];
    await type(input, 'samsung');
    await tick(260);
    await click(view.host.querySelector('.type-chip'));
    await click(menuItem('Organization'));
    const inner = globalThis.fetch;
    globalThis.fetch = vi.fn(async (url, init) => {
      if (String(url).includes('/api/detect')) throw new Error('down');
      return inner(url, init);
    });
    await type(input, '900101-1234567');
    await tick(260);
    await key(input, 'Enter', { ctrlKey: true });
    expect(onRun).toHaveBeenCalledTimes(1);              // the server judges the text and refuses it
    expect(onRun.mock.calls[0][0]).not.toHaveProperty('type');
  });

  it('fill() opens the type menu for a run that had nothing to do', async () => {
    cands = [{ type: 'keyword', value: 'x' }];
    const ref = createRef();
    await open({ ref });
    const { act } = await import('react');
    await act(async () => ref.current.fill('x', true));
    await tick(260);
    expect(view.host.querySelector('.type-menu')).toBeTruthy();
  });
});
