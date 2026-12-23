// "Add file": raw upload with the CSRF header, one run after another, honest about failures.
import { act } from 'react';
import { createRoot } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { addAndRun, AddFilesButton } from '../src/components/AddFiles.jsx';
import { uploadFile } from '../src/lib/api.js';
import { STRINGS } from '../src/lib/i18n.js';

globalThis.IS_REACT_ACT_ENVIRONMENT = true;
const file = (name) => new File(['x'], name);
afterEach(() => { document.body.innerHTML = ''; });

describe('uploadFile', () => {
  it('sends the file itself, the CSRF header and an encoded name', async () => {
    const f = file('사건 & 1.pdf');
    globalThis.fetch = vi.fn(async () => new Response('{"input":"/c/x.pdf"}',
      { status: 201, headers: { 'content-type': 'application/json' } }));
    expect(await uploadFile('my case', f)).toEqual({ input: '/c/x.pdf' });
    const [url, opts] = globalThis.fetch.mock.calls[0];
    expect(url).toBe(`/api/cases/my%20case/files?name=${encodeURIComponent('사건 & 1.pdf')}`);
    expect(opts).toMatchObject({ method: 'POST', body: f, credentials: 'same-origin' });
    expect(opts.headers['X-OSINT-Studio']).toBe('1');
  });

  it('raises the reason of the backend', async () => {
    globalThis.fetch = vi.fn(async () => new Response('{"detail":"the file is empty"}',
      { status: 400, headers: { 'content-type': 'application/json' } }));
    await expect(uploadFile('c', file('a'))).rejects.toThrow('the file is empty');
  });
});

describe('addAndRun', () => {
  it('runs one file at a time and reports the ones that failed to upload', async () => {
    let active = 0;
    const order = [];
    const failed = await addAndRun([file('a'), file('bad'), file('b')], {
      upload: async (f) => { if (f.name === 'bad') throw new Error('too large'); return { input: `/c/${f.name}` }; },
      run: async (input) => {
        active += 1; expect(active).toBe(1);
        await Promise.resolve();
        active -= 1; order.push(input);
        return true;
      },
    });
    expect(order).toEqual(['/c/a', '/c/b']);
    expect(failed).toEqual([{ name: 'bad', reason: 'too large' }]);
  });

  it('names every file left when a run is interrupted', async () => {
    const run = vi.fn(async () => false);
    const failed = await addAndRun([file('a'), file('b')], { upload: async () => ({ input: 'x' }), run });
    expect(run).toHaveBeenCalledTimes(1);
    expect(failed.map((f) => f.name)).toEqual(['a', 'b']);
  });
});

describe('AddFilesButton', () => {
  it('passes the chosen files on; disabled while busy; strings exist in both languages', () => {
    const host = document.body.appendChild(document.createElement('div'));
    const root = createRoot(host);
    const onFiles = vi.fn();
    act(() => root.render(<AddFilesButton onFiles={onFiles} />));
    const input = host.querySelector('input[type=file]');
    expect(input.multiple).toBe(true);
    const f = file('a.png');
    Object.defineProperty(input, 'files', { value: [f] });
    act(() => input.dispatchEvent(new Event('change', { bubbles: true })));
    expect(onFiles).toHaveBeenCalledWith([f]);
    act(() => root.render(<AddFilesButton onFiles={onFiles} busy />));
    expect(host.querySelector('button').disabled).toBe(true);
    act(() => root.unmount());
    for (const k of ['files.add', 'files.adding', 'files.hint', 'files.notAnalysed']) {
      expect(STRINGS.en[k]).toBeTruthy(); expect(STRINGS.ko[k]).toBeTruthy();
    }
  });
});
