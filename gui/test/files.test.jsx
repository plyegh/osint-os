// "Add file": raw upload with the CSRF header, one run after another, honest about failures.
import { act } from 'react';
import { createRoot } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { addAll, AddFilesButton } from '../src/components/AddFiles.jsx';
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

describe('addAll', () => {
  it('makes a job of every file and keeps the ones that failed, with the file, to try again', async () => {
    const { jobs, failed } = await addAll([file('a'), file('bad'), file('b')],
      async (f) => { if (f.name === 'bad') throw new Error('too large'); return { input: `/c/${f.name}` }; });
    expect(jobs.map((j) => [j.name, j.body.input])).toEqual([['a', '/c/a'], ['b', '/c/b']]);
    expect(failed.map((f) => [f.file.name, f.reason])).toEqual([['bad', 'too large']]);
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
