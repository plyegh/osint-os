import { useRef } from 'react';
import { useT } from '../lib/i18n.js';

/** "Add file" button: hands the chosen files to onFiles. Nothing leaves this computer. */
export function AddFilesButton({ onFiles, busy, disabled, pickRef }) {
  const { t } = useT();
  const own = useRef(null);
  const input = pickRef || own;      // the start screen opens the same picker
  return (
    <>
      <button type="button" className="btn secondary add-files" disabled={busy || disabled} title={t('files.hint')}
        onClick={() => input.current?.click()}>
        {busy ? <span className="spinner" aria-hidden="true" /> : <span aria-hidden="true">＋</span>} {busy ? t('files.adding') : t('files.add')}
      </button>
      <input ref={input} type="file" multiple hidden tabIndex={-1} aria-hidden="true" data-testid="add-files"
        onChange={(e) => {
          const files = [...e.target.files];
          e.target.value = '';      // choosing the same file again must fire again
          if (files.length) onFiles(files);
        }} />
    </>
  );
}

/**
 * Copy files into the case and analyse them one after another.
 * upload(file) -> {input}; run(input, i, n) -> true when that run ended, false when it could not
 * be followed to its end; stopped() -> true when the investigator stopped the whole queue.
 * Returns the files that were not analysed, with the reason if known.
 */
export async function addAndRun(files, { upload, run, stopped = () => false }) {
  const added = [];
  const failed = [];
  for (const file of files) {
    try {
      added.push({ file, input: (await upload(file)).input });
    } catch (e) {
      failed.push({ name: file.name, reason: e.message });
    }
  }
  const n = added.length;
  while (added.length) {
    const next = added.shift();
    const ended = await run(next.input, n - added.length, n);
    if (!ended || (added.length && stopped())) {
      failed.push(...(ended ? added : [next, ...added]).map(({ file }) => ({ name: file.name, reason: '' })));
      break;
    }
  }
  return failed;
}
