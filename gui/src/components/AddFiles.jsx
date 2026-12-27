import { useRef } from 'react';
import { useT } from '../lib/i18n.js';

/** "Add file" button: hands the chosen files to onFiles. Nothing leaves this computer. */
export function AddFilesButton({ onFiles, busy, pickRef }) {
  const { t } = useT();
  const own = useRef(null);
  const input = pickRef || own;      // the start screen opens the same picker
  return (
    <>
      <button type="button" className="btn secondary add-files" disabled={busy} title={t('files.hint')}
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

/** Copy files into the case one after another: {jobs, failed}. A job analyses one of them; `failed`: [{file, reason}] of those
 *  that are not in the case. `words(e)` says why. */
export async function addAll(files, upload, words = (e) => e.message) {
  const jobs = [];
  const failed = [];
  for (const file of files) {
    try {
      jobs.push({ kind: 'runs', body: { input: (await upload(file)).input, level_max: 'passive' }, name: file.name });
    } catch (e) {
      failed.push({ file, reason: words(e) });
    }
  }
  return { jobs, failed };
}
