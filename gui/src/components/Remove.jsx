import { useRef, useState } from 'react';
import { api, path } from '../lib/api.js';
import { problem } from '../lib/errors.js';
import { useT } from '../lib/i18n.js';
import { useLoad } from '../lib/load.js';
import { hasInvisible, middle, visible } from '../lib/safe.js';
import { caseTitle } from './Cases.jsx';
import { CommandLine, Dialog } from './common.jsx';

function Failed({ text }) {
  return text ? <p className="inline-error" role="alert">{text}</p> : null;
}

/** Take an item out of the case (contract A3): what goes with it, and what stays, is said before. */
export function RemoveItemDialog({ caseName, entityId, node, watched, onClose, onDone }) {
  const { t } = useT();
  const { data } = useLoad(path.entity(caseName, entityId), []);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const cancel = useRef(null);
  const count = (v) => (Array.isArray(v) ? v.length : 0);
  const remove = async () => {
    if (busy) return;
    setBusy(true);
    setErr('');
    try { onDone(await api.del(path.entity(caseName, entityId))); } catch (e) {
      if (e.status === 404) { onDone(null); return; }
      setErr(`${t('remove.failed')} ${problem(e, t)}`);
      setBusy(false);
    }
  };
  return (
    <Dialog title={t('remove.title')} onClose={onClose} initialFocus={cancel}
      footer={<>
        <button ref={cancel} type="button" className="btn secondary" onClick={onClose}>{t('common.cancel')}</button>
        <button type="button" className="btn danger" aria-disabled={busy} onClick={remove}>{t(busy ? 'remove.busy' : 'remove.do')}</button></>}>
      <p className="mono wrap">{middle(node?.value ?? entityId.split(':').slice(1).join(':'), 160)}</p>
      <p>{t('remove.goes')}</p>
      <ul>
        {/* always there: the buttons below must not move under the pointer when the numbers arrive */}
        <li>{t('remove.relations', { n: data ? count(data.relations) : '…' })}</li>
        <li>{t('remove.notes', { n: data ? count(data.notes) : '…' })}</li>
        <li>{t('remove.evidence')}</li>
        {watched && <li>{t('remove.watch')}</li>}
      </ul>
      <p className="muted small">{t('remove.stays')}</p>
      <Failed text={err} />
    </Dialog>
  );
}

/** What has to be typed: the title, or the folder name when the title cannot be typed off the screen. */
export function wordToType(c) {
  const title = (c.title || '').trim();
  return title && title.length <= 40 && !hasInvisible(title) ? title : c.name;
}
const same = (a, b) => a.trim().normalize('NFC') === b.normalize('NFC');

/** Claude Code and Codex keep their conversations in the home of osint-ai, those of all cases together. Sign-in and settings stay. */
export const FORGET_CONVERSATIONS = 'sudo find /var/lib/osint-ai/.claude /var/lib/osint-ai/.codex -mindepth 1 -maxdepth 1 ! -name .credentials.json ! -name settings.json ! -name auth.json ! -name config.toml -exec rm -rf {} +';

/** Delete a case (contract A3): its name is typed, so that it cannot happen by a slip. */
export function DeleteCaseDialog({ c, label, onClose, onDone }) {
  const { t } = useT();
  const [typed, setTyped] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const word = wordToType(c);
  const ok = same(typed, word);
  const remove = async (e) => {
    e.preventDefault();
    if (!ok || busy) return;
    setBusy(true);
    setErr('');
    try {
      await api.del(path.case(c.name), { confirm: c.name });
      onDone();
    } catch (x) {
      if (x.status === 404) { onDone(); return; }
      setErr(`${t('delCase.failed')} ${problem(x, t)}`);
      setBusy(false);
    }
  };
  return (
    <Dialog title={t('delCase.title')} onClose={onClose}
      footer={<>
        <button type="button" className="btn secondary" onClick={onClose}>{t('common.cancel')}</button>
        <button type="submit" form="delete-case" className="btn danger" disabled={!ok} aria-disabled={busy}>{t(busy ? 'delCase.busy' : 'delCase.do')}</button></>}>
      <p><strong className="wrap">{middle(label || caseTitle(c), 160)}</strong>{c.entities > 0 && <span className="muted"> · {t('cases.entities', { n: c.entities })}</span>}</p>
      <p>{t('delCase.what')}</p>
      <p className="warn-text">{t('delCase.notErase')}</p>
      <details className="small"><summary>{t('delCase.ai')}</summary><p>{t('delCase.aiHow')}</p><CommandLine command={FORGET_CONVERSATIONS} /></details>
      <form id="delete-case" className="form" onSubmit={remove}>
        <label htmlFor="delete-word">{t('delCase.type')} <strong className="mono wrap">{visible(word)}</strong></label>
        <input id="delete-word" className="input" value={typed} data-autofocus autoComplete="off" spellCheck={false} maxLength={200} onChange={(e) => setTyped(e.target.value)} />
      </form>
      <Failed text={err} />
    </Dialog>
  );
}
