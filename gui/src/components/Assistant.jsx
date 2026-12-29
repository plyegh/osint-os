import { useEffect, useState } from 'react';
import { api } from '../lib/api.js';
import { problem } from '../lib/errors.js';
import { useT } from '../lib/i18n.js';
import { visible } from '../lib/safe.js';
import { CommandLine, Switch } from './common.jsx';

const PROGRAMS = [['claude', 'Claude Code', 'Anthropic'], ['codex', 'Codex', 'OpenAI']];

/** The window of Studio (shell.py) shows the program beside the page. All it can be told is which one and which case. */
const shell = () => globalThis.webkit?.messageHandlers?.assistant;

/** {open, case} of the pane; the window tells it. */
export function useAssistant() {
  const [now, setNow] = useState({ open: '', case: '' });
  useEffect(() => {
    const on = (e) => setNow({ open: String(e.detail?.open || ''), case: String(e.detail?.case || '') });
    window.addEventListener('osint-assistant', on);
    return () => window.removeEventListener('osint-assistant', on);
  }, []);
  return now;
}

export function AssistantCard({ caseInfo, netMode, pane, paneTitle, onCaseSaved, onOpened }) {
  const { t } = useT();
  const [asking, setAsking] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  if (!caseInfo) return null;
  const [, name, company] = PROGRAMS.find(([id]) => id === asking) || [];
  const strict = netMode === 'tor-strict';
  const here = pane.open && pane.case === caseInfo.name;

  const open = (id) => {
    setAsking('');
    setError('');
    shell().postMessage({ open: id, case: caseInfo.name });
    onOpened();
  };
  const change = async (body, then) => {
    setBusy(true);
    setError('');
    try {
      onCaseSaved(await api.patch(`/api/cases/${encodeURIComponent(caseInfo.name)}`, body));
      then?.();
    } catch (e) {
      setError(problem(e, t));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="card assistant-card" aria-label={t('asst.title')}>
      <strong>{t('asst.title')}</strong>
      <p className="muted small">{t('asst.hint')}</p>
      {strict ? <p className="banner warn small">{t('asst.strict')}</p> : !shell() ? (
        <><p className="small">{t('asst.terminal')}</p>
          {PROGRAMS.map(([id]) => <CommandLine key={id} command={`osint ai ${id} --case ${caseInfo.name}`} />)}</>
      ) : asking ? (
        <div className="assistant-ask" role="group" aria-label={t('asst.ask', { name })}>
          <p>{t('asst.sends', { name, company })}</p>
          <p>{t('asst.web')}</p>
          <p className="muted small">{t('case.webHint')}</p>
          <div className="row">
            <button type="button" className="btn primary small" disabled={busy}
              onClick={() => change({ allow_external_llm: true, ai_web: true }, () => open(asking))}>{t('asst.allow')}</button>
            <button type="button" className="btn secondary small" disabled={busy}
              onClick={() => change({ allow_external_llm: true, ai_web: false }, () => open(asking))}>{t('asst.allowNoWeb')}</button>
            <button type="button" className="btn ghost small" disabled={busy} onClick={() => setAsking('')}>{t('common.cancel')}</button>
          </div>
        </div>
      ) : (
        <>
          <div className="row">
            {PROGRAMS.map(([id, label]) => (
              <button key={id} type="button" className="btn secondary small" aria-pressed={!!here && pane.open === id}
                onClick={() => (caseInfo.allow_external_llm ? open(id) : setAsking(id))}>{t('asst.open', { name: label })}</button>
            ))}
            {pane.open && <button type="button" className="btn ghost small" onClick={() => shell().postMessage({ close: true })}>{t('asst.close')}</button>}
          </div>
          {pane.open && !here && <p className="warn-text small">{t('asst.other', { title: visible(paneTitle) })}</p>}
          {caseInfo.allow_external_llm && <Switch checked={!!caseInfo.ai_web} disabled={busy} onChange={(v) => change({ ai_web: v })} label={t('case.web')} />}
          {netMode === 'tor' && <p className="muted small">{t('asst.tor')}</p>}
        </>
      )}
      {error && <p className="inline-error small" role="alert">{visible(error)}</p>}
    </section>
  );
}

/** In the chat, where the AI wanted to open a page and the case does not allow it yet. */
export function WebConsent({ caseInfo, onCaseSaved }) {
  const { t } = useT();
  const [error, setError] = useState('');
  if (!caseInfo) return null;
  if (caseInfo.ai_web) return <p className="ok-text small">{t('case.webOn')}</p>;
  const allow = () => api.patch(`/api/cases/${encodeURIComponent(caseInfo.name)}`, { ai_web: true }).then(onCaseSaved, (e) => setError(problem(e, t)));
  return (
    <div className="card">
      <p>{t('case.webAsk')}</p>
      <p className="muted small">{t('case.webHint')}</p>
      <button type="button" className="btn primary small" onClick={allow}>{t('case.webAllow')}</button>
      {error && <p className="inline-error small" role="alert">{visible(error)}</p>}
    </div>
  );
}
