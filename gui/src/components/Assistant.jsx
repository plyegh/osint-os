import { useEffect, useState } from 'react';
import { api, path } from '../lib/api.js';
import { problem } from '../lib/errors.js';
import { useT } from '../lib/i18n.js';
import { visible } from '../lib/safe.js';
import { CommandLine, Dialog, Switch } from './common.jsx';
import { Questions } from './Questions.jsx';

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

/** `hasPictures`: only then the question about pictures is worth reading. `offer`: show the prepared questions here, not in the chat. */
export function AssistantCard({ nodes, chosen, offer = false, caseInfo, hasPictures, netMode, pane, paneTitle, onCaseSaved, onOpened, onCases }) {
  const { t } = useT();
  const [asking, setAsking] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [images, setImages] = useState(false);
  const [askKind, setAskKind] = useState('');
  if (!caseInfo) {
    return (
      <section className="card assistant-card" aria-label={t('asst.title')}>
        <p>{t('asst.noCase')}</p>
        {netMode === 'tor-strict' && <p className="banner warn small">{t('asst.strict')}</p>}
        <div className="row"><button type="button" className="btn primary small" onClick={onCases}>{t('asst.toCases')}</button></div>
      </section>
    );
  }
  const [, name, company] = PROGRAMS.find(([id]) => id === asking) || [];
  const strict = netMode === 'tor-strict';
  const here = pane.open && pane.case === caseInfo.name;

  const open = (id) => {
    setAsking('');
    setError('');
    shell().postMessage({ open: id, case: caseInfo.name });
    onOpened();
  };
  const pictures = hasPictures ? { ai_images: images } : {};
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
          <strong>{t('asst.ask', { name })}</strong>
          <ul className="assistant-points">
            <li>{t('asst.sends', { name, company })}</li>
            <li>{t('asst.web')}</li>
            <li>{t('asst.kept')}</li>
            {netMode === 'tor' && <li>{t('asst.tor')}</li>}
          </ul>
          <details className="small"><summary>{t('asst.more')}</summary><p>{t('case.webHint')}</p></details>
          {hasPictures && <>
            <label className="check"><input type="checkbox" checked={images} disabled={busy} aria-describedby="asst-images-hint" onChange={(e) => setImages(e.target.checked)} /> {t('case.images')}</label>
            <p id="asst-images-hint" className="muted small">{t('case.imagesHint')}</p>
          </>}
          <div className="row">
            <button type="button" className="btn primary small" disabled={busy}
              onClick={() => change({ allow_external_llm: true, ai_web: true, ...pictures }, () => open(asking))}>{t('asst.allow')}</button>
            <button type="button" className="btn secondary small" disabled={busy}
              onClick={() => change({ allow_external_llm: true, ai_web: false, ...pictures }, () => open(asking))}>{t('asst.allowNoWeb')}</button>
            <button type="button" className="btn ghost small" disabled={busy} onClick={() => setAsking('')}>{t('common.cancel')}</button>
          </div>
        </div>
      ) : (
        <>
          <div className="row">
            {PROGRAMS.map(([id, label]) => (
              <button key={id} type="button" className="btn secondary small" aria-pressed={!!here && pane.open === id}
                onClick={() => (caseInfo.allow_external_llm ? open(id) : (setImages(false), setAsking(id)))}>{t('asst.open', { name: label })}</button>
            ))}
            {pane.open && <button type="button" className="btn ghost small" onClick={() => shell().postMessage({ close: true })}>{t('asst.close')}</button>}
          </div>
          {pane.open && !here && <p className="warn-text small">{t('asst.other', { title: visible(paneTitle) })}</p>}
          {caseInfo.allow_external_llm && <Switch checked={!!caseInfo.ai_web} disabled={busy} onChange={(v) => (v ? setAskKind('ai_web') : change({ ai_web: false }))} label={t('case.web')} />}
          {caseInfo.allow_external_llm && (hasPictures || caseInfo.ai_images) && <Switch checked={!!caseInfo.ai_images} disabled={busy}
            onChange={(v) => (v ? setAskKind('ai_images') : change({ ai_images: false }))} label={t('case.images')} />}
          {netMode === 'tor' && <p className="muted small">{t('asst.tor')}</p>}
        </>
      )}
      {offer && !strict && !asking && caseInfo.allow_external_llm && <Questions nodes={nodes} chosen={chosen} />}
      {error && <p className="inline-error small" role="alert">{visible(error)}</p>}
      {askKind && <ConsentDialog kind={askKind} caseInfo={caseInfo} onCaseSaved={onCaseSaved} onClose={() => setAskKind('')} onAllowed={() => setAskKind('')} />}
    </section>
  );
}

/** Beside the program there is no room for the panel with the prepared questions: where they are. */
export function QuestionsHint({ onShow }) {
  const { t } = useT();
  const [hidden, setHidden] = useState(false);
  if (hidden) return null;
  return (
    <div className="banner run-notice info small">
      <span>{t('asst.questions')}</span>
      <span className="spacer" />
      <button type="button" className="btn secondary small" onClick={onShow}>{t('asst.showQuestions')}</button>
      <button type="button" className="btn ghost icon-btn" aria-label={t('common.close')} onClick={() => setHidden(true)}>×</button>
    </div>
  );
}

/** What the investigator can allow for the whole case, with the words of the question. */
const CONSENTS = {
  ai_web: { label: 'case.web', ask: 'case.webAsk', hint: 'case.webHint', allow: 'case.webAllow', on: 'case.webOn', refused: 'case.webRefused' },
  ai_images: { label: 'case.images', ask: 'case.imagesAsk', hint: 'case.imagesHint', allow: 'case.imagesAllow', on: 'case.imagesOn', refused: 'case.imagesRefused' },
};
export const CONSENT_KEYS = Object.keys(CONSENTS);

/** Turns one of them on; `error` is what went wrong. */
function useAllow(kind, caseInfo, onCaseSaved) {
  const { t } = useT();
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const allow = async () => {
    setBusy(true);
    setError('');
    try {
      onCaseSaved(await api.patch(path.case(caseInfo.name), { [kind]: true }));
      return true;
    } catch (e) {
      setError(problem(e, t));
      return false;
    } finally {
      setBusy(false);
    }
  };
  return { allow, busy, error: error && <p className="inline-error small" role="alert">{visible(error)}</p> };
}

/** In the chat, where the AI wanted something that the case does not allow yet. */
export function AiConsent({ kind, caseInfo, onCaseSaved }) {
  const { t } = useT();
  const { allow, busy, error } = useAllow(kind, caseInfo, onCaseSaved);
  const words = CONSENTS[kind];
  if (!caseInfo) return null;
  if (caseInfo[kind]) return <p className="ok-text small">{t(words.on)}</p>;
  return (
    <div className="card">
      <p>{t(words.ask)}</p>
      <p className="muted small">{t(words.hint)}</p>
      <button type="button" className="btn primary small" disabled={busy} onClick={allow}>{t(words.allow)}</button>
      {error}
    </div>
  );
}
export const WebConsent = (props) => <AiConsent kind="ai_web" {...props} />;

function ConsentDialog({ kind, caseInfo, onCaseSaved, onClose, onAllowed }) {
  const { t } = useT();
  const { allow, busy, error } = useAllow(kind, caseInfo, onCaseSaved);
  const words = CONSENTS[kind];
  return (
    <Dialog title={t(words.label)} onClose={onClose}
      footer={<>
        <button type="button" className="btn secondary" data-autofocus onClick={onClose}>{t('common.cancel')}</button>
        <button type="button" className="btn primary" disabled={busy} onClick={async () => { if (await allow()) onAllowed(); }}>{t(words.allow)}</button>
      </>}>
      <p>{t(words.ask)}</p>
      <p>{t(words.hint)}</p>
      {error}
    </Dialog>
  );
}

const closed = new Set();        // `case/kind` that the investigator does not want to be told of again in this window

/** The program beside the page (or in a terminal) was refused something: it says so there, but the switch is here.
 *  `refused`: what the log of the case says, read together with the notes of the AI. */
export function AiRefused({ refused, caseInfo, onCaseSaved }) {
  const { t } = useT();
  const [asking, setAsking] = useState('');
  const [allowed, setAllowed] = useState([]);
  const [, again] = useState(0);
  if (!caseInfo) return null;
  const id = (kind) => `${caseInfo.name}/${kind}`;
  const shown = CONSENT_KEYS.filter((k) => (allowed.includes(k) && caseInfo[k]) || (refused.includes(k) && !caseInfo[k] && !closed.has(id(k))));
  const close = (kind) => {
    if (caseInfo[kind]) setAllowed((xs) => xs.filter((x) => x !== kind));
    else closed.add(id(kind));
    again((n) => n + 1);
  };
  return <>
    {shown.map((kind) => (
      <div key={kind} className={`banner run-notice ${caseInfo[kind] ? 'ok' : 'info'}`} role="status">
        <span>{t(CONSENTS[kind][caseInfo[kind] ? 'on' : 'refused'])}</span>
        <span className="spacer" />
        {!caseInfo[kind] && <button type="button" className="btn secondary small" onClick={() => setAsking(kind)}>{t(CONSENTS[kind].allow)}…</button>}
        <button type="button" className="btn ghost icon-btn" aria-label={t('common.close')} onClick={() => close(kind)}>×</button>
      </div>
    ))}
    {asking && <ConsentDialog kind={asking} caseInfo={caseInfo} onCaseSaved={onCaseSaved} onClose={() => setAsking('')}
      onAllowed={() => { setAllowed((xs) => [...xs, asking]); setAsking(''); }} />}
  </>;
}
