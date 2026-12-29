// The summary of an AI (gateway tool `write_summary`). The backend has taken the text apart (core/ai_summary.py); the pieces are UNTRUSTED text:
// they are shown as text, and an address as a button that asks before it opens.
import { useRef, useState } from 'react';
import { aiProgram, cameWithFile } from '../lib/ainotes.js';
import { api, path } from '../lib/api.js';
import { problem } from '../lib/errors.js';
import { useT } from '../lib/i18n.js';
import { useLoad } from '../lib/load.js';
import { externalUrl, formatTs, visible } from '../lib/safe.js';
import { Dialog, LoadError } from './common.jsx';

const Address = ({ url, onOpen }) => (externalUrl(url).ok
  ? <button type="button" className="link-btn underlined small wrap note-source" onClick={() => onOpen(url)}>{visible(url)}…</button>
  : <span className="mono">{visible(url)}</span>);

const Spans = ({ parts, onOpen }) => parts.map((p, i) => (p.url ? <Address key={i} url={p.url} onOpen={onOpen} />
  : p.bold ? <strong key={i}>{visible(p.bold)}</strong> : visible(p.text)));

function Block({ b, onOpen }) {
  const line = (parts) => <Spans parts={parts} onOpen={onOpen} />;
  if (b.kind === 'heading') return b.level < 3 ? <h3>{line(b.spans)}</h3> : <h4>{line(b.spans)}</h4>;
  if (b.kind === 'text') return <p>{b.lines.map((l, i) => <span key={i}>{i > 0 && <br />}{line(l)}</span>)}</p>;
  if (b.kind === 'list') {
    const items = b.items.map((x, i) => <li key={i}>{line(x)}</li>);
    return b.ordered ? <ol className={`d${b.depth}`} start={b.start}>{items}</ol> : <ul className={`d${b.depth}`}>{items}</ul>;
  }
  if (b.kind !== 'table') return null;
  return (
    <div className="ai-table"><table>
      <thead><tr>{b.head.map((c, i) => <th key={i}>{line(c)}</th>)}</tr></thead>
      <tbody>{b.rows.map((r, i) => <tr key={i}>{r.map((c, j) => <td key={j}>{line(c)}</td>)}</tr>)}</tbody>
    </table></div>
  );
}

function Text({ s, onOpen }) {
  const { t } = useT();
  return (
    <div className="ai-text">
      {s.blocks.map((b, i) => <Block key={i} b={b} onOpen={onOpen} />)}
      {s.sources.length > 0 && <><p className="muted small">{t('aisum.sources')}</p>
        <ul>{s.sources.map((u) => <li key={u}><Address url={u} onOpen={onOpen} /></li>)}</ul></>}
    </div>
  );
}

function RemoveDialog({ caseName, onClose, onDone }) {
  const { t } = useT();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const cancel = useRef(null);
  const remove = async () => {
    if (busy) return;
    setBusy(true);
    setErr('');
    try { await api.del(path.aiSummary(caseName)); onDone(); } catch (e) {
      setErr(`${t('aisum.removeFailed')} ${problem(e, t)}`);
      setBusy(false);
    }
  };
  return (
    <Dialog title={t('aisum.remove')} onClose={onClose} initialFocus={cancel}
      footer={<>
        <button ref={cancel} type="button" className="btn secondary" onClick={onClose}>{t('common.cancel')}</button>
        <button type="button" className="btn danger" aria-disabled={busy} onClick={remove}>{t(busy ? 'remove.busy' : 'remove.do')}</button></>}>
      <p>{t('aisum.removeText')}</p>
      {err && <p className="inline-error" role="alert">{err}</p>}
    </Dialog>
  );
}

/** The ones that it has replaced: their texts are asked for when the list is opened, and each is drawn when it is opened itself. */
function Earlier({ caseName, at, list, whose, onOpen }) {
  const { t } = useT();
  const [open, setOpen] = useState(false);
  const [read, setRead] = useState({});
  const { data, error, retry } = useLoad(open ? path.aiSummaryEarlier(caseName) : null, [at]);
  const toggled = (ts) => (e) => { const now = e.currentTarget.open; setRead((r) => ({ ...r, [ts]: now })); };
  return (
    <details className="ai-group" onToggle={(e) => { if (e.target === e.currentTarget) setOpen(e.currentTarget.open); }}>
      <summary>{t('aisum.earlier', { n: list.length })}</summary>
      {open && error && <LoadError text={t('aisum.failed')} why={error} retry={retry} />}
      {open && data?.earlier.map((s) => (
        <details key={s.ts} onToggle={toggled(s.ts)}><summary>{whose(s)}</summary>{read[s.ts] && <Text s={s} onOpen={onOpen} />}</details>
      ))}
    </details>
  );
}

/** Nothing at all while there is none. `at`: its time, 0 without one (useAiNotes); another time means another text. */
export function AiSummary({ caseName, at, onOpen, onRemoved, tz }) {
  const { t } = useT();
  const { data, error, retry } = useLoad(at ? path.aiSummary(caseName) : null, [at]);
  const [asking, setAsking] = useState(false);
  if (!at) return null;
  if (error) return <LoadError text={t('aisum.failed')} why={error} retry={retry} />;
  if (!data?.summary) return null;
  const whose = (s) => [aiProgram(s.actor), cameWithFile(s.actor) && t('imported.before'), formatTs(s.ts, tz)].filter(Boolean).join(' · ');
  return (
    <section className="run-results ai-notes" aria-labelledby="ai-summary-h">
      <div className="run-results-head"><h2 id="ai-summary-h">{t('aisum.title')}</h2><span className="actor-badge actor-ai">{t('ainote.by')}</span>
        <button type="button" className="btn ghost small" onClick={() => setAsking(true)}>{t('aisum.remove')}</button></div>
      <p className="muted small">{whose(data.summary)}</p>
      <p className="muted small">{t('aisum.hint')}</p>
      <Text s={data.summary} onOpen={onOpen} />
      {data.earlier.length > 0 && <Earlier caseName={caseName} at={at} list={data.earlier} whose={whose} onOpen={onOpen} />}
      {asking && <RemoveDialog caseName={caseName} onClose={() => setAsking(false)} onDone={() => { setAsking(false); onRemoved(); }} />}
    </section>
  );
}
