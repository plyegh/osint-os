import { useEffect, useState } from 'react';
import { api, path } from '../lib/api.js';
import { useT } from '../lib/i18n.js';
import { formatTs, hasInvisible, idnInfo, jsonText, visible } from '../lib/safe.js';
import { MONO_TYPES, typeLabel } from '../lib/visual.js';
import { CopyButton, EntityChip, EntityIcon, HashText, TrustBadge } from './common.jsx';

const isUrlish = (v) => /^https?:\/\//i.test(String(v));

function AttrValue({ value, onOpenExternal }) {
  if (value !== null && typeof value === 'object') return <pre className="mono attr-json">{jsonText(value, 2000)}</pre>;
  const s = String(value);
  return (
    <span className="mono wrap">
      {visible(s)}
      {isUrlish(s) && <button type="button" className="btn ghost small" onClick={() => onOpenExternal(s)}>Open…</button>}
    </span>
  );
}

export function Inspector({ caseName, entityId, version, onSelect, onPivot, onOpenExternal, onShowEvidence, utc }) {
  const { t, lang } = useT();
  const [ent, setEnt] = useState(null);
  const [state, setState] = useState('empty');
  const [note, setNote] = useState('');
  const [reload, setReload] = useState(0);

  useEffect(() => {
    if (!caseName || !entityId) { setState('empty'); setEnt(null); return undefined; }
    const ctl = new AbortController();
    setState('loading');
    api.get(path.entity(caseName, entityId), { signal: ctl.signal })
      .then((d) => { setEnt(d); setState('ok'); })
      .catch((e) => { if (e.name !== 'AbortError') setState(e.status === 404 ? 'notfound' : 'error'); });
    return () => ctl.abort();
  }, [caseName, entityId, version, reload]);

  if (state === 'empty') return <p className="muted pad">{t('insp.empty')}</p>;
  if (state === 'loading' && !ent) return <div className="pad"><div className="skeleton line" /><div className="skeleton line" /></div>;
  if (state === 'notfound') return <p className="muted pad">{t('insp.notFound')}</p>;
  if (state === 'error' || !ent) return <p className="inline-error pad">{t('insp.notFound')}</p>;

  const idn = ent.type === 'domain' || ent.type === 'email' ? idnInfo(ent.type === 'email' ? ent.value.split('@').pop() : ent.value) : null;
  const relGroups = {};
  for (const r of ent.relations || []) (relGroups[r.kind] ||= []).push(r);
  const addNote = async (e) => {
    e.preventDefault();
    if (!note.trim()) return;
    await api.post(path.note(caseName, ent.id), { text: note });
    setNote('');
    setReload((x) => x + 1);
  };

  return (
    <div className="inspector">
      <div className="insp-head">
        <EntityIcon type={ent.type} size={20} />
        <span className="insp-type">{typeLabel(ent.type, lang)}</span>
        <TrustBadge trust={ent.trust} />
      </div>
      <div className="insp-value">
        <span className={MONO_TYPES.has(ent.type) ? 'mono wrap' : 'wrap'}>{visible(ent.value)}</span>
        <CopyButton value={ent.value} />
      </div>
      {idn && idn.isIdn && <p className="muted small mono">{t('insp.idn', { ascii: idn.ascii })}</p>}
      {idn && idn.mixedScript && <p className="warn-chip">{t('insp.mixed')}</p>}
      {hasInvisible(ent.value) && <p className="warn-chip">{t('insp.invisible')}</p>}
      {isUrlish(ent.value) && <button type="button" className="btn secondary small" onClick={() => onOpenExternal(ent.value)}>{t('common.open')}</button>}
      <button type="button" className="btn primary insp-pivot" onClick={() => onPivot(ent.id)} aria-keyshortcuts="P">{t('insp.pivot')}</button>

      <h3>{t('insp.attrs')}</h3>
      {Object.keys(ent.attrs || {}).length === 0 ? <p className="muted">{t('common.none')}</p> : (
        <table className="attrs"><tbody>
          {Object.entries(ent.attrs).filter(([k]) => k !== 'evidence').map(([k, v]) => (
            <tr key={k}><th scope="row" className="muted">{visible(k)}</th><td><AttrValue value={v} onOpenExternal={onOpenExternal} /></td></tr>
          ))}
        </tbody></table>
      )}

      <h3>{t('insp.sources')}</h3>
      <p className="mono small">{(ent.sources || []).map(visible).join(', ') || '—'}</p>
      <p className="muted small">{t('insp.firstSeen')}: {formatTs(ent.first_seen, utc)} · {t('insp.lastSeen')}: {formatTs(ent.last_seen, utc)}</p>

      <h3>{t('insp.evidence')} ({(ent.evidence || []).length})</h3>
      <ul className="plain">
        {(ent.evidence || []).map((ev) => (
          <li key={ev.sha256}>
            <button type="button" className="link-btn" onClick={() => onShowEvidence(ev.sha256)}>
              <span className="mono">{ev.sha256.slice(0, 12)}…{ev.sha256.slice(-4)}</span></button>
            <span className="muted small"> · {visible(ev.module)}</span>
            <HashText sha={ev.sha256} />
          </li>
        ))}
      </ul>

      <h3>{t('insp.relations')}</h3>
      {Object.keys(relGroups).length === 0 && <p className="muted">{t('common.none')}</p>}
      {Object.entries(relGroups).map(([kind, rels]) => (
        <details key={kind} open>
          <summary>{kind.replace(/_/g, ' ')} ({rels.length})</summary>
          <ul className="plain">
            {rels.map((r) => {
              const other = r.src === ent.id ? r.dst : r.src;
              const [ty, ...rest] = other.split(':');
              return <li key={r.id}>{r.src === ent.id ? '→ ' : '← '}<EntityChip type={ty} value={rest.join(':')} onClick={() => onSelect(other)} /></li>;
            })}
          </ul>
        </details>
      ))}

      <h3>{t('insp.notes')}</h3>
      <ul className="plain">
        {(ent.notes || []).map((n) => (
          <li key={n.id || n.ts} className="note"><span className="muted small">{formatTs(n.ts, utc)} · {visible(n.actor)}</span>
            <p className="wrap">{visible(n.text)}</p></li>
        ))}
      </ul>
      <form onSubmit={addNote} className="note-form">
        <label className="sr-only" htmlFor="note-text">{t('insp.addNote')}</label>
        <textarea id="note-text" className="input" rows={2} maxLength={20000} value={note}
          placeholder={t('insp.notePlaceholder')} onChange={(e) => setNote(e.target.value)} />
        <button type="submit" className="btn secondary small" disabled={!note.trim()}>{t('insp.addNote')}</button>
      </form>
    </div>
  );
}
