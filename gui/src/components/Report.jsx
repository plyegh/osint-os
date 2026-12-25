import { useEffect, useRef, useState } from 'react';
import { api, path } from '../lib/api.js';
import { noVerdict } from '../lib/findings.js';
import { useT } from '../lib/i18n.js';
import { useLoad } from '../lib/load.js';
import { APPENDIX, LIMITS, MASKS, reason, SECTIONS, textLength, toggled, tooLong, useDraft } from '../lib/report.js';
import { formatSize, formatTs, visible } from '../lib/safe.js';
import '../lib/strings-pages.js';
import { HashText, ImportedNote } from './common.jsx';
import { ExportSection } from './Export.jsx';

const FORMATS = ['html', 'md', 'json'];

/** Said at the field: a text that is too long is never cut off. */
function TooLong({ field, text }) {
  const { t } = useT();
  const n = textLength(text);
  return n > LIMITS[field] ? <p id={`rep-${field}-long`} className="inline-error small" role="alert">{t('rep.tooLong', { max: LIMITS[field], n })}</p> : null;
}

/** Contract G3: the investigator writes the conclusion and chooses what goes in; the draft saves itself. */
export function ReportsPage({ caseName, caseTitle = '', findings, onFindings, hasPlaces, utc, imported, onKept }) {
  const { t, lang } = useT();
  const { draft, state, why, change, flush, reload } = useDraft(caseName, onKept);
  const [fmt, setFmt] = useState('html');
  const [st, setSt] = useState({ state: 'idle' });
  const [n, setN] = useState(0);
  const done = useRef(null);
  const prev = useLoad(`${path.case(caseName)}/reports`, [n]);
  useEffect(() => { if (st.state === 'ok') done.current?.focus(); }, [st]);
  const set = (patch) => { change(patch); setSt((s) => (s.state === 'ok' ? { state: 'idle' } : s)); };     // the finished file no longer fits the form
  const long = tooLong(draft);
  const wrong = (field) => (long.includes(field) ? { 'aria-invalid': true } : {});
  const create = async () => {
    if (long.length) { document.getElementById(`rep-${long[0]}`)?.focus(); return; }
    setSt({ state: 'busy' });
    await flush();
    try {
      const r = await api.post(`${path.case(caseName)}/report?lang=${lang}`, { format: fmt, options: draft });
      setSt({ state: 'ok', r });
      setN((x) => x + 1);
    } catch (e) {
      setSt({ state: 'error', why: reason(e) });
    }
  };
  const count = (s) => (findings || []).filter((f) => f.status === s && !noVerdict(f)).length;
  const checks = (known, key, label) => known.map((id) => (
    <label key={id} className="check"><input type="checkbox" checked={draft[key].includes(id)} disabled={fmt === 'json' && key !== 'mask'}
      onChange={() => set({ [key]: toggled(known, draft[key], id) })} /> {label(id)}</label>
  ));
  return (
    <div className="page page-narrow">
      <div className="page-head"><h1>{t('rep.title')}</h1>
        <span className="small draft-state" role="status">
          {state === 'saving' && <span className="muted">{t('rep.draft.saving')}</span>}
          {state === 'saved' && <span className="ok-text">✓ {t('rep.draft.saved')}</span>}
          {state === 'unsaved' && <span className="inline-error">{t('rep.draft.failed')} {t(`rep.why.${why}`)} {why !== 'long' && <button type="button" className="btn secondary small" onClick={flush}>{t('common.retry')}</button>}</span>}
        </span></div>
      <ImportedNote imported={imported} utc={utc} />
      {state === 'unsaved' && <p className="muted small">{t('rep.draft.here')}</p>}
      <p className="muted">{t('rep.hint')}</p>
      {state === 'loading' && <div className="skeleton block" />}
      {state === 'failed' && <div className="error-state" role="alert"><p>{t('rep.draft.load')}</p>
        <button type="button" className="btn secondary" onClick={reload}>{t('common.retry')}</button></div>}
      {draft && (
        <div className="report">
          <div className="form report-write">
            <label htmlFor="rep-title">{t('rep.name')}</label>
            <input id="rep-title" className="input" value={draft.title} placeholder={caseTitle} {...wrong('title')} aria-describedby="rep-title-long" onChange={(e) => set({ title: e.target.value })} />
            <TooLong field="title" text={draft.title} />
            <label htmlFor="rep-author">{t('rep.author')}</label>
            <input id="rep-author" className="input" value={draft.author} placeholder={t('rep.authorHint')} {...wrong('author')} aria-describedby="rep-author-long" onChange={(e) => set({ author: e.target.value })} />
            <TooLong field="author" text={draft.author} />
            <label htmlFor="rep-summary">{t('rep.summary')}</label>
            <textarea id="rep-summary" className="input" rows={7} value={draft.summary} {...wrong('summary')} aria-describedby="rep-summary-hint rep-summary-long" onChange={(e) => set({ summary: e.target.value })} />
            <TooLong field="summary" text={draft.summary} />
            <p id="rep-summary-hint" className="muted small">{t('rep.summaryHint')}</p>
            {findings && <div className="report-basis"><strong>{t('rep.basis')}</strong>
              <span className="ok-text">{t('rep.basis.confirmed', { n: count('confirmed') })}</span>
              <span className="warn-text">{t('rep.basis.open', { n: count('open') })}</span>
              <span className="muted">{t('rep.basis.rejected', { n: count('rejected') })}</span>
              <button type="button" className="btn secondary small" onClick={onFindings}>{t('rep.basis.go')}</button></div>}
            <div className="report-create">
              <button type="button" className="btn primary" onClick={create} disabled={st.state === 'busy'}>{t(st.state === 'busy' ? 'rep.building' : 'rep.export')}</button>
              {state === 'unsaved' && <p className="inline-error small">{t('rep.draft.failed')} {t(`rep.why.${why}`)}</p>}
              {st.state === 'error' && <p className="inline-error" role="alert">{`${t('rep.failed')} ${t(`rep.why.${st.why}`)}`}</p>}
              {st.state === 'ok' && (
                <div className="banner ok report-done" ref={done} tabIndex={-1} role="status">
                  <div><strong>✓ {t('rep.done')}</strong>
                    <p>{t('rep.doneHint')}</p>
                    {st.r.masked?.length > 0 && <p>{t('rep.doneMasked')}</p>}
                    <details className="small"><summary>{t('rep.where')}</summary><p className="mono wrap">{visible(st.r.path)}</p>
                      {st.r.sha256 && <p>SHA-256 <HashText sha={st.r.sha256} /></p>}</details></div>
                  <a className="btn primary" href={st.r.url} download rel="noopener noreferrer">{t('ev.save')}</a>
                </div>
              )}
            </div>
          </div>
          <div className="report-options">
            <fieldset><legend>{t('rep.format')}</legend>
              {FORMATS.map((v) => <label key={v} className="radio"><input type="radio" name="fmt" value={v} checked={fmt === v} onChange={() => { setFmt(v); setSt({ state: 'idle' }); }} /> {t(`rep.format.${v}`)}</label>)}
              {fmt === 'json' && <p className="muted small">{t('rep.jsonAll')}</p>}</fieldset>
            <fieldset><legend>{t('rep.mask')}</legend>{checks(MASKS, 'mask', (id) => t(`rep.mask.${id}`))}
              <p className="muted small">{t('rep.mask.hint')}</p></fieldset>
            <fieldset><legend>{t('rep.sections')}</legend>{checks(SECTIONS, 'sections', (id) => t(`rep.sec.${id}`))}</fieldset>
            <fieldset><legend>{t('rep.appendix')}</legend>{checks(APPENDIX, 'appendix', (id) => t(`rep.app.${id}`))}</fieldset>
          </div>
        </div>
      )}
      {prev.data?.length > 0 && <details className="previous"><summary>{t('rep.previous')} ({prev.data.length})</summary><ul className="plain">
        {prev.data.slice().reverse().map((r) => (
          <li key={r.name} className="row"><span className="mono">{visible(r.name)}</span>
            <span className="muted small">{formatSize(r.size)} · {formatTs(r.mtime, utc)}</span>
            <a className="btn secondary small" href={`${path.case(caseName)}/reports/${encodeURIComponent(r.name)}`} download rel="noopener noreferrer">{t('ev.save')}</a></li>
        ))}
      </ul></details>}
      <ExportSection caseName={caseName} hasPlaces={hasPlaces} />
    </div>
  );
}
