import { useMemo } from 'react';
import { useLoad } from '../lib/load.js';
import { duration, groupByDay, historyItems } from '../lib/history.js';
import { useT } from '../lib/i18n.js';
import { moduleTitle } from '../lib/modules.js';
import { errorCode, notesIncomplete, runName, signOf } from '../lib/run.js';
import { formatDay, formatTime, middle } from '../lib/safe.js';
import { typeLabel } from '../lib/visual.js';
import { ActorBadge, EmptyState, EntityIcon, LevelBadge, LoadError, StateIcon } from './common.jsx';
import { Notes, RawNote } from './RunResults.jsx';

const MODULE_STATE = { finish: 'ok', error: 'attention', skip: 'skip' };
/** `before`: the run came with an imported case; what it says about a signature is not repeated as ours. */
const stateOf = (m, before, name) => (m.state === 'finish' && notesIncomplete(m.notes, m.outcome, name) ? 'attention' : m.state === 'finish' && signOf(m.notes) ? (before ? 'info' : signOf(m.notes)) : m.state === 'finish' && m.outcome === 'nothing' ? 'skip' : MODULE_STATE[m.state] || 'unknown');

function RunRow({ it, modules, utc, before }) {
  const { t, lang } = useT();
  const { run } = it;
  const name = /^file:/.test(run.entity_id || '') ? run.entity_id : '';
  const st = run.stats || {};
  const live = run.status === 'running';
  const w = run.watch;                // a repeated check: what counts is what is different
  const missed = w ? w.missed : st.errors;
  const odd = ['nothing_to_run', 'interrupted', 'cancelled', 'error'].includes(run.status);
  const bits = [live ? t('log.running') : duration(run, t),
    odd ? t(`log.status.${run.status}`) : '',
    w && !odd && !live ? (w.changes ? t('log.changes', { n: w.changes }) : t(w.first ? 'log.first' : w.waiting ? 'log.waiting' : 'log.noChange')) : '',
    st.entities && !odd && !w ? t('log.found', { n: st.entities }) : '',
    missed ? t('log.failed', { n: missed }) : ''].filter(Boolean);
  return (
    <li className="run-row">
      <details>
        <summary>
          <span className="muted small nowrap">{formatTime(it.ts, utc)}</span>
          <StateIcon state={live ? 'unknown' : odd || missed || it.modules.some((m) => stateOf(m, before, name) === 'attention') ? 'attention' : 'ok'} />
          <span className="run-input">{!run.input && !run.entity_id ? <em className="muted">{t('log.removed')}</em> : w ? t('log.again', { item: middle(String(run.entity_id || run.input).split(':').slice(1).join(':'), 60) }) : middle(runName(run), 70)}</span>
          <span className="muted small">{bits.join(' · ')}</span>
          {run.level_max !== 'passive' && <LevelBadge level={run.level_max} />}
          {(before || !['gui', 'cli'].includes(run.actor)) && <ActorBadge actor={run.actor} before={before} />}
        </summary>
        <ul className="plain run-modules">
          {it.modules.length === 0 && <li className="muted small">{t('log.noChecks')}</li>}
          {it.modules.map((m) => (
            <li key={m.module} className="small">
              <StateIcon state={stateOf(m, before, name)} /> {moduleTitle(m.module, lang, modules)}
              {(m.state === 'error' || (m.state === 'skip' && m.code)) && <span className="warn-text"> · {t(`err.code.${errorCode(m.code)}`)}</span>}
              {m.state === 'finish' && ['nothing', 'not_checked'].includes(m.outcome) && <span className={m.outcome === 'nothing' ? 'muted' : 'warn-text'}> · {t(`result.${m.outcome}`)}</span>}
              {m.state === 'finish' && <Notes notes={m.notes} sender={before} />}
              <RawNote text={m.message} />
            </li>
          ))}
        </ul>
      </details>
    </li>
  );
}

/** One row per run, newest first, grouped by day; notes of the analyst in between. */
export function RunHistory({ caseName, version, modules, utc, imported, notes = false }) {
  const { t } = useT();
  const old = (it) => !!imported && it.ts < imported.at;
  const base = `/api/cases/${encodeURIComponent(caseName)}`;
  const runs = useLoad(`${base}/runs`, [version]);
  const tl = useLoad(`${base}/timeline`, [version]);
  const days = useMemo(() => groupByDay(
    historyItems(runs.data?.history, tl.data).filter((x) => notes || x.kind === 'run'), (ts) => formatDay(ts, utc)),
  [runs.data, tl.data, notes, utc]);
  const error = runs.error || tl.error;
  if (error) return <LoadError text={t('log.loadFailed')} why={error} retry={() => { runs.retry(); tl.retry(); }} />;
  if (!runs.data || !tl.data) return <div className="skeleton block" />;
  if (!days.length) return <EmptyState title={t('log.empty')} />;
  return days.map((d) => (
    <section key={d.day} aria-label={d.day}>
      <h3 className="day">{d.day}</h3>
      <ol className="run-list">
        {d.items.map((it, i) => (it.kind === 'run'
          ? <RunRow key={it.run.id} it={it} modules={modules} utc={utc} before={old(it)} />
          : <li key={`n${it.ts}-${i}`} className="note-row"><span className="muted small nowrap">{formatTime(it.ts, utc)}</span>
            <span aria-hidden="true">✎</span><span>{t('tl.note', { item: middle(String(it.entity_id).split(':').slice(1).join(':'), 50) })}</span>
            {(old(it) || !['gui', 'cli'].includes(it.actor)) && <ActorBadge actor={it.actor} before={old(it)} />}</li>))}
      </ol>
    </section>
  ));
}

/** Raw messages of the followed run; the only place with technical text. */
function LiveMessages({ results, onSelect, modules }) {
  const { t, lang } = useT();
  return (
    <ul className="results">
      {results.map((r) => (
        <li key={r.key} className={`result-row ${r.fresh ? 'fresh' : ''}`}>
          <span className="muted small result-module">{moduleTitle(r.module, lang, modules)}</span>
          {r.kind === 'entity' && (
            <button type="button" className="link-btn" onClick={() => onSelect(r.data.id)}>
              <EntityIcon type={r.data.type} size={14} /> <span className="sr-only">{typeLabel(r.data.type, lang)}</span>
              <span className="mono">{middle(r.data.value, 60)}</span></button>
          )}
          {r.kind === 'module_error' && <span>⚠ {t(`err.code.${errorCode(r.data.code)}`)} <RawNote text={r.data.message} /></span>}
          {r.kind === 'module_finished' && <span className="muted">{notesIncomplete(r.data.notes, r.data.outcome) ? `! ${t('result.not_checked')}` : `✓ ${t('ai.done')}`}</span>}
          {r.kind === 'log' && <span className="muted">{t(r.data.skipped ? `err.code.${errorCode(r.data.code)}` : r.data.level === 'info' ? 'log.info' : 'log.warning')} <Notes notes={[r.data]} /></span>}
          {r.fresh && <span className="new-badge">{t('log.new')}</span>}
        </li>
      ))}
    </ul>
  );
}

export function RunLogView({ results, onSelect, ...history }) {
  const { t } = useT();
  return (
    <div className="view-pad">
      <RunHistory {...history} />
      {results.length > 0 && <details className="live-log"><summary>{t('log.live')} ({results.length})</summary>
        <LiveMessages results={results} onSelect={onSelect} modules={history.modules} /></details>}
    </div>
  );
}
