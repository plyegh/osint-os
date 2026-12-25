import { useCallback, useEffect, useRef, useState } from 'react';
import { api } from '../lib/api.js';
import { useT } from '../lib/i18n.js';
import { formatTs, visible } from '../lib/safe.js';
import { applyChecked, checkEvent, groupSources, sourceState, sourceWhy, stoppedAt } from '../lib/sources.js';
import { StateIcon } from './common.jsx';
import { RawNote } from './RunResults.jsx';

const ICON = { works: 'ok', changed: 'attention', unreachable: 'attention', limited: 'attention', needs_key: 'info', skipped: 'skip', none: 'unknown' };

const sourceTitle = (s, lang) => visible((lang === 'ko' && s.title_ko) || s.title || s.name);

function SourceRow({ s, now, busy, onAgain, utc }) {
  const { t, lang } = useT();
  const state = sourceState(s);
  const title = sourceTitle(s, lang);
  const why = sourceWhy(s);
  const bad = ICON[state] === 'attention';
  return (
    <li className={`status-row source-row ${now ? 'now' : ''}`} data-source={s.name} data-state={state}>
      {now ? <span className="spinner" aria-hidden="true" /> : <StateIcon state={ICON[state]} />}
      <span>{title}</span>
      <span className="muted small">
        <span className={bad ? 'warn-text' : ''}>{now ? t('sc.asking') : t(`sc.state.${state}`)}</span>
        {!now && why && <> · {t(`sc.why.${why}`)}</>}
        {!now && ['works', 'changed'].includes(state) && s.ms > 0 && <> · {t('sc.seconds', { s: (s.ms / 1000).toFixed(1) })}</>}
        {!now && s.at > 0 && <span className="sr-only"> · {formatTs(s.at, utc)}</span>}
        {!now && bad && String(s.detail).includes('(') && <RawNote text={s.detail} />}
      </span>
      {bad && !now ? <button type="button" className="btn ghost small" disabled={busy} onClick={() => onAgain(s.name)}
        aria-label={t('sc.againFor', { name: title })}>{t('sc.again')}</button> : <span />}
    </li>
  );
}

/** Settings, Sources: does each outside source still answer (contract S1)? Only the button starts it. */
export function SourceCheck({ utc }) {
  const { t, lang } = useT();
  const [data, setData] = useState(null);
  const [run, setRun] = useState(null);             // {id, names, done, stopping}
  const [cut, setCut] = useState(null);             // {n, total, bad}: the last check was stopped
  const [error, setError] = useState('');
  const stream = useRef(null);
  const live = useRef(true);

  const load = useCallback(async () => {
    try {
      const d = await api.get('/api/sources');
      if (!live.current) return null;
      setData(d);
      return d;
    } catch {
      if (live.current) setError('sc.error.load');
      return null;
    }
  }, []);

  const follow = useCallback((id) => {
    stream.current?.close();
    let seen = { names: [], done: [] };
    let rows = { sources: [] };
    setCut(null);
    setRun({ id, names: [], done: [] });
    const es = new EventSource(`/api/sources/check/${encodeURIComponent(id)}/events`);
    stream.current = es;
    const end = () => { es.close(); if (!live.current || stream.current !== es) return; stream.current = null; setCut(stoppedAt(seen, rows.sources)); setRun(null); load(); };
    es.addEventListener('run', (m) => {
      const ev = checkEvent(m.data);
      if (!ev || !live.current) return;
      if (ev.kind === 'sources_started') { seen = { ...seen, names: ev.names }; setRun((r) => r && { ...r, names: ev.names }); }
      if (ev.kind === 'source_checked') {
        seen = { ...seen, done: [...seen.done, ev.row.name] };
        rows = applyChecked(rows, ev.row);
        setRun((r) => r && { ...r, done: r.done.includes(ev.row.name) ? r.done : [...r.done, ev.row.name] });
        setData((d) => applyChecked(d, ev.row));
      }
    });
    es.addEventListener('end', end);
    es.onerror = () => { if (es.readyState === EventSource.CLOSED) end(); };
  }, [load]);

  useEffect(() => {
    live.current = true;
    load().then((d) => { if (d?.running && live.current) follow(d.running); });         // started before this page was opened
    return () => { live.current = false; stream.current?.close(); stream.current = null; };
  }, [load, follow]);

  const start = async (names = null) => {
    setError('');
    setCut(null);
    setRun({ id: '', names: names || [], done: [] });
    try {
      const { id } = await api.post('/api/sources/check', names ? { names } : {});
      if (live.current) follow(id);
    } catch (e) {
      if (!live.current) return;
      setRun(null);
      setError(e.status === 409 ? 'sc.error.running' : 'sc.error.start');
      if (e.status === 409) { const d = await load(); if (d?.running && live.current) { setError(''); follow(d.running); } }
    }
  };
  const stop = async () => {
    setRun((r) => r && { ...r, stopping: true });
    try { await api.del('/api/sources/check'); } catch { setError('sc.error.stop'); setRun((r) => r && { ...r, stopping: false }); }
  };

  const now = run && !run.stopping ? run.names.find((n) => !run.done.includes(n)) : null;
  const waiting = !!run && (run.stopping || !run.id);        // not `disabled`: the keyboard would lose its place
  const groups = groupSources(data?.sources);
  const asking = now && data?.sources.find((s) => s.name === now);
  const total = run?.names.length || 0;
  const row = (s) => <SourceRow key={s.name} s={s} now={s.name === now} busy={!!run} onAgain={(n) => start([n])} utc={utc} />;
  return (
    <section className="source-check" aria-labelledby="sc-h">
      <h3 id="sc-h">{t('sc.title')}</h3>
      <p id="sc-what">{t('sc.what')}</p>
      <div className="row">
        <button type="button" className={`btn ${run ? 'secondary' : 'primary'}`} aria-describedby="sc-what" disabled={!data} aria-disabled={waiting || undefined}
          onClick={() => { if (!waiting) (run ? stop : start)(); }}>{t(run ? 'sc.stop' : 'sc.start')}</button>
        {run ? (
          <>
            <progress max={total || 1} value={run.done.length} aria-label={t('sc.title')} />
            <span className="muted" role="status">{t(run.stopping ? 'sc.stopping' : 'sc.progress', { done: run.done.length, total: total || '…' })}</span>
            {asking && <span className="muted small">{sourceTitle(asking, lang)}</span>}
          </>
        ) : data && <span className="muted" role="status">{data.checked_at ? t('sc.last', { time: formatTs(data.checked_at, utc) }) : t('sc.never')}</span>}
      </div>
      {error && <p className="inline-error" role="alert">{t(error)}</p>}
      {!data && !error && <div className="skeleton block" />}
      {data && !run && (data.checked_at || cut) && <p className="summary">{cut ? `${t('sc.stopped', cut)}${cut.bad ? ` ${t('sc.summary.bad', { n: cut.bad })}.` : ''}`
        : groups.offline ? t('sc.summary.offline') : groups.bad.length ? t('sc.summary.bad', { n: groups.bad.length })
          : !groups.asked.length ? t('sc.summary.none') : groups.never.length ? t('sc.summary.some', { n: groups.asked.length }) : t('sc.summary.ok')}</p>}
      {groups.asked.length > 0 && <ul className="status-rows">{groups.asked.map(row)}</ul>}
      {groups.skipped.length > 0 && <details><summary>{t('sc.skipped', { n: groups.skipped.length })}</summary><ul className="status-rows">{groups.skipped.map(row)}</ul></details>}
      {groups.never.length > 0 && <details><summary>{t('sc.notYet', { n: groups.never.length })}</summary><ul className="status-rows">{groups.never.map(row)}</ul></details>}
    </section>
  );
}
