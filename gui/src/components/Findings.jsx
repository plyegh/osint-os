import { useCallback, useEffect, useMemo, useState } from 'react';
import { api, path } from '../lib/api.js';
import { describeFinding, findingGroup, isOpenCheck, noVerdict } from '../lib/findings.js';
import { useT } from '../lib/i18n.js';
import { CommandLine, EmptyState, EntityIcon, StateIcon } from './common.jsx';

/** Findings of the case; reloaded when `version` changes. Shared by the tab badge and the view. */
export function useFindings(caseName, version) {
  const [st, setSt] = useState({ list: null, error: false });
  const [n, setN] = useState(0);
  useEffect(() => { setSt({ list: null, error: false }); }, [caseName]);
  useEffect(() => {
    if (!caseName) return undefined;
    const ctl = new AbortController();
    api.get(path.findings(caseName), { signal: ctl.signal })
      .then((list) => setSt({ list: Array.isArray(list) ? list : [], error: false }))
      .catch((e) => { if (e.name !== 'AbortError') setSt((s) => ({ ...s, error: true })); });
    return () => ctl.abort();
  }, [caseName, version, n]);
  const setStatus = useCallback(async (id, status) => {
    await api.put(path.finding(caseName, id), { status });
    setSt((s) => ({ ...s, list: (s.list || []).map((f) => (f.id === id ? { ...f, status } : f)) }));
  }, [caseName]);
  return { ...st, setStatus, reload: () => setN((x) => x + 1) };
}

function FindingRow({ f, ctx, onSelect, onStatus, onRetry, onInvestigate, busy }) {
  const { t } = ctx;
  const d = describeFinding(f, ctx);
  if (f.params?.checked_here === false && !d.theirs) d.sub.push(t('media.fromSender'));
  const [err, setErr] = useState(false);
  const set = async (status) => { setErr(false); try { await onStatus(f.id, status); } catch { setErr(true); } };
  const open = f.status === 'open';
  // a hit on a list is judged "same subject or not"; a plain "confirmed" would read as proven guilt
  const hit = f.kind === 'sanctions_candidate';
  const verdict = f.status === 'confirmed' ? t(hit ? 'find.sameBy' : 'find.confirmed') : hit && f.status === 'rejected' ? t('find.differentBy') : '';
  const target = (hit && typeof f.params?.candidate_id === 'string' && f.params.candidate_id) || f.entity_id;
  return (
    <li className={`finding ${isOpenCheck(f) ? 'to-check' : ''} ${f.status} ${hit ? 'hit' : ''}`}>
      <span className="finding-icon">
        {d.theirs ? <StateIcon state="unknown" /> : f.severity === 'check' ? <StateIcon state={f.status === 'confirmed' && !hit && f.kind !== 'signature_altered' ? 'ok' : 'attention'} /> : <EntityIcon type={d.icon} size={18} />}
      </span>
      <div className="finding-text">
        <button type="button" className="finding-title" onClick={() => onSelect(target)} disabled={!target}>{d.title}</button>
        {d.sub.length > 0 && <p className="muted small wrap">{d.sub.join(' · ')}</p>}
        {d.command && <CommandLine command={d.command} />}
        {verdict && <p className={`small ${hit ? 'verdict' : 'ok-text'}`}>{hit ? '' : '✓ '}{verdict}</p>}
        {err && <p className="inline-error small" role="alert">{t('find.error')}</p>}
      </div>
      <div className="finding-actions">
        {open && ['module_failed', 'list_missing'].includes(f.kind) && (d.command !== '') && <button type="button" className="btn secondary small" disabled={busy} onClick={() => onRetry(f)}>{t('find.retry')}</button>}
        {f.status !== 'rejected' && d.value && <button type="button" className="btn ghost small" onClick={() => onInvestigate(d.value)}>{t('find.lookFurther')}</button>}
        {open && !noVerdict(f) && <button type="button" className="btn secondary small" onClick={() => set('confirmed')}>{t(hit ? 'find.same' : 'find.confirm')}</button>}
        {open ? <button type="button" className="btn ghost small" onClick={() => set('rejected')}>{t(hit ? 'find.different' : 'find.reject')}</button>
          : <button type="button" className="btn ghost small" onClick={() => set('open')}>{t('find.reopen')}</button>}
      </div>
    </li>
  );
}

// one lost connection stops many checks: one line instead of a wall of them
const MANY_FAILED = 2;
const sameLists = (f) => `${f.params?.reason} ${f.params?.lists}`;
const rowsFailed = (list) => list.filter((f) => f.kind === 'module_failed' && f.status === 'open');

/** Default view of Investigate (ux D2): what the investigator should read first. */
export function FindingsView({ findings, graph, modules, onSelect, onRetry, onInvestigate, busy, top = null }) {
  const { t, lang } = useT();
  const { list, error, setStatus, reload } = findings;
  const [filter, setFilter] = useState('all');
  const ctx = { t, lang, nodes: graph.nodes, modules };
  const shown = useMemo(() => (list || []).filter((f) => f.status !== 'rejected')
    .sort((a, b) => (isOpenCheck(b) - isOpenCheck(a))), [list]);
  const failed = rowsFailed(shown);
  const rejected = (list || []).filter((f) => f.status === 'rejected');
  const checks = shown.filter(isOpenCheck).length;
  const groups = ['match', 'place', 'date', 'text', 'contact', 'file'].map((g) => [g, shown.filter((f) => findingGroup(f) === g).length]).filter(([, n]) => n);
  const chips = [['all', t('find.all'), shown.length], ...(checks ? [['check', t('find.check'), checks]] : []),
    ...groups.map(([g, n]) => [g, t(`find.group.${g}`), n])];
  const active = chips.some(([k]) => k === filter) ? filter : 'all';
  const rows = shown.filter((f) => active === 'all' || (active === 'check' ? isOpenCheck(f) : findingGroup(f) === active));
  // the same lists are missing for every item: say it once, the other items are behind it
  const again = rows.filter((f) => f.kind === 'list_missing' && f.status === 'open')
    .filter((f, i, all) => all.findIndex((x) => sameLists(x) === sameLists(f)) < i);
  const manyFailed = failed.length > MANY_FAILED;
  const main = rows.filter((f) => !again.includes(f) && !(manyFailed && failed.includes(f)));
  const rest = manyFailed ? rows.filter((f) => failed.includes(f)) : [];
  const row = (f) => <FindingRow key={f.id} f={f} ctx={ctx} onSelect={onSelect} onStatus={setStatus} onRetry={onRetry} onInvestigate={onInvestigate} busy={busy} />;

  if (error && !list) {
    return <div className="view-pad"><div className="error-state"><p>{t('find.error')}</p>
      <button type="button" className="btn secondary" onClick={reload}>{t('common.retry')}</button></div></div>;
  }
  if (!list) return <div className="view-pad" aria-busy="true"><div className="skeleton finding-skeleton" /><div className="skeleton finding-skeleton" /></div>;
  if (!list.length && busy) return <div className="view-pad"><EmptyState title={t('run.waiting')} /></div>;
  if (!list.length) {
    return <div className="view-pad">{top}<EmptyState title={graph.nodes.size ? t('find.emptyItems', { n: graph.nodes.size }) : t('find.empty')} /></div>;
  }
  return (
    <div className="view-pad">
      {top}
      {chips.length > 2 && (
        <div className="filter-chips" role="group" aria-label={t('find.view')}>
          {chips.map(([k, label, n]) => (
            <button key={k} type="button" className={`filter-chip ${active === k ? 'on' : ''}`} aria-pressed={active === k} onClick={() => setFilter(k)}>{label} {n}</button>
          ))}
        </div>
      )}
      <ul className="findings">{main.map(row)}</ul>
      {again.length > 0 && <details className="failed-checks"><summary>{t('find.sameLists', { n: again.length })}</summary><ul className="findings">{again.map(row)}</ul></details>}
      {rest.length > 0 && <details className="failed-checks" open={!main.length}><summary>{t('find.failed', { n: rest.length })}</summary><ul className="findings">{rest.map(row)}</ul></details>}
      {rejected.length > 0 && <details className="rejected"><summary>{t('find.rejected', { n: rejected.length })}</summary><ul className="findings">{rejected.map(row)}</ul></details>}
      <p className="muted small findings-footer">{t('find.footer')}</p>
    </div>
  );
}
