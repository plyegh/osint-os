import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { api, path } from '../lib/api.js';
import { problem } from '../lib/errors.js';
import { describeFinding, entityName, findingGroup, isOpenCheck, noVerdict } from '../lib/findings.js';
import { useT } from '../lib/i18n.js';
import { moduleTitle } from '../lib/modules.js';
import { errorCode } from '../lib/run.js';
import { middle } from '../lib/safe.js';
import { RawNote } from './RunResults.jsx';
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
      .catch((e) => { if (e.name !== 'AbortError') setSt((s) => ({ ...s, error: e })); });
    return () => ctl.abort();
  }, [caseName, version, n]);
  const setStatus = useCallback(async (id, status) => {
    await api.put(path.finding(caseName, id), { status });
    setSt((s) => ({ ...s, list: (s.list || []).map((f) => (f.id === id ? { ...f, status } : f)) }));
  }, [caseName]);
  return { ...st, setStatus, reload: () => setN((x) => x + 1) };
}

function FindingRow({ f, ctx, theirs, onSelect, onStatus, onRetry, onInvestigate, onShowType }) {
  const { t } = ctx;
  const row = useRef(null);
  const d = describeFinding(f, ctx);
  if (f.params?.checked_here === false && !d.theirs) d.sub.push(t('media.fromSender'));
  const [err, setErr] = useState('');
  // the button that was pressed goes away: the keyboard stays in this row, or goes to the next one when the row leaves the list
  const set = async (status) => {
    setErr('');
    const here = row.current;
    const list = here.closest('.view-pad');
    const next = status === 'rejected' || f.status === 'rejected' ? here.nextElementSibling || here.previousElementSibling : null;
    try { await onStatus(f.id, status); } catch (e) { setErr(problem(e, t)); return; }
    const stays = () => (here.isConnected ? here.querySelector('.finding-status') : next?.isConnected ? next.querySelector('button:not(:disabled)') : null);
    setTimeout(() => { if (list?.isConnected) (stays() || list.querySelector('.rejected > summary, .finding button:not(:disabled)'))?.focus(); }, 0);
  };
  const open = f.status === 'open';
  // a hit on a list is judged "same subject or not"; a plain "confirmed" would read as proven guilt
  const hit = f.kind === 'sanctions_candidate';
  const verdict = f.status === 'confirmed' ? t(hit ? (theirs ? 'find.sameMarked' : 'find.sameBy') : theirs ? 'find.confirmedMarked' : 'find.confirmed') : hit && f.status === 'rejected' ? t(theirs ? 'find.differentMarked' : 'find.differentBy') : '';
  const many = f.kind === 'contacts' && f.params?.count > 1 && !!onShowType;       // the table shows all of them
  const target = (hit && typeof f.params?.candidate_id === 'string' && f.params.candidate_id) || f.entity_id;
  return (
    <li ref={row} className={`finding ${isOpenCheck(f) ? 'to-check' : ''} ${f.status} ${hit ? 'hit' : ''}`}>
      <span className="finding-icon">
        {d.theirs ? <StateIcon state="unknown" /> : f.severity === 'check' ? <StateIcon state={f.status === 'confirmed' && !hit && f.kind !== 'signature_altered' ? 'ok' : 'attention'} /> : <EntityIcon type={d.icon} size={18} />}
      </span>
      <div className="finding-text">
        <button type="button" className="finding-title" onClick={() => (many ? onShowType(f.params.type) : onSelect(target))} disabled={!target && !many}>{d.title}</button>
        {d.sub.length > 0 && <p className="muted small wrap">{d.sub.join(' · ')}</p>}
        {d.command && <CommandLine command={d.command} />}
        {verdict && <p className={`small ${hit ? 'verdict' : 'ok-text'}`}>{hit ? '' : '✓ '}{verdict}</p>}
        {err && <p className="inline-error small" role="alert">{t('find.setFailed')} {err}</p>}
      </div>
      <div className="finding-actions">
        {open && ['module_failed', 'list_missing'].includes(f.kind) && (d.command !== '') && <button type="button" className="btn secondary small" onClick={() => onRetry(f.entity_id, [f.params?.module || f.module])}>{t('find.retry')}</button>}
        {f.status !== 'rejected' && d.value && <button type="button" className="btn ghost small" onClick={() => onInvestigate(d.value)}>{t('find.lookFurther')}</button>}
        {open && !noVerdict(f) && <button type="button" className="btn secondary small finding-status" onClick={() => set('confirmed')}>{t(hit ? 'find.same' : 'find.confirm')}</button>}
        {open ? <button type="button" className="btn ghost small finding-status" onClick={() => set('rejected')}>{t(hit ? 'find.different' : 'find.reject')}</button>
          : <button type="button" className="btn ghost small finding-status" onClick={() => set('open')}>{t('find.reopen')}</button>}
      </div>
    </li>
  );
}

/** The checks of one item that were not completed: the reason is said once, and one button does all of them again. */
function FailedRow({ list, ctx, onSelect, onStatus, onRetry }) {
  const { t, lang, modules, nodes } = ctx;
  const [err, setErr] = useState('');
  const id = list[0].entity_id;
  const name = (f) => moduleTitle(f.params?.module || f.module, lang, modules);
  const why = new Map();
  for (const f of list) { const c = errorCode(f.params?.code); why.set(c, [...(why.get(c) || []), f]); }
  const raw = [...new Set(list.filter((f) => ['error', 'bad_input'].includes(errorCode(f.params?.code))).map((f) => f.params?.message).filter(Boolean))].join('\n');
  const reject = async () => { setErr(''); try { for (const f of list) await onStatus(f.id, 'rejected'); } catch (e) { setErr(problem(e, t)); } };
  return (
    <li className="finding failed-group">
      <span className="finding-icon"><StateIcon state="attention" /></span>
      <div className="finding-text">
        <button type="button" className="finding-title" onClick={() => onSelect(id)} disabled={!id}>{t('find.failedOf', { item: middle(entityName(id, nodes), 60), n: list.length })}</button>
        {[...why].map(([c, fs]) => <p key={c} className="muted small wrap">{t(`err.code.${c}`)}: {fs.map(name).join(', ')}</p>)}
        <RawNote text={raw} />
        {err && <p className="inline-error small" role="alert">{t('find.setFailed')} {err}</p>}
      </div>
      <div className="finding-actions">
        <button type="button" className="btn secondary small" onClick={() => onRetry(id, list.map((f) => f.params?.module || f.module))}>{t('find.retryAll')}</button>
        <button type="button" className="btn ghost small" onClick={reject}>{t('find.reject')}</button>
      </div>
    </li>
  );
}
/** Failed checks by item, in the order in which they came. */
function byItem(list) {
  const out = new Map();
  for (const f of list) out.set(f.entity_id, [...(out.get(f.entity_id) || []), f]);
  return [...out.values()];
}

// one lost connection stops many checks: one line instead of a wall of them
const MANY_FAILED = 2;
const sameLists = (f) => `${f.params?.reason} ${f.params?.lists}`;
const rowsFailed = (list) => list.filter((f) => f.kind === 'module_failed' && f.status === 'open');

/** Default view of Investigate (ux D2): what the investigator should read first. */
export function FindingsView({ findings, graph, modules, onSelect, onRetry, onInvestigate, onShowType, imported, busy, top = null }) {
  const { t, lang } = useT();
  const { list, error, setStatus: put, reload } = findings;
  const [mine, setMine] = useState(() => new Set());       // judged here and now: the only verdicts of an imported case that are surely yours
  const setStatus = useCallback(async (id, status) => { await put(id, status); setMine((s) => new Set(s).add(id)); }, [put]);
  const [filter, setFilter] = useState('all');
  const ctx = { t, lang, nodes: graph.nodes, modules };
  const shown = useMemo(() => (list || []).filter((f) => f.status !== 'rejected')
    .sort((a, b) => (isOpenCheck(b) - isOpenCheck(a))), [list]);
  const failed = rowsFailed(shown);
  const rejected = (list || []).filter((f) => f.status === 'rejected');
  const checks = shown.filter(isOpenCheck).length;
  const groups = ['match', 'site', 'place', 'date', 'text', 'contact', 'file'].map((g) => [g, shown.filter((f) => findingGroup(f) === g).length]).filter(([, n]) => n);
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
  const row = (f) => <FindingRow key={f.id} f={f} ctx={ctx} theirs={!!imported && !mine.has(f.id)} onSelect={onSelect} onStatus={setStatus} onRetry={onRetry} onInvestigate={onInvestigate} onShowType={onShowType} />;
  const grouped = (all) => byItem(all).map((fs) => (fs.length > 1 ? <FailedRow key={`f ${fs[0].id}`} list={fs} ctx={ctx} onSelect={onSelect} onStatus={setStatus} onRetry={onRetry} /> : row(fs[0])));

  if (error && !list) {
    return <div className="view-pad"><div className="error-state"><p>{t('find.error')} {problem(error, t)}</p>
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
      <ul className="findings">{grouped(main.filter((f) => failed.includes(f)))}{main.filter((f) => !failed.includes(f)).map(row)}</ul>
      {again.length > 0 && <details className="failed-checks"><summary>{t('find.sameLists', { n: again.length })}</summary><ul className="findings">{again.map(row)}</ul></details>}
      {rest.length > 0 && <details className="failed-checks" open={!main.length}><summary>{t('find.failed', { n: rest.length })}</summary><ul className="findings">{grouped(rest)}</ul></details>}
      {rejected.length > 0 && <details className="rejected"><summary>{t('find.rejected', { n: rejected.length })}</summary><ul className="findings">{rejected.map(row)}</ul></details>}
      <p className="muted small findings-footer">{t('find.footer')}</p>
    </div>
  );
}
