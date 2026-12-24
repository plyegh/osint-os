import { useCallback, useEffect, useState } from 'react';
import { api, path } from '../lib/api.js';
import { byCheck, splitId, subject } from '../lib/changes.js';
import { useT } from '../lib/i18n.js';
import { useLoad } from '../lib/load.js';
import { moduleTitle } from '../lib/modules.js';
import { errorCode, knownNote } from '../lib/run.js';
import { formatTs, middle, visible } from '../lib/safe.js';
import { typeLabel } from '../lib/visual.js';
import { Dialog, EntityChip, Switch } from './common.jsx';
import { relationLabel } from './Graph.jsx';

const EVERY = ['manual', 'daily', 'weekly'];
const KINDS = ['added', 'removed', 'changed'];
const DAY = 86400;

/** The watches of a case: {list, error, reload, remove}. */
export function useWatches(caseName, version) {
  const [n, setN] = useState(0);
  const { data, error } = useLoad(caseName && path.watches(caseName), [version, n]);
  const reload = useCallback(() => setN((x) => x + 1), []);
  return { list: caseName && Array.isArray(data) ? data : [], error, reload };
}

/** "Check again later" (contract E1): the first check only remembers how things are now. */
export function WatchDialog({ caseName, entityId, onClose, onAdded, onSettings }) {
  const { t } = useT();
  const [every, setEvery] = useState('manual');
  const [auto, setAuto] = useState(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  useEffect(() => { api.get('/api/watch/auto').then(setAuto).catch(() => {}); }, []);
  const save = async (e) => {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setErr(null);
    try {
      onAdded(await api.post(path.watches(caseName), { entity_id: entityId, every }));
    } catch (x) {
      setErr(x);
      setBusy(false);
    }
  };
  return (
    <Dialog title={t('watch.title', { value: middle(splitId(entityId).value, 40) })} onClose={onClose}
      footer={<>
        <button type="button" className="btn secondary" onClick={onClose}>{t('common.cancel')}</button>
        <button type="submit" form="watch-form" className="btn primary" aria-disabled={busy}>{t('watch.start')}</button>
      </>}>
      <form id="watch-form" onSubmit={save}>
        <p>{t('watch.what')}</p>
        <fieldset className="radio-list">
          <legend>{t('watch.when')}</legend>
          {EVERY.map((v, i) => (
            <label key={v} className="radio"><input type="radio" name="every" value={v} checked={every === v} data-autofocus={i === 0 || undefined}
              onChange={() => setEvery(v)} /> {t(`watch.every.${v}`)}</label>
          ))}
        </fieldset>
        {every !== 'manual' && auto?.enabled === false && (
          <p className="banner warn">{t('watch.autoOff')} <button type="button" className="link-btn underlined" onClick={onSettings}>{t('watch.toSettings')}</button></p>
        )}
        <p className="muted small">{t('watch.privacy')}</p>
        {err && <p className="inline-error" role="alert">{/given anything/.test(err.message) ? t('watch.nothing') : `${t('watch.failed')} ${visible(err.message)}`}</p>}
      </form>
    </Dialog>
  );
}

/** Why a source could not be compared, in our words; '' when there are none. */
function reason(code, t) {
  if (code === 'overtaken') return t('watch.overtaken');
  if (code === 'empty_answer') return t('watch.emptyAnswer');
  if (knownNote(code)) return t(`note.${code}`);
  return code === 'not_checked' || !code ? '' : t(`err.code.${errorCode(code)}`);
}

function LastCheck({ w, modules, utc }) {
  const { t, lang } = useT();
  const missed = Array.isArray(w.not_checked) ? w.not_checked : [];
  return (
    <>
      <span className="muted small">{w.last_run ? t('watch.last', { time: formatTs(w.last_run, utc) }) : t('watch.never')}</span>
      {missed.length > 0 && (
        <div className="missed small"><span className="warn-text">{t('watch.missed', { n: missed.length })}</span>
          <ul>{missed.map((m) => { const why = reason(m.code, t); return <li key={m.module}>{visible(moduleTitle(m.module, lang, modules))}{why && <span className="muted"> · {why}</span>}</li>; })}</ul></div>
      )}
    </>
  );
}

function WatchButtons({ caseName, w, busy, onRun, reload }) {
  const { t } = useT();
  const [err, setErr] = useState(null);
  const act = async (work) => {
    setErr(null);
    try { await work(); reload(); } catch (x) { setErr(x.message); }
  };
  const stop = () => act(() => api.del(path.watch(caseName, w.id)));
  // the same item with the same modules is the same watch: its interval is changed
  const change = (every) => act(() => api.post(path.watches(caseName), { entity_id: w.entity_id, modules: w.modules, every }));
  const item = middle(splitId(w.entity_id).value, 40);
  return (
    <span className="watch-buttons">
      <select className="input small" value={EVERY.includes(w.every) ? w.every : 'manual'} onChange={(e) => change(e.target.value)} aria-label={`${t('watch.when')} ${item}`}>
        {EVERY.map((v) => <option key={v} value={v}>{t(`watch.every.${v}`)}</option>)}
      </select>
      <button type="button" className="btn secondary small" disabled={busy} onClick={() => onRun(w)} aria-label={`${t('watch.now')}: ${item}`}>{t('watch.now')}</button>
      <button type="button" className="btn ghost small" onClick={stop} aria-label={`${t('watch.stop')}: ${item}`}>{t('watch.stop')}</button>
      {err && <span className="inline-error small" role="alert">{visible(err)}</span>}
    </span>
  );
}

/** In the details of an item that is watched. */
export function WatchBox({ caseName, w, modules, busy, onRun, reload, onShowChanges, utc }) {
  const { t } = useT();
  return (
    <section className="watch-box" aria-label={t('watch.watched')}>
      <strong>{t('watch.watched')}</strong>
      <LastCheck w={w} modules={modules} utc={utc} />
      <div className="row"><WatchButtons caseName={caseName} w={w} busy={busy} onRun={onRun} reload={reload} /></div>
      <div>
        <button type="button" className="btn ghost small" onClick={onShowChanges}>{t('watch.show')}{w.unseen > 0 && <span className="count-badge">{w.unseen}</span>}</button></div>
    </section>
  );
}

/** Label of an attribute ("rdap.status"): our word when there is one, else the name the source uses. */
function attrLabel(attr, t) {
  const last = String(attr || '').split('.').at(-1);
  const k = `fact.${{ expiration: 'expires', registration: 'registered' }[last] || last}`;
  return t(k) === k ? visible(last.replace(/_/g, ' ')) : t(k);
}

function Change({ c, graph, onSelect }) {
  const { t, lang } = useT();
  const s = subject(c.subject, graph.nodes);
  const chip = (id) => {
    const { type, value } = splitId(id);
    const node = graph.nodes.get(id);
    return <span className="row tight"><EntityChip type={type} value={node?.value || value} max={60} onClick={node ? () => onSelect(id) : undefined} />{!s.src && <span className="muted small"> {typeLabel(type, lang)}</span>}</span>;
  };
  return (
    <li className={`change change-${KINDS.includes(c.kind) ? c.kind : 'changed'}`}>
      <span className="change-kind">{t(`chg.${c.kind}`)}</span>
      <div className="change-text">
        {s.src ? <div className="change-link">{chip(s.src)} <span className="muted small">{relationLabel(s.kind, t)}</span> {chip(s.dst)}</div> : <div>{chip(s.id)}</div>}
        {c.kind === 'changed' && (
          <ul className="plain small">
            {c.diffs.map((d, i) => (
              <li key={`${d.key}-${i}`} className="wrap"><span className="muted" title={visible(d.key)}>{attrLabel(d.key, t)}:</span>{' '}
                {d.was && <><span className="muted">{t(d.list ? 'chg.gone' : 'chg.was')}</span> {d.was}{d.now && ' · '}</>}
                {d.now ? <><span className="muted">{t(d.list ? 'chg.came' : 'chg.now')}</span> <strong>{d.now}</strong></> : !d.list && <> · <span className="muted">{t('chg.now')}</span> {t('chg.empty')}</>}
              </li>
            ))}
          </ul>
        )}
      </div>
    </li>
  );
}

/** What is new, gone or different, since when, and what could not be checked. */
export function ChangesView({ caseName, version, modules, graph, watches, busy, onRun, onSelect, onSeen, onSettings, utc }) {
  const { t, lang } = useT();
  const [kind, setKind] = useState('');
  const [days, setDays] = useState(0);
  const [from] = useState(() => Date.now() / 1000);
  const [auto, setAuto] = useState(null);
  useEffect(() => { api.get('/api/watch/auto').then(setAuto).catch(() => {}); }, []);
  const { data, error } = useLoad(`${path.changes(caseName)}?since=${days ? Math.floor(from - days * DAY) : 0}`, [version]);
  const newest = Math.max(0, ...(data || []).map((c) => Number(c.id) || 0));
  const unseen = watches.list.some((w) => w.unseen > 0);
  useEffect(() => {
    if (newest && unseen) api.post(path.changesSeen(caseName), { up_to: newest }).then(onSeen).catch(() => {});
  }, [caseName, newest, unseen, onSeen]);
  const counts = (k) => (data || []).filter((c) => c.kind === k).length;
  const checks = byCheck((data || []).filter((c) => !kind || c.kind === kind));
  if (error) return <p className="inline-error" role="alert">{visible(error)}</p>;
  return (
    <>
      <section aria-labelledby="watched-h">
        <h2 id="watched-h" className="first">{t('watch.list', { n: watches.list.length })}</h2>
        {watches.error && <p className="inline-error" role="alert">{visible(watches.error)}</p>}
        {watches.list.length === 0 && !watches.error && <p className="muted">{t('watch.none')}</p>}
        <ul className="plain watch-list">
          {watches.list.map((w) => {
            const { type, value } = splitId(w.entity_id);
            return (
              <li key={w.id} className="watch-row">
                <div className="watch-what"><EntityChip type={type} value={graph.nodes.get(w.entity_id)?.value || value} onClick={() => onSelect(w.entity_id)} />
                  <LastCheck w={w} modules={modules} utc={utc} /></div>
                <WatchButtons caseName={caseName} w={w} busy={busy} onRun={onRun} reload={watches.reload} />
              </li>
            );
          })}
        </ul>
        {auto?.enabled === false && watches.list.some((w) => w.every !== 'manual') && <p className="banner warn">{t('watch.autoOff')}</p>}
        {watches.list.length > 0 && <p className="small after-list"><button type="button" className="link-btn underlined" onClick={onSettings}>{t('watch.toSettings')}</button></p>}
      </section>
      <section aria-labelledby="changes-h">
        <h2 id="changes-h">{t('chg.title')}</h2>
        <div className="filter-chips">
          {['', ...KINDS].map((k) => (
            <button key={k} type="button" className={`filter-chip ${kind === k ? 'on' : ''}`} aria-pressed={kind === k} onClick={() => setKind(k)}>
              {k ? t(`chg.${k}`) : t('find.all')} {k ? counts(k) : (data || []).length}</button>
          ))}
          <label className="sr-only" htmlFor="chg-since">{t('chg.since')}</label>
          <select id="chg-since" className="input small" value={days} onChange={(e) => setDays(Number(e.target.value))}>
            {[0, 1, 7, 30].map((d) => <option key={d} value={d}>{t(`chg.since.${d}`)}</option>)}
          </select>
        </div>
        {!data ? <div className="skeleton block" /> : checks.length === 0 ? <p className="muted">{t('chg.none')}</p> : (
          <ol className="plain check-list">
            {checks.map((g) => (
              <li key={`${g.run_id}|${g.watch_id}`} className="check-group">
                <h3>{t('chg.check', { time: formatTs(g.ts, utc), item: middle(splitId(g.entity_id).value, 50) })}</h3>
                <ul className="plain">{g.items.map((c) => <Change key={c.id} c={c} graph={graph} onSelect={onSelect} />)}</ul>
                <p className="muted small">{t('chg.by', { names: g.modules.map((m) => visible(moduleTitle(m, lang, modules))).join(', ') })}</p>
              </li>
            ))}
          </ol>
        )}
        {data?.length > 0 && <p className="muted small">{t('chg.note')}</p>}
      </section>
    </>
  );
}

/** Contract E2: off by default, with the sentence about what repeated requests give away. */
export function AutoCheck() {
  const { t } = useT();
  const [st, setSt] = useState(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(false);
  useEffect(() => { api.get('/api/watch/auto').then(setSt).catch(() => setErr(true)); }, []);
  const set = async (enabled) => {
    setBusy(true);
    setErr(false);
    try { setSt(await api.put('/api/watch/auto', { enabled })); } catch { setErr(true); } finally { setBusy(false); }
  };
  return (
    <div className="form">
      <p id="auto-warn" className="banner warn">{t('auto.privacy')}</p>
      <Switch checked={!!st?.enabled} disabled={busy || !st || (!st.available && !st.enabled)} onChange={set} label={t('auto.switch')} describedBy="auto-warn auto-how" />
      <p id="auto-how" className="muted">{t('auto.how')}</p>
      <p className="muted">{t('auto.notice')}</p>
      {st && !st.available && <p className="warn-text" role="status">{t('auto.unavailable')}</p>}
      {err && <p className="inline-error" role="alert">{t('auto.failed')}</p>}
    </div>
  );
}
