import { useCallback, useEffect, useRef, useState } from 'react';
import { api, path } from '../lib/api.js';
import { byCheck, splitId, subject, tie } from '../lib/changes.js';
import { problem } from '../lib/errors.js';
import { useT } from '../lib/i18n.js';
import { useLoad } from '../lib/load.js';
import { moduleTitle } from '../lib/modules.js';
import { errorCode, knownNote } from '../lib/run.js';
import { formatDay, formatTs, middle, visible } from '../lib/safe.js';
import { typeLabel } from '../lib/visual.js';
import { Dialog, EntityChip, LoadError, Switch } from './common.jsx';
import { relationLabel } from './Graph.jsx';

const EVERY = ['manual', 'daily', 'weekly'];
const KINDS = ['added', 'removed', 'changed'];
const DAY = 86400;
const PEOPLE = new Set(['person', 'username', 'email', 'phone']);

const NONE = {};

/** The watches of a case: {list, error, reload, gone: {id of an item or connection: {since, module}}}. */
export function useWatches(caseName, version) {
  const [n, setN] = useState(0);
  const { data, error } = useLoad(caseName && path.watches(caseName), [version, n]);
  const reload = useCallback(() => setN((x) => x + 1), []);
  const { data: gone } = useLoad(caseName && path.gone(caseName), [version, n]);
  return { list: caseName && Array.isArray(data) ? data : [], error, reload, gone: (caseName && gone) || NONE };
}

/** A repeated check saw this item or connection leave its source; it stays in the case, but it may be history. */
export function GoneMark({ gone, link, modules, tz }) {
  const { t, lang } = useT();
  if (!gone) return null;
  return <span className="gone-mark small" title={formatTs(gone.since, tz)}>
    {t(link ? 'gone.link' : 'gone.mark', { source: visible(moduleTitle(gone.module, lang, modules)), date: formatDay(gone.since, tz) })}</span>;
}

const names = (list, lang, modules) => list.map((m) => visible(moduleTitle(m, lang, modules))).join(', ');

const WHY = ['not_connected', 'gave_nothing', 'not_checked', 'cannot_change', 'above_level', 'not_installed'];
const NEVER = ['cannot_change', 'above_level', 'not_installed'];

function Sources({ list, chosen, setChosen, modules }) {
  const { t, lang } = useT();
  const toggle = (m) => setChosen((c) => (c.includes(m) ? c.filter((x) => x !== m) : [...c, m]));
  const can = list.filter((s) => !NEVER.includes(s.why));
  const never = list.filter((s) => NEVER.includes(s.why));
  const why = (s) => (s.why ? <span className="muted small"> · {t(`watch.why.${WHY.includes(s.why) ? s.why : 'not_checked'}`)}</span> : null);
  return (
    <fieldset className="radio-list source-list">
      <legend>{t('watch.which')}</legend>
      {can.map((s) => (
        <label key={s.module} className="check"><input type="checkbox" value={s.module} checked={chosen.includes(s.module)}
          onChange={() => toggle(s.module)} /> <span>{visible(moduleTitle(s.module, lang, modules))}{why(s)}{s.part && <span className="warn-text small"> · {t('watch.part')}</span>}</span></label>
      ))}
      {never.length > 0 && <div className="small missed"><span className="muted">{t('watch.leftOut')}</span>
        <ul>{never.map((s) => <li key={s.module}>{visible(moduleTitle(s.module, lang, modules))}{why(s)}</li>)}</ul></div>}
    </fieldset>
  );
}

/** "Check again later" (contract E1): which sources, how often, and what that gives away. `busy`: another run is going on. */
export function WatchDialog({ caseName, entityId, modules, busy: running, onClose, onAdded }) {
  const { t } = useT();
  const { data: sources, error } = useLoad(path.watchSources(caseName, entityId), []);
  const [chosen, setChosen] = useState([]);
  const [every, setEvery] = useState('manual');
  const [auto, setAuto] = useState(null);
  const [turnOn, setTurnOn] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const form = useRef(null);
  useEffect(() => { api.get('/api/watch/auto').then(setAuto).catch(() => {}); }, []);
  useEffect(() => { if (sources) setChosen(sources.filter((s) => s.chosen).map((s) => s.module)); }, [sources]);
  useEffect(() => { if (sources) form.current?.querySelector('input')?.focus(); }, [sources]);      // they come after the dialog has opened
  const none = !!sources && !sources.some((s) => !NEVER.includes(s.why));
  const autoOff = every !== 'manual' && auto?.enabled === false;
  const save = async (e) => {
    e.preventDefault();
    if (busy || !chosen.length) return;
    setBusy(true);
    setErr(null);
    try {
      const w = await api.post(path.watches(caseName), { entity_id: entityId, modules: chosen, every });
      let failed = false;
      if (autoOff && turnOn) await api.put('/api/watch/auto', { enabled: true }).catch(() => { failed = true; });
      onAdded(w, failed);
    } catch (x) {
      setErr(x);
      setBusy(false);
    }
  };
  return (
    <Dialog title={t('watch.title', { value: middle(splitId(entityId).value, 40) })} onClose={onClose}
      footer={<>
        <button type="button" className="btn secondary" onClick={onClose}>{t('common.cancel')}</button>
        <button type="submit" form="watch-form" className="btn primary" aria-disabled={busy || !chosen.length}>{t('watch.start')}</button>
      </>}>
      <form id="watch-form" ref={form} onSubmit={save}>
        <p>{t('watch.what')} {t(running ? 'watch.firstLater' : 'watch.first')}</p>
        {error && <p className="inline-error" role="alert">{visible(error)}</p>}
        {!sources && !error && <div className="skeleton line" />}
        {sources?.length > 0 && <Sources list={sources} chosen={chosen} setChosen={setChosen} modules={modules} />}
        {(sources || []).some((s) => s.resolves_target && chosen.includes(s.module)) && <p className="small warn-text" data-testid="dns-note">{t('watch.dns')}</p>}
        {(sources || []).some((s) => s.part && chosen.includes(s.module)) && <p className="small warn-text" data-testid="part-note">{t('watch.partNote')}</p>}
        {none && <p className="banner warn" role="status">{t('watch.nothing')}</p>}
        {sources && !none && !chosen.length && <p className="warn-text small" role="status">{t('watch.pickOne')}</p>}
        <fieldset className="radio-list">
          <legend>{t('watch.when')}</legend>
          {EVERY.map((v) => (
            <label key={v} className="radio"><input type="radio" name="every" value={v} checked={every === v} onChange={() => setEvery(v)} /> {t(`watch.every.${v}`)}</label>
          ))}
        </fieldset>
        {autoOff && (
          <div className="banner warn"><p>{t('watch.autoOff')} {!auto.available && t('auto.unavailable')}</p>
            {auto.available && <Switch checked={turnOn} onChange={setTurnOn} label={t('watch.turnOn')} describedBy="watch-auto" />}
            {auto.available && turnOn && <p id="watch-auto" className="small">{t('auto.privacy')} {t('auto.how')}</p>}</div>
        )}
        <p className="muted small">{t('watch.privacy')}</p>
        {PEOPLE.has(splitId(entityId).type) && <p className="small warn-text" data-testid="people-note">{t('watch.people')}</p>}
        {err && <p className="inline-error" role="alert">{t('watch.failed')} {problem(err, t)}</p>}
      </form>
    </Dialog>
  );
}

/** Why a source could not be compared, in our words; '' when there are none. */
function reason(code, t) {
  const own = { overtaken: 'watch.overtaken', empty_answer: 'watch.emptyAnswer', too_many_changes: 'watch.tooManyChanges', too_many_items: 'watch.tooManyItems', changing_pool: 'watch.changingPool' }[code];
  if (own) return t(own);
  if (knownNote(code)) return t(`note.${code}`);
  return code === 'not_checked' || !code ? '' : t(`err.code.${errorCode(code)}`);
}

function LastCheck({ w, modules, tz }) {
  const { t, lang } = useT();
  const missed = Array.isArray(w.not_checked) ? w.not_checked : [];
  const waiting = Array.isArray(w.waiting) ? w.waiting : [];
  return (
    <>
      <span className="muted small wrap">{t('watch.sources', { n: w.modules.length, names: names(w.modules, lang, modules) })}</span>
      <span className="muted small">{w.last_run ? t('watch.last', { time: formatTs(w.last_run, tz) }) : t('watch.never')}</span>
      {missed.length > 0 && (
        <div className="missed small"><span className="warn-text">{t('watch.missed', { n: missed.length })}</span>
          <ul>{missed.map((m, i) => { const why = reason(m.code, t); return <li key={`${m.module}-${i}`}>{visible(moduleTitle(m.module, lang, modules))}{why && <span className="muted"> · {why}</span>}</li>; })}</ul></div>
      )}
      {waiting.length > 0 && <span className="small wrap">{t('watch.waiting', { names: waiting.slice(0, 5).map((id) => visible(splitId(id).value)).join(', ') + (waiting.length > 5 ? ` +${waiting.length - 5}` : '') })}</span>}
    </>
  );
}

function WatchButtons({ caseName, w, onRun, reload }) {
  const { t } = useT();
  const [err, setErr] = useState(null);
  const act = async (work) => {
    setErr(null);
    try { await work(); reload(); } catch (x) { setErr(problem(x, t)); }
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
      <button type="button" className="btn secondary small" onClick={() => onRun(w)} aria-label={`${t('watch.now')}: ${item}`}>{t('watch.now')}</button>
      <button type="button" className="btn ghost small" onClick={stop} aria-label={`${t('watch.stop')}: ${item}`}>{t('watch.stop')}</button>
      {err && <span className="inline-error small" role="alert">{visible(err)}</span>}
    </span>
  );
}

/** In the details of an item that is watched. */
export function WatchBox({ caseName, w, modules, busy, onRun, reload, onShowChanges, tz }) {
  const { t } = useT();
  return (
    <section className="watch-box" id={`watch-${w.id}`} tabIndex={-1} aria-label={t('watch.watched')}>
      <strong>{t('watch.watched')}</strong>
      <LastCheck w={w} modules={modules} tz={tz} />
      <div className="row"><WatchButtons caseName={caseName} w={w} onRun={onRun} reload={reload} /></div>
      <div>
        <button type="button" className="btn ghost small" onClick={onShowChanges}>{t('watch.show')}{w.unseen > 0 && <span className="count-badge">{w.unseen}</span>}</button></div>
    </section>
  );
}

/** Label of an attribute ("rdap.status"): our word when there is one, else the name the source uses. */
function attrLabel(attr, t) {
  const last = String(attr || '').split('.').at(-1);
  const k = `fact.${{ expiration: 'expires', registration: 'registered', 'last changed': 'lastChanged', registrar_iana_id: 'registrarId' }[last] || last}`;
  return t(k) === k ? visible(last.replace(/_/g, ' ')) : t(k);
}

function Change({ c, watched, graph, onSelect }) {
  const { t, lang } = useT();
  const s = subject(c.subject, graph.nodes);
  const link = s.src ? s : tie(s.id, watched, c.role, graph.edges);      // what it was to the watched item
  const role = link && <span className="muted small">{relationLabel(link.kind, t, link.role)}</span>;
  const chip = (id) => {
    const { type, value } = splitId(id);
    const node = graph.nodes.get(id);
    return <span className="row tight"><EntityChip type={type} value={node?.value || value} max={60} onClick={node ? () => onSelect(id) : undefined} />{!link && <span className="muted small"> {typeLabel(type, lang)}</span>}</span>;
  };
  return (
    <li className={`change change-${KINDS.includes(c.kind) ? c.kind : 'changed'}`}>
      <span className="change-kind">{t(`chg.${c.kind}`)}</span>
      <div className="change-text">
        {link ? <div className="change-link">{(s.src || link.src !== watched) && chip(link.src)} {role} {chip(link.dst)}</div> : <div>{chip(s.id)}</div>}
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
export function ChangesView({ caseName, version, modules, graph, watches, busy, onRun, onSelect, onSeen, onSettings, tz }) {
  const { t, lang } = useT();
  const [kind, setKind] = useState('');
  const [days, setDays] = useState(0);
  const [from] = useState(() => Date.now() / 1000);
  const [auto, setAuto] = useState(null);
  useEffect(() => { api.get('/api/watch/auto').then(setAuto).catch(() => {}); }, []);
  const { data, error, retry } = useLoad(`${path.changes(caseName)}?since=${days ? Math.floor(from - days * DAY) : 0}`, [version]);
  const newest = Math.max(0, ...(data || []).map((c) => Number(c.id) || 0));
  const unseen = watches.list.some((w) => w.unseen > 0);
  useEffect(() => {
    if (newest && unseen) api.post(path.changesSeen(caseName), { up_to: newest }).then(onSeen).catch(() => {});
  }, [caseName, newest, unseen, onSeen]);
  const counts = (k) => (data || []).filter((c) => c.kind === k).length;
  const checks = byCheck((data || []).filter((c) => !kind || c.kind === kind));
  if (error) return <LoadError text={t('chg.loadFailed')} why={error} retry={retry} />;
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
                  <LastCheck w={w} modules={modules} tz={tz} /></div>
                <WatchButtons caseName={caseName} w={w} onRun={onRun} reload={watches.reload} />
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
        {!data ? <div className="skeleton block" /> : checks.length === 0 ? <p className="muted">{t(watches.list.some((w) => !w.last_run) && !watches.list.some((w) => w.last_run) && !data.length ? 'chg.notYet' : 'chg.none')}</p> : (
          <ol className="plain check-list">
            {checks.map((g) => (
              <li key={`${g.run_id}|${g.watch_id}`} className="check-group">
                <h3>{t('chg.check', { time: formatTs(g.ts, tz), item: middle(splitId(g.entity_id).value, 50) })}</h3>
                <ul className="plain">{g.items.map((c) => <Change key={c.id} c={c} watched={g.entity_id} graph={graph} onSelect={onSelect} />)}</ul>
                <p className="muted small">{t('chg.by', { names: names(g.modules, lang, modules) })}</p>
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
      {st?.scheduled && <p>{st.scheduled.items ? t('auto.scope', { n: st.scheduled.items, c: st.scheduled.cases }) : t('auto.scopeNone')}</p>}
      <p className="muted">{t('auto.notice')}</p>
      {st && !st.available && <p className="warn-text" role="status">{t('auto.unavailable')}</p>}
      {err && <p className="inline-error" role="alert">{t('auto.failed')}</p>}
    </div>
  );
}
