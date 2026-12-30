import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { api, path } from '../lib/api.js';
import { guideState, useGuides, useTicks } from '../lib/guides.js';
import { problem } from '../lib/errors.js';
import { useT } from '../lib/i18n.js';
import { middle } from '../lib/safe.js';
import '../lib/strings-pages.js';
import { typeLabel } from '../lib/visual.js';
import { Dialog, EntityIcon } from './common.jsx';
import { NewItemFields, saveNewItem, typable, useNewItem } from './NewItem.jsx';

/** Contract G1: a guide is a list to follow. Its buttons open a place, filled in; they start nothing. */
export function GuidesPage({ id, ...props }) {
  const { t, lang } = useT();
  const { list, error, loading } = useGuides(lang);
  const ticks = useTicks(props.caseName);
  if (loading) return <div className="page" aria-busy="true"><h1>{t('guide.title')}</h1><div className="skeleton block" /></div>;
  if (error || !list.length) return <div className="page"><h1>{t('guide.title')}</h1><p className="error-state" role="alert">{t('guide.none')}</p></div>;
  const guide = list.find((g) => g.id === id);
  return guide ? <Guide key={id} guide={guide} ticks={ticks} {...props} /> : <GuideList list={list} ticks={ticks} gone={!!id} {...props} />;
}

function Progress({ guide, ticks }) {
  const { t } = useT();
  const { n, total } = guideState(guide, ticks);
  return (
    <span className="guide-progress"><progress max={total} value={n} aria-hidden="true" />
      <span className="small">{n === total ? `✓ ${t('guide.finished')}` : t('guide.progress', { done: n, total })}</span></span>
  );
}

function GuideList({ list, ticks, gone, caseName, onOpen }) {
  const { t } = useT();
  return (
    <div className="page page-narrow">
      <h1>{t('guide.title')}</h1>
      <p className="muted">{t('guide.hint')}</p>
      {gone && <p className="banner warn" role="status">{t('guide.gone')}</p>}
      <ul className="guide-cards">
        {list.map((g) => {
          const mine = ticks.ticks?.[g.id];
          return (
            <li key={g.id}>
              <button type="button" className="card guide-card" data-guide={g.id} onClick={() => onOpen(g.id)}>
                <span className="guide-icons">{g.start_types.slice(0, 3).map((x) => <EntityIcon key={x} type={x} size={18} />)}</span>
                <strong>{g.title}</strong>
                <span className="muted small guide-about">{g.about}</span>
                {caseName && guideState(g, mine).n > 0 ? <Progress guide={g} ticks={mine} /> : <span className="muted small">{t('guide.steps', { n: g.steps.length })}</span>}
              </button>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

function actionLabel(a, t, lang) {
  if (a.kind === 'run') return t('guide.act.run', { type: typeLabel(a.type, lang) });
  if (a.kind === 'tools') return t('guide.act.tools', { group: t(`group.${a.group}`) });
  return t(`guide.act.${a.kind}`);
}
const KINDS = ['add_file', 'run', 'tools', 'findings', 'note', 'report'];
const IN_CASE = ['findings', 'note', 'report'];

function Guide({ guide, backTo, ticks, caseName, caseTitle, nodes, selected, onOpen, onAction, onNewCase, onNoted, toast }) {
  const { t, lang } = useT();
  const [note, setNote] = useState(false);
  const [failed, setFailed] = useState(null);
  const head = useRef(null);
  const base = useId();
  // the button that was pressed is gone; coming back from a step: to that step, not to the top
  useEffect(() => {
    const step = guide.steps.some((s) => s.id === backTo) && document.getElementById(`${base}${backTo}-h`);
    (step || head.current)?.focus();
    if (step) step.closest('li').scrollIntoView?.({ block: 'center' });
  }, []);                     // eslint-disable-line react-hooks/exhaustive-deps
  const mine = ticks.ticks?.[guide.id];
  const { next } = guideState(guide, mine);
  const tick = async (step, done) => {
    setFailed(null);
    try { await ticks.tick(guide.id, step, done); } catch { setFailed(step); }
  };
  const act = (a, step) => {
    if (!caseName && IN_CASE.includes(a.kind)) onNewCase(guide.title);
    else if (a.kind === 'note') setNote(true);
    else onAction(guide, a, step);
  };
  return (
    <div className="page guide">
      <button type="button" className="btn ghost small guide-all" onClick={() => onOpen('')}><span aria-hidden="true">←</span> {t('guide.all')}</button>
      <h1 ref={head} tabIndex={-1}>{guide.title}</h1>
      <p>{guide.about}</p>
      {guide.warning && <p className="banner warn guide-warning"><span aria-hidden="true">⚠</span> <span>{guide.warning}</span></p>}
      <div className="guide-case">
        {caseName ? <><Progress guide={guide} ticks={mine} /><span className="muted small">{t('guide.inCase', { title: middle(caseTitle || caseName, 50) })}</span></>
          : <><span className="muted small">{t('guide.noCase')}</span>
            <button type="button" className="btn secondary small" onClick={() => onNewCase(guide.title)}>{t('guide.newCase')}</button></>}
      </div>
      <ol className="guide-steps">
        {guide.steps.map((s, i) => {
          const done = !!mine?.[s.id]?.done;
          return (
            <li key={s.id} className={`guide-step ${done ? 'done' : ''} ${caseName && next === s.id ? 'next' : ''}`} aria-current={caseName && next === s.id ? 'step' : undefined}>
              <input type="checkbox" checked={done} disabled={!caseName || !ticks.ticks} aria-label={t('guide.done', { title: s.title })}
                aria-describedby={`${base}${s.id}`} onChange={(e) => tick(s.id, e.target.checked)} />
              <div className="guide-step-text">
                <h2 id={`${base}${s.id}-h`} tabIndex={-1}><span className="muted small">{t('guide.step', { i: i + 1 })}</span> {s.title}</h2>
                <p id={`${base}${s.id}`}>{s.help}</p>
                {failed === s.id && <p className="inline-error small" role="alert">{t('guide.tickFailed')}</p>}
              </div>
              {KINDS.includes(s.action?.kind) && <button type="button" className={`btn small ${caseName && next === s.id ? 'primary' : 'secondary'}`}
                onClick={() => act(s.action, s.id)}>{actionLabel(s.action, t, lang)}</button>}
            </li>
          );
        })}
      </ol>
      {note && <NoteDialog caseName={caseName} nodes={nodes} selected={selected} likely={guide.start_types} onClose={() => setNote(false)}
        onSaved={() => { setNote(false); toast(t('gnote.saved'), 'ok'); onNoted(); }} />}
    </div>
  );
}

const MAX_CHOICES = 500;
/** What the investigator added first, then the rest (an AI types things in too: only the trust tells); fingerprints are not something to write about. */
export function noteItems(nodes) {
  const mine = (n) => (n.trust === 'analyst' ? 0 : 1);
  return [...(nodes?.values?.() || [])].filter((n) => n.type !== 'hash').sort((a, b) => mine(a) - mine(b)).slice(0, MAX_CHOICES);
}

const NEW = '+';

/** A note always belongs to an item. A guide often starts with one, so the item can be made here too. */
export function NoteDialog({ caseName, nodes, selected, likely, onClose, onSaved }) {
  const { t, lang } = useT();
  const items = useMemo(() => noteItems(nodes), [nodes]);
  const [id, setId] = useState(() => (items.some((n) => n.id === selected) ? selected : items[0]?.id || NEW));
  const [text, setText] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const made = useNewItem(typable(likely));
  const ready = !!text.trim() && (id !== NEW || made.ready);
  const save = async (e) => {
    e.preventDefault();
    if (busy || !ready) return;
    setBusy(true);
    setErr('');
    try {
      if (id === NEW) await saveNewItem(caseName, made, { note: text }, t);
      else await api.post(path.note(caseName, id), { text }).catch((x) => { throw new Error(t('gnote.failed', { msg: problem(x, t) })); });
      onSaved();
    } catch (x) {
      setErr(x.message);
      setBusy(false);
    }
  };
  return (
    <Dialog title={t('gnote.title')} onClose={onClose}
      footer={<><button type="button" className="btn secondary" onClick={onClose}>{t('common.cancel')}</button>
        <button type="submit" form="guide-note" className="btn primary" disabled={busy || !ready}>{t('common.save')}</button></>}>
      <form id="guide-note" className="form" onSubmit={save}>
        {items.length > 0 && <><label htmlFor="gn-item">{t('gnote.item')}</label>
          <select id="gn-item" className="input" value={id} onChange={(e) => setId(e.target.value)}>
            {items.map((n) => <option key={n.id} value={n.id}>{typeLabel(n.type, lang)}: {middle(n.value, 60)}</option>)}
            <option value={NEW}>{t('gnote.new')}</option>
          </select></>}
        {id === NEW && <NewItemFields item={made} id="gn" label={t('gnote.about')} autoFocus={!items.length} />}
        <label htmlFor="gn-text">{t('gnote.text')}</label>
        <textarea id="gn-text" className="input" rows={5} maxLength={20000} value={text} data-autofocus={items.length > 0 || undefined} onChange={(e) => setText(e.target.value)} aria-describedby="gn-hint" />
        <p id="gn-hint" className="muted small">{t('gnote.hint')}</p>
        {err && <p className="inline-error" role="alert">{err}</p>}
      </form>
    </Dialog>
  );
}
