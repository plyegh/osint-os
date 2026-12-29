// What an AI concluded about the items of a case. It is never shown as a word of the investigator, and never as checked.
import { useEffect, useRef, useState } from 'react';
import { aiProgram, cameWithFile, CERTAINTY, readAiNote } from '../lib/ainotes.js';
import { api, path } from '../lib/api.js';
import { problem } from '../lib/errors.js';
import { entityName } from '../lib/findings.js';
import { useT } from '../lib/i18n.js';
import { formatTs, middle, visible } from '../lib/safe.js';
import { typeLabel } from '../lib/visual.js';
import { EntityIcon, LoadError } from './common.jsx';

const NONE = { items: [], total: 0, summaryAt: 0, others: new Set(), refused: [], error: null };
const LOOK_EVERY = 10_000;
const rows = (v) => (Array.isArray(v) ? v : []);
const stateOf = (d) => `${Number(d?.total) || 0} ${Number(d?.summary_at) || 0}`;

/** AI notes of the case: {items, total, summaryAt, others, refused, error, retry}; `refused`: settings that the program beside the case was missing; `others`: items that an AI last judged to be somebody else.
 *  An AI beside the window writes without a word to this page, so the number and the time of the summary are looked at again; `onNew`: one of them is another. */
export function useAiNotes(caseName, version, onNew) {
  const [st, setSt] = useState(NONE);
  const [n, setN] = useState(0);
  const known = useRef(null);
  const tell = useRef(onNew);
  tell.current = onNew;
  useEffect(() => { known.current = null; setSt(NONE); }, [caseName]);
  useEffect(() => {
    if (!caseName) return undefined;
    const ctl = new AbortController();
    api.get(path.aiNotes(caseName), { signal: ctl.signal })
      .then((d) => {
        known.current = stateOf(d);
        setSt({ items: rows(d?.items), total: Number(d?.total) || 0, summaryAt: Number(d?.summary_at) || 0, others: new Set(rows(d?.someone_else)), refused: rows(d?.refused), error: null });
      })
      .catch((e) => { if (e.name !== 'AbortError') setSt((s) => ({ ...s, error: e })); });
    return () => ctl.abort();
  }, [caseName, version, n]);
  useEffect(() => {
    if (!caseName) return undefined;
    const ctl = new AbortController();
    const id = setInterval(() => {
      if (document.hidden || known.current === null) return;
      api.get(`${path.aiNotes(caseName)}?limit=1`, { signal: ctl.signal }).then((d) => {
        const now = stateOf(d);
        const refused = rows(d?.refused);
        setSt((s) => (s.refused.join() === refused.join() ? s : { ...s, refused }));
        if (now === known.current) return;
        known.current = now;
        tell.current?.();
      }).catch(() => {});
    }, LOOK_EVERY);
    return () => { clearInterval(id); ctl.abort(); };
  }, [caseName]);
  return { ...st, retry: () => setN((x) => x + 1) };
}

/** How sure the AI said it is, in words. No green: it is a claim, not a check. */
export function SaidTag({ said }) {
  const { t } = useT();
  return said ? <span className={`said said-${said}`}>{t(`ainote.said.${said}`)}</span> : null;
}

/** The AI named an address as its source that nobody had opened or seen in the case (core/ai_notes.py). */
function Unseen() {
  const { t } = useT();
  return <span className="said said-weak">{t('ainote.unseen')}</span>;
}

/** Which program, whether it came with an imported case, when, and more. */
const about = (n, t, tz, ...more) => [aiProgram(n.actor), cameWithFile(n.actor) && t('imported.before'), formatTs(n.ts, tz), ...more].filter(Boolean).join(' · ');

/** One note of an AI in the details of an item. */
export function AiNote({ note, onOpen, tz }) {
  const { t } = useT();
  const { said, parts } = readAiNote(note.text);
  return (
    <li className="note note-ai">
      <div className="note-head"><span className="actor-badge actor-ai">{t('ainote.by')}</span><SaidTag said={said} />
        <span className="muted small">{about(note, t, tz)}</span></div>
      {parts.map((p, i) => (p.url
        ? <div key={i}><button type="button" className="link-btn underlined small wrap note-source" onClick={() => onOpen(p.url)}>{visible(p.url)}…</button>{p.unseen && <> <Unseen /></>}</div>
        : <p key={i} className="wrap">{visible(p.text)}{p.unseen && <> <Unseen /></>}</p>))}
    </li>
  );
}

const FIRST = 3;
const LONG = 400;
const clip = (s) => (s.length > LONG ? `${s.slice(0, LONG)}…` : s);

function Row({ n, nodes, later, onSelect, tz }) {
  const { t, lang } = useT();
  const { parts } = readAiNote(n.text);
  const id = String(n.entity_id);
  const type = nodes.get(id)?.type || id.split(':')[0];
  const links = parts.filter((p) => p.url).length;
  return (
    <li className="ai-row">
      <span className="finding-icon"><EntityIcon type={type} size={16} /></span>
      <div className="finding-text">
        <button type="button" className="finding-title" onClick={() => onSelect(id)}><span className="sr-only">{typeLabel(type, lang)}: </span>{middle(entityName(id, nodes), 70)}</button>
        {later && <> <span className="said said-someone_else">{t('ainote.later')}</span></>}
        <p className="wrap">{visible(clip(parts.filter((p) => p.text && !p.unseen).map((p) => p.text).join('\n')))}</p>
        <p className="muted small">{about(n, t, tz, links > 0 && t('ainote.sources', { n: links }))}{parts.some((p) => p.unseen) && <> <Unseen /></>}</p>
      </div>
    </li>
  );
}

function Group({ said, list, notes, ...rest }) {
  const { t } = useT();
  const [all, setAll] = useState(false);
  const box = useRef(null);
  const title = <>{said ? <SaidTag said={said} /> : <span className="said">{t('ainote.said.none')}</span>} <span className="muted small">{list.length}</span></>;
  const body = <>
    <ul className="plain" ref={box}>{(all ? list : list.slice(0, FIRST)).map((n) => <Row key={n.id} n={n} later={said !== 'someone_else' && notes.others.has(n.entity_id)} {...rest} />)}</ul>
    {!all && list.length > FIRST && <button type="button" className="btn ghost small"
      onClick={() => { setAll(true); setTimeout(() => box.current?.children[FIRST]?.querySelector('button')?.focus(), 0); }}>{t('ainote.all', { n: list.length })}</button>}
  </>;
  return said === 'someone_else' ? <details className="ai-group"><summary>{title}</summary>{body}</details> : <div className="ai-group"><h3>{title}</h3>{body}</div>;
}

/** All conclusions of an AI in one place, above the findings. Nothing at all while there are none. */
export function AiNotesPanel({ notes, nodes, onSelect, tz }) {
  const { t } = useT();
  if (notes.error) return <LoadError text={t('ainote.failed')} why={problem(notes.error, t)} retry={notes.retry} />;
  if (!notes.items.length) return null;
  const groups = CERTAINTY.map((said) => [said, notes.items.filter((n) => readAiNote(n.text).said === said)]).filter(([, l]) => l.length);
  return (
    <section className="run-results ai-notes" aria-labelledby="ai-notes-h">
      <div className="run-results-head"><h2 id="ai-notes-h">{t('ainote.title')}</h2><span className="actor-badge actor-ai">{t('ainote.unchecked')}</span></div>
      <p className="muted small">{t('ainote.hint')}</p>
      {groups.map(([said, list]) => <Group key={said || 'none'} said={said} list={list} notes={notes} nodes={nodes} onSelect={onSelect} tz={tz} />)}
      {notes.total > notes.items.length && <p className="warn-text small">{t('ainote.cut', { n: notes.items.length, total: notes.total })}</p>}
    </section>
  );
}
