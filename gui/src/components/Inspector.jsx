import { useEffect, useRef, useState } from 'react';
import { byAi } from '../lib/ainotes.js';
import { api, path } from '../lib/api.js';
import { facts, fingerprints, nextLinks, profileOf, sunTable } from '../lib/attrs.js';
import { defaultCountry } from '../lib/countries.js';
import { draftKey, useDraftOf } from '../lib/drafts.js';
import { problem } from '../lib/errors.js';
import { useT } from '../lib/i18n.js';
import { codesOf, distanceOf, framesOf, fromSender, listed, ocrLangsOf, signatureOf } from '../lib/media.js';
import { moduleTitle } from '../lib/modules.js';
import { cameAlong, formatTs, hasInvisible, idnInfo, jsonText, visible } from '../lib/safe.js';
import { MONO_TYPES, typeLabel } from '../lib/visual.js';
import { AiNote } from './AiNotes.jsx';
import { ActorBadge, Certainty, CertaintyNotes, CopyButton, EntityChip, EntityIcon, HashText, StateIcon, TrustBadge } from './common.jsx';
import { incomingLabel, relationLabel } from './Graph.jsx';
import { CountrySelect } from './Omni.jsx';
import { Profile } from './Profile.jsx';
import { GoneMark, WatchBox } from './Watch.jsx';

const NO_CHECKS = [];
const isUrlish = (v) => /^https?:\/\//i.test(String(v));

function RawValue({ value }) {
  if (value !== null && typeof value === 'object') return <pre className="mono attr-json">{jsonText(value, 4000)}</pre>;
  return <span className="mono wrap">{visible(value)}</span>;
}

/** Preview made by the backend in its sandbox; nothing is shown when there is none. */
function Thumbnail({ src, name }) {
  const { t } = useT();
  const [ok, setOk] = useState(true);
  useEffect(() => setOk(true), [src]);
  return ok ? <img className="thumb" src={src} alt={t('insp.preview', { name })} onError={() => setOk(false)} /> : null;
}

/** Pictures out of a video, each with its time. */
function Frames({ caseName, frames, onSelect }) {
  const { t } = useT();
  return (
    <section aria-labelledby="frames-h">
      <h3 id="frames-h">{t('frames.title', { n: frames.length })}</h3>
      <ul className="frames">{frames.map((f) => <li key={f.id}><Frame caseName={caseName} f={f} onSelect={onSelect} /></li>)}</ul>
      <p className="muted small">{t('frames.hint')}</p>
    </section>
  );
}
function Frame({ caseName, f, onSelect }) {
  const { t } = useT();
  const [ok, setOk] = useState(true);
  return (
    <button type="button" className="frame" onClick={() => onSelect(f.id)} aria-label={t('frames.open', { time: f.label })} title={f.code}>
      {ok ? <img src={path.thumbnail(caseName, f.id)} alt="" loading="lazy" onError={() => setOk(false)} /> : <span className="frame-none" aria-hidden="true"><EntityIcon type="image" size={20} /></span>}
      <span className="mono small" aria-hidden="true">{f.label}</span>
    </button>
  );
}

/** What is in the codes of a picture. Only text: a web address in a code is an item of its own, with the usual question before it opens. */
function Codes({ codes, sender }) {
  const { t } = useT();
  return (
    <section aria-labelledby="codes-h">
      <h3 id="codes-h">{t('codes.title', { n: codes.length })} <TrustBadge trust="untrusted" /></h3>
      {sender ? <SenderLine /> : <p className="muted small">{t('codes.hint')}</p>}
      <ul className="plain codes">{codes.map((c, i) => (
        <li key={i}>
          <span className="small">{c.format}{!c.secret && ` · ${t(`codes.kind.${c.kind}`)}`}</span>
          {c.text && <pre className="mono code-text" tabIndex={c.text.length > 300 ? 0 : undefined}>{c.text}</pre>}
          {c.network && <p className="mono wrap">{c.network}{c.security && ` (${c.security})`}</p>}
          {c.secret && <p className="warn-text small">{t('codes.secret', { kind: t(`codes.kind.${c.kind}`) })}</p>}
          {c.kind === 'wifi' && <p className="muted small">{t('codes.wifi')}</p>}
          {c.hidden && <p className="warn-text small">{t('codes.hidden')}</p>}
          {c.cut && <p className="muted small">{t('codes.cut')}</p>}
        </li>))}</ul>
    </section>
  );
}

/** In place of a result that came with an imported case. */
function SenderLine() {
  const { t } = useT();
  return <p className="sig-line"><StateIcon state="unknown" /> <span className="wrap">{t('media.fromSender')}</span></p>;
}

function SignatureResult({ sig, sender }) {
  const { t } = useT();
  return (
    <section aria-labelledby="sig-h">
      <h3 id="sig-h">{t('sig.title')}</h3>
      {sender ? <SenderLine /> : <p className="sig-line"><StateIcon state={sig.state} /> <span className="wrap">{sig.text}</span></p>}
      {!sender && sig.more.length > 0 && <p className="muted small wrap">{sig.more.join(' ')}</p>}
    </section>
  );
}

function LinkButtons({ links, onOpen }) {
  const { t } = useT();
  return (
    <div className="link-buttons">
      {links.map((l) => <button key={l.url} type="button" className="btn secondary small" onClick={() => onOpen(l.url)}>{visible(l.label)}{l.manual ? ` (${t('insp.typeIt')})` : ''}…</button>)}
    </div>
  );
}

/** Sun and shadow through the day at this place (media.sun): what a shadow in a picture is compared with. */
function SunTable({ sun }) {
  const { t } = useT();
  const dir = (d) => t('sun.dir', { dir: t(`dir.${d.dir}`), deg: d.deg });
  const at = sun.at;
  return (
    <section className="sun" aria-labelledby="sun-h">
      <h3 id="sun-h">{t('sun.title')}</h3>
      <p>{t(sun.today ? 'sun.today' : 'sun.day', { date: sun.date })} <span className="muted small">{t(sun.guessed ? 'sun.zoneGuessed' : 'sun.zone', { zone: sun.zone })}</span></p>
      {at && <p className="sun-at">{at.up ? t('sun.at', { time: at.time, sun: dir(at.sun), height: at.height }) : t('sun.atDown', { time: at.time })}
        {at.shadow && ` ${t('sun.atShadow', { shadow: dir(at.shadow), length: at.length })}`}</p>}
      {sun.rows.length === 0 ? <p className="muted">{t('sun.never')}</p> : (
        <table className="sun-table"><thead><tr>{['time', 'sun', 'height', 'shadow', 'length'].map((k) => <th key={k} scope="col">{t(`sun.col.${k}`)}</th>)}</tr></thead>
          <tbody>{sun.rows.map((r) => (
            <tr key={r.time}><th scope="row">{r.time}</th><td>{dir(r.sun)}</td><td>{r.height}°</td><td>{r.shadow ? dir(r.shadow) : '—'}</td>
              <td>{r.length ? t('sun.times', { n: r.length }) : '—'}</td></tr>))}</tbody></table>)}
      <p className="muted small">{t('sun.hint')}</p>
    </section>
  );
}

function PhoneCountry({ ent, phoneCountry, onCountry, onRun, busy }) {
  const { t, lang } = useT();
  const country = phoneCountry || defaultCountry(lang);
  return (
    <div className="banner warn">
      <CountrySelect id="insp-country" value={country} onChange={onCountry} />
      <button type="button" className="btn secondary small" disabled={busy}
        onClick={() => onRun({ input: ent.value, type: 'phone', options: { phone_country: country } })}>{t('phone.again')}</button>
    </div>
  );
}

function warnings(ent, t) {
  const a = ent.attrs || {};
  const out = [];
  const host = ent.type === 'email' ? ent.value.split('@').pop() : ent.type === 'domain' ? ent.value : '';
  if (a.ai_generated) out.push([t('insp.ai'), a.ai_generated.tool].filter(Boolean).map(visible).join(' · '));
  if (a.match) out.push(t('insp.candidate'));
  if (a.type_mismatch) out.push(t('finding.type_mismatch'));
  if (a.disposable === true) out.push(t('insp.disposable'));
  if (host && idnInfo(host).mixedScript) out.push(t('insp.mixed'));
  if (hasInvisible(ent.value)) out.push(t('insp.invisible'));
  return out;
}

/** Order (ux D2): value and who added it, actions, warnings, what was found, what to try next,
 *  fingerprints, evidence, connections, notes, raw values. */
export function Inspector({ caseName, entityId, version, modules, onSelect, onPivot, onRun, busy, onOpenExternal, onShowEvidence,
  phoneCountry, onPhoneCountry, watches, onWatch, onWatchRun, onShowChanges, onOcrLangs, imported, onRemove, onShowOnMap, failed = NO_CHECKS, onRetry, tz }) {
  const { t, lang } = useT();
  const [ent, setEnt] = useState(null);
  const [state, setState] = useState('empty');
  const [note, setNote, noteSaved] = useDraftOf(draftKey('note', caseName, entityId));      // kept when another item is chosen
  const [stateErr, setStateErr] = useState('');
  const [noteErr, setNoteErr] = useState('');
  const [reload, setReload] = useState(0);
  const noteRef = useRef(null);
  const notesRef = useRef(null);

  useEffect(() => { setNoteErr(''); setEnt(null); }, [caseName, entityId]);
  useEffect(() => {
    if (!caseName || !entityId) { setState('empty'); setEnt(null); return undefined; }
    const ctl = new AbortController();
    setState('loading');
    api.get(path.entity(caseName, entityId), { signal: ctl.signal })
      .then((d) => { setEnt(d); setState('ok'); })
      .catch((e) => { if (e.name !== 'AbortError') { setState(e.status === 404 ? 'notfound' : 'error'); setStateErr(problem(e, t)); } });
    return () => ctl.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [caseName, entityId, version, reload]);

  if (state === 'empty') return <p className="muted pad">{t('insp.empty')}</p>;
  if (state === 'loading' && !ent) return <div className="pad"><div className="skeleton line" /><div className="skeleton line" /></div>;
  if (state === 'notfound') return <p className="muted pad">{t('insp.notFound')}</p>;
  if (state === 'error' || !ent) {
    return <div className="pad" role="alert"><p className="inline-error">{t('insp.loadFailed')} {stateErr}</p>
      <button type="button" className="btn secondary small" onClick={() => setReload((x) => x + 1)}>{t('common.retry')}</button></div>;
  }

  const attrs = ent.attrs || {};
  const idn = ent.type === 'domain' || ent.type === 'email' ? idnInfo(ent.type === 'email' ? ent.value.split('@').pop() : ent.value) : null;
  const known = facts(ent, t, lang);
  const warn = warnings(ent, t);
  const sun = ent.type === 'geo' ? sunTable(ent) : null;
  const more = Object.keys(attrs).some((k) => !k.endsWith('_links') && k !== 'catalog_tools');
  const { links, tools } = nextLinks(attrs);
  const prints = fingerprints(attrs);
  const evidence = [...new Map((ent.evidence || []).map((e) => [e.sha256, e])).values()];
  const notes = ent.notes || [];
  const codes = codesOf(attrs);
  const sig = signatureOf(attrs, t);
  const read = ocrLangsOf(attrs, t);
  const frames = framesOf(ent);
  const relations = listed(ent);
  const shows = profileOf(attrs);
  const profile = Object.values(shows).some((x) => x.length > 0);
  const special = profile || sun || sig || codes.length > 0 || frames.length > 0;       // has a part of its own below
  const relGroups = {};
  for (const r of relations) {
    (relGroups[(r.src === ent.id ? relationLabel : incomingLabel)(r.kind, t, r.attrs?.role)] ||= []).push(r);
  }
  const gone = watches?.gone || {};
  const noCountry = ent.type === 'phone' && attrs.phone?.valid === false && !attrs.phone.e164;
  const addNote = async (e) => {
    e.preventDefault();
    if (!note.trim()) return;
    try {
      await api.post(path.note(caseName, ent.id), { text: note });
      noteSaved(note);
      setNoteErr('');
      setReload((x) => x + 1);
    } catch (x) { setNoteErr(problem(x, t)); }
  };
  const watched = (watches?.list || []).filter((w) => w.entity_id === ent.id);
  const writeNote = () => { notesRef.current.open = true; noteRef.current?.focus(); };

  return (
    <div className="inspector">
      <div className="insp-head">
        <EntityIcon type={ent.type} size={20} />
        <span className="insp-type">{typeLabel(ent.type, lang)}</span>
        {ent.trust === 'analyst' && <TrustBadge trust="analyst" theirs={cameAlong(ent, imported)} />}
      </div>
      <div className="insp-value">
        <span className={MONO_TYPES.has(ent.type) ? 'mono wrap' : 'wrap'}>{visible(ent.value)}</span>
        <CopyButton value={ent.value} />
      </div>
      {gone[ent.id] && <p className="gone-line"><GoneMark gone={gone[ent.id]} modules={modules} tz={tz} /></p>}
      {idn?.isIdn && <p className="muted small mono">{t('insp.idn', { ascii: idn.ascii })}</p>}
      <div className="row">
        <button type="button" className="btn primary small" onClick={() => onPivot(ent.id)} aria-keyshortcuts="P">{t('insp.pivot')}</button>
        <button type="button" className="btn secondary small" onClick={writeNote}>{t('insp.note')}</button>
        {watches && !watched.length && !['file', 'image'].includes(ent.type) && <button type="button" className="btn secondary small" onClick={() => onWatch(ent.id)}>{t('watch.add')}</button>}
        {isUrlish(ent.value) && <button type="button" className="btn secondary small" onClick={() => onOpenExternal(ent.value)}>{t('common.open')}</button>}
        {ent.type === 'geo' && onShowOnMap && <button type="button" className="btn secondary small" onClick={() => onShowOnMap(ent.id)}>{t('insp.onMap')}</button>}
      </div>
      {failed.length > 0 && onRetry && <div className="row failed-here"><StateIcon state="attention" /><span className="small">{t('insp.failed', { n: failed.length })}</span>
        <button type="button" className="btn secondary small" onClick={() => onRetry(ent.id, failed.map((f) => f.params?.module || f.module))}>{t(failed.length > 1 ? 'find.retryAll' : 'find.retry')}</button></div>}
      {watched.map((w) => <WatchBox key={w.id} caseName={caseName} w={w} modules={modules} busy={busy} onRun={onWatchRun} reload={watches.reload}
        onShowChanges={onShowChanges} tz={tz} />)}
      {warn.length > 0 && <div className="warn-chips">{warn.map((w) => <span key={w} className="warn-chip">{w}</span>)}</div>}
      {noCountry && <PhoneCountry ent={ent} phoneCountry={phoneCountry} onCountry={onPhoneCountry} onRun={onRun} busy={busy} />}
      {ent.type === 'image' && (attrs.path || attrs.role === 'video_frame') && <Thumbnail src={path.thumbnail(caseName, ent.id)} name={visible(ent.value)} />}
      {frames.length > 0 && <Frames caseName={caseName} frames={frames} onSelect={onSelect} />}

      {(known.length > 0 || !special) && <h3>{t('insp.attrs')} {known.length > 0 && <TrustBadge trust="untrusted" />}</h3>}
      {known.length === 0 ? !special && <p className="muted">{t(more ? 'insp.onlyRaw' : 'insp.nothing')}</p> : (
        <table className="attrs"><tbody>
          {known.map((f) => (
            <tr key={f.key || f.label}><th scope="row" className="muted">{f.key ? t(`fact.${f.key}`) : visible(f.label)}</th>
              <td className="wrap">{visible(f.value)}</td></tr>
          ))}
        </tbody></table>
      )}
      {(read || attrs.ocr_text) && <p className="small ocr-used">{read && <span>{t('ocr.used', { names: read })} </span>}
        {onOcrLangs && <button type="button" className="link-btn underlined" onClick={onOcrLangs}>{t('ocr.change')}</button>}</p>}
      {profile && <Profile key={ent.id} shows={shows} onOpen={onOpenExternal} />}
      {sun && <SunTable sun={sun} />}
      {sig && <SignatureResult sig={sig} sender={fromSender(ent, attrs.c2pa)} />}
      {codes.length > 0 && <Codes codes={codes} sender={fromSender(ent, codes.find((c) => c.checked_here === false))} />}

      {(links.length > 0 || tools.length > 0 || attrs.reverse_image_links?.note) && (
        <>
          <h3>{t('insp.next')}</h3>
          {links.length > 0 && <><LinkButtons links={links} onOpen={onOpenExternal} /><p className="muted small">{t('insp.linkNote')}</p></>}
          {ent.type === 'image' && links.length === 0 && <p className="small">{t('insp.noUpload')}</p>}
          {tools.length > 0 && <details><summary>{t('insp.tools', { n: tools.length })}</summary><LinkButtons links={tools} onOpen={onOpenExternal} /></details>}
        </>
      )}

      <div className="insp-more">
        {prints.length > 0 && (
          <details><summary>{t('insp.fingerprints', { n: prints.length })}</summary>
            <dl className="kv">{prints.map(([k, v]) => <div key={k} className="kv-row"><dt>{k}</dt><dd><HashText sha={v} /></dd></div>)}</dl></details>
        )}
        {evidence.length > 0 && (
          <details><summary>{t('insp.evidence', { n: evidence.length })}</summary>
            <ul className="plain">
              {evidence.map((ev) => (
                <li key={ev.sha256}><button type="button" className="link-btn" title={ev.sha256} onClick={() => onShowEvidence(ev.sha256)}>{moduleTitle(ev.module, lang, modules)}</button>
                  <span className="muted small"> · {formatTs(ev.retrieved_at, tz)}</span></li>
              ))}
            </ul></details>
        )}
        {relations.length > 0 && (
          <details open><summary>{t('insp.relations', { n: relations.length })}</summary>
            {Object.entries(relGroups).map(([label, rels]) => (
              <div key={label} className="rel-group"><span className="muted small">{label}</span>
                <ul className="plain">
                  {rels.slice(0, 100).map((r) => {
                    const other = r.src === ent.id ? r.dst : r.src;
                    const [ty, ...rest] = other.split(':');
                    return <li key={r.id}><EntityChip type={ty} value={rest.join(':')} onClick={() => onSelect(other)} />{distanceOf(r) !== null && <span className="muted small"> {t('alike.distance', { n: distanceOf(r) })}</span>}{r.attrs?.messages > 0 && <span className="muted small"> {t('rel.messages', { n: r.attrs.messages })}</span>} <Certainty r={r} /> <GoneMark gone={gone[r.id]} link modules={modules} tz={tz} /></li>;
                  })}
                </ul>{rels.some((r) => r.attrs?.role === 'looks_alike') && <p className="muted small">{t('alike.note')}</p>}</div>
            ))}<CertaintyNotes rels={Object.values(relGroups).flatMap((rels) => rels.slice(0, 100))} imported={imported} /></details>
        )}
        <details ref={notesRef} open={notes.length > 0 || !!note}><summary>{t('insp.notes', { n: notes.length })}</summary>
          <ul className="plain">
            {notes.map((n) => (byAi(n.actor) ? <AiNote key={n.id || n.ts} note={n} onOpen={onOpenExternal} tz={tz} /> :
              <li key={n.id || n.ts} className="note"><span className="muted small">{formatTs(n.ts, tz)}</span>{String(n.actor).startsWith('imported:') && <> <ActorBadge actor={n.actor} /></>}<p className="wrap">{visible(n.text)}</p></li>
            ))}
          </ul>
          <form onSubmit={addNote} className="note-form">
            <label className="sr-only" htmlFor="note-text">{t('insp.addNote')}</label>
            <textarea id="note-text" ref={noteRef} className="input" rows={2} maxLength={20000} value={note}
              placeholder={t('insp.notePlaceholder')} onChange={(e) => setNote(e.target.value)} />
            <button type="submit" className="btn secondary small" disabled={!note.trim()}>{t('insp.addNote')}</button>
            {noteErr && <p className="inline-error small" role="alert">{t('insp.noteFailed')} {noteErr}</p>}
          </form></details>
        <details><summary>{t('insp.raw')}</summary>
          <table className="attrs"><tbody>
            {Object.entries(attrs).map(([k, v]) => <tr key={k}><th scope="row" className="muted">{visible(k)}</th><td><RawValue value={v} /></td></tr>)}
            <tr><th scope="row" className="muted">{t('insp.sources')}</th><td className="mono wrap">{(ent.sources || []).map((m) => (m === 'ai' ? moduleTitle(m, lang) : visible(m))).join(', ') || '—'}</td></tr>
            <tr><th scope="row" className="muted">{t('insp.firstSeen')}</th><td>{formatTs(ent.first_seen, tz)}</td></tr>
            <tr><th scope="row" className="muted">{t('insp.lastSeen')}</th><td>{formatTs(ent.last_seen, tz)}</td></tr>
          </tbody></table></details>
        {onRemove && <button type="button" className="btn ghost small remove-item" onClick={() => onRemove(ent.id)}>{t('remove.button')}</button>}
      </div>
    </div>
  );
}
