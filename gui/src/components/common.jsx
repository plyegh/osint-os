import { useEffect, useRef, useState } from 'react';
import { certainties, certaintyOf } from '../lib/certainty.js';
import { useT } from '../lib/i18n.js';
import { cameAlong, externalUrl, formatDay, middle, shortHash, visible } from '../lib/safe.js';
import { entityColorVar, entityIconUri, levelIconUri, MONO_TYPES, typeLabel } from '../lib/visual.js';

/** Icon from an SVG data URI, tinted via CSS mask (style set through CSSOM — CSP-safe). */
export function MaskIcon({ uri, size = 16, className = '' }) {
  return (
    <span aria-hidden="true" className={`mask-icon ${className}`}
      style={{ width: size, height: size, maskImage: `url("${uri}")`, WebkitMaskImage: `url("${uri}")` }} />
  );
}

/** Whether both ends of a connection name each other; nothing for one that does not say. */
export function Certainty({ r }) {
  const { t } = useT();
  const c = certaintyOf(r);
  return c ? <span className={`sure sure-${c}`}><span aria-hidden="true">{c === 'both_ways' ? '↔' : '→'}</span> {t(`sure.${c}`)}</span> : null;
}

/** What that means, once for each kind among `rels`. An imported case can say anything: then it is named as the sender's. */
export function CertaintyNotes({ rels, imported }) {
  const { t } = useT();
  const theirs = rels.some((r) => certaintyOf(r) && cameAlong({ first_seen: r.ts }, imported));
  return <>
    {certainties(rels).map((c) => <p key={c} className="muted small sure-note">{t(`sure.${c}.hint`)}</p>)}
    {theirs && <p className="warn-text small sure-note">{t('media.fromSender')}</p>}
  </>;
}

/** `full` also shows the technical word of the CLI, logs and policies (approval cards). */
export function LevelBadge({ level, full }) {
  const { t } = useT();
  const l = ['passive', 'direct', 'active'].includes(level) ? level : 'active';
  return (
    <span className={`level-badge level-${l}`} title={t(`level.${l}`)}>
      <MaskIcon uri={levelIconUri(l, '#000')} size={14} />
      <span>{t(`level.${l}.word`)}{full && ` (${l.toUpperCase()})`}</span>
    </span>
  );
}

export function EntityIcon({ type, size = 16 }) {
  return (
    <span className="entity-icon" style={{ color: `var(${entityColorVar(type)})` }}>
      <MaskIcon uri={entityIconUri(type, '#000')} size={size} />
    </span>
  );
}

export function EntityChip({ type, value, onClick, max = 40 }) {
  const { lang } = useT();
  const body = (
    <>
      <EntityIcon type={type} size={14} />
      <span className="sr-only">{typeLabel(type, lang)}: </span>
      <span className={MONO_TYPES.has(type) ? 'mono' : ''}>{middle(value, max)}</span>
    </>
  );
  return onClick
    ? <button type="button" className="entity-chip" onClick={onClick} title={visible(value)}>{body}</button>
    : <span className="entity-chip" title={visible(value)}>{body}</span>;
}

/** Something could not be loaded: what, why, and a way to do it again. */
export function LoadError({ text, why, retry }) {
  const { t } = useT();
  return <div className="error-state" role="alert"><p>{text} {why}</p>{retry && <button type="button" className="btn secondary" onClick={retry}>{t('common.retry')}</button>}</div>;
}

export function TrustBadge({ trust, theirs = false }) {
  const { t } = useT();
  return trust === 'analyst'
    ? <span className="trust trust-analyst">{t(theirs ? 'insp.byHand' : 'insp.analyst')}</span>
    : <span className="trust trust-untrusted">{t('insp.untrusted')}</span>;
}

export function CopyButton({ value, label }) {
  const { t } = useT();
  const [done, setDone] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(String(value));
      setDone(true);
      setTimeout(() => setDone(false), 1200);
    } catch {
      /* clipboard may be unavailable */
    }
  };
  return (
    <button type="button" className="btn ghost icon-btn" onClick={copy} aria-label={label || t('common.copy')}>
      {done ? '✓' : '⧉'}
    </button>
  );
}

/** A command for the terminal, with a copy button. */
export function CommandLine({ command }) {
  const { t } = useT();
  return <div className="row command-line"><code className="command mono">{command}</code><CopyButton value={command} label={t('lists.copy')} /></div>;
}

export function HashText({ sha, full = false }) {
  return (
    <span className="hash">
      <span className="mono" title={sha}>{full ? sha : shortHash(sha)}</span>
      <CopyButton value={sha} />
    </span>
  );
}

const STATE_SHAPE = { ok: '✓', attention: '!', problem: '✕', unknown: '?', skip: '–', info: 'i' };
export function StateIcon({ state }) {
  const s = STATE_SHAPE[state] ? state : 'unknown';
  return <span className={`state-icon state-${s}`} aria-hidden="true">{STATE_SHAPE[s]}</span>;
}

/** `before`: from before the case was imported, so "you" may be somebody else. */
export function ActorBadge({ actor, before: older }) {
  const { t } = useT();
  const came = String(actor || '').startsWith('imported:');         // the engine marks the author of a note that came with a file
  const a = came ? String(actor).slice(9) : String(actor || '');
  const before = older || came;
  const ai = a.startsWith('ai:') || a.startsWith('mcp:');
  const label = a.startsWith('ai:') ? `AI · ${a.slice(3)}` : a.startsWith('mcp:') ? `MCP · ${a.slice(4)}` : a === 'gui' && !before ? t('tl.you') : a === 'system' ? t('tl.auto') : a;
  return <span className={`actor-badge ${ai ? 'actor-ai' : 'actor-human'}`}>{visible(before ? `${label} · ${t('imported.before')}` : label)}</span>;
}

/** Modal dialog: traps focus, Esc = cancel, returns focus to the invoker. */
export function Dialog({ title, onClose, children, footer, className = '', labelledBy, initialFocus }) {
  const ref = useRef(null);
  const opener = useRef(typeof document !== 'undefined' ? document.activeElement : null);
  useEffect(() => {
    const node = ref.current;
    const first = initialFocus?.current || node.querySelector('[data-autofocus]') ||
      node.querySelector('button, input, select, textarea, [tabindex]:not([tabindex="-1"])');
    first?.focus();
    const prev = opener.current;
    return () => { if (prev && prev.focus) prev.focus(); };
  }, [initialFocus]);
  const onKeyDown = (e) => {
    if (e.key === 'Escape') {
      e.stopPropagation();
      onClose();
    } else if (e.key === 'Tab') {
      const f = [...ref.current.querySelectorAll('button:not(:disabled), input:not(:disabled), select, textarea, a[href], [tabindex]:not([tabindex="-1"])')];
      if (!f.length) return;
      const i = f.indexOf(document.activeElement);
      if (e.shiftKey && (i <= 0)) { e.preventDefault(); f[f.length - 1].focus(); }
      else if (!e.shiftKey && i === f.length - 1) { e.preventDefault(); f[0].focus(); }
    }
  };
  const id = labelledBy || `dlg-${title}`.replace(/\W+/g, '-');
  return (
    <div className="scrim" role="presentation">
      <div ref={ref} className={`dialog ${className}`} role="dialog" aria-modal="true" aria-labelledby={id}
        onKeyDown={onKeyDown}>
        <h2 id={id} className="dialog-title">{title}</h2>
        <div className="dialog-body">{children}</div>
        {footer && <div className="dialog-footer">{footer}</div>}
      </div>
    </div>
  );
}

/** A small picture; a click shows it large. Nothing is shown when it cannot be read. */
export function Zoomable({ src, title, className = '' }) {
  const { t } = useT();
  const [ok, setOk] = useState(true);
  const [large, setLarge] = useState(false);
  useEffect(() => setOk(true), [src]);
  if (!ok) return null;
  return <>
    <button type="button" className={`zoomable ${className}`} title={t('common.enlarge')} onClick={() => setLarge(true)}>
      <img src={src} alt={title} onError={() => setOk(false)} /><span>{t('common.enlarge')}</span></button>
    {large && (
      <Dialog title={title} className="picture" onClose={() => setLarge(false)}
        footer={<button type="button" className="btn secondary" data-autofocus onClick={() => setLarge(false)}>{t('common.close')}</button>}>
        <div className="picture-box" tabIndex={0} role="group" aria-label={title}><img src={src} alt={title} /></div>
      </Dialog>
    )}
  </>;
}

export function ConfirmDialog({ title, message, confirmLabel, danger, onConfirm, onCancel }) {
  const { t } = useT();
  const cancelRef = useRef(null);
  return (
    <Dialog title={title} onClose={onCancel} initialFocus={cancelRef}
      footer={<>
        <button ref={cancelRef} type="button" className="btn secondary" onClick={onCancel}>{t('common.cancel')}</button>
        <button type="button" className={`btn ${danger ? 'danger' : 'primary'}`} onClick={onConfirm}>{confirmLabel}</button>
      </>}>
      <p>{message}</p>
    </Dialog>
  );
}

/** The shell of Studio (shell.py) asks by itself before a page opens in Firefox, so the page does not ask the same thing first.
 *  It still does for an address that is no web link or mixes scripts, which only the page explains. True: opened. */
export function openInShell(url) {
  const info = externalUrl(url);
  if (!navigator.userAgent.startsWith('OSINT-Studio/') || !info.ok || info.idn.mixedScript) return false;
  window.open(info.href, '_blank', 'noopener,noreferrer');
  return true;
}

/** ux.md §8.3: full URL, host highlighted, punycode for IDNs, network mode; Cancel is default.
 *  "Open" asks the shell (window.open → shell confirms natively → xdg-open Firefox). */
export function ExternalLinkDialog({ url, netMode, onClose }) {
  const { t } = useT();
  const cancelRef = useRef(null);
  const info = externalUrl(url);
  const blocked = netMode === 'tor-strict';       // Firefox does not go through Tor, so nothing would load
  const open = () => {
    if (info.ok && !blocked) window.open(info.href, '_blank', 'noopener,noreferrer');
    onClose();
  };
  return (
    <Dialog title={t('ext.title')} onClose={onClose} initialFocus={cancelRef}
      footer={<>
        <button ref={cancelRef} type="button" className="btn secondary" onClick={onClose}>{t('common.cancel')}</button>
        <button type="button" className="btn primary" onClick={open} disabled={!info.ok || blocked}>{t('ext.open')}</button>
      </>}>
      {!info.ok ? <p className="inline-error">{t('ext.invalid')}</p> : (
        <>
          <p className="mono wrap url-full">{visible(info.href)} <CopyButton value={info.href} /></p>
          <dl className="kv">
            <dt>{t('ext.host')}</dt><dd className="mono host-hl">{visible(info.idn.unicode)}</dd>
            {info.idn.isIdn && <><dt>{t('ext.punycode')}</dt><dd className="mono">{info.idn.ascii}</dd></>}
          </dl>
          {info.idn.mixedScript && <p className="warn-chip">{t('insp.mixed')}</p>}
          <p className="muted">{t('ext.network', { mode: t(`net.${netMode || 'unknown'}.short`) })}</p>
          {blocked || netMode === 'tor' ? <p className="banner warn" role="note">{t(blocked ? 'ext.blocked' : 'ext.warnTor')}</p> : <p className="muted">{t('ext.warn')}</p>}
        </>
      )}
    </Dialog>
  );
}

/** The system runs from the USB stick or the ISO: nothing outlives the shutdown (contract U2). */
export function LiveNote() {
  const { t } = useT();
  return <p className="banner warn live-banner" role="note">{t('live.text')}</p>;
}

export function Toasts({ toasts, dismiss }) {
  const { t } = useT();
  return (
    <div className="toasts" role="status" aria-live="polite">
      {toasts.map((x) => (
        <div key={x.id} className={`toast toast-${x.kind || 'info'}`}>
          <span>{x.text}</span>
          <button type="button" className="btn ghost icon-btn" aria-label={t('common.close')} onClick={() => dismiss(x.id)}>×</button>
        </div>
      ))}
    </div>
  );
}

export function Switch({ checked, onChange, label, disabled, describedBy }) {
  return (
    <label className="switch">
      <input type="checkbox" role="switch" checked={!!checked} disabled={disabled}
        aria-describedby={describedBy} onChange={(e) => onChange(e.target.checked)} />
      <span className="switch-track" aria-hidden="true" />
      <span>{label}</span>
    </label>
  );
}

/** Contract E4: what is older than the import came with the file. */
export function ImportedNote({ imported, tz }) {
  const { t } = useT();
  if (!imported) return null;
  const missing = Number(imported.missing_evidence) || 0;
  return (
    <p className={`banner ${missing ? 'warn' : 'info'} imported-note`}>{t('imported.note', { date: formatDay(imported.at, tz) })}{missing > 0 && ` ${t('imported.missing', { n: missing })}`}</p>
  );
}

export function EmptyState({ title, hint, action, art }) {
  return (
    <div className="empty-state">
      {art}
      <p className="empty-title">{title}</p>
      {hint && <p className="muted">{hint}</p>}
      {action}
    </div>
  );
}
