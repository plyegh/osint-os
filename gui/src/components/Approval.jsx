import { useEffect, useRef, useState } from 'react';
import { actorName, approveState, ARM_MS, contentKey, isHumanActivation, level, shouldStealFocus } from '../lib/approval.js';
import { problem } from '../lib/errors.js';
import { useT } from '../lib/i18n.js';
import { formatTs, jsonText, visible } from '../lib/safe.js';
import { EntityIcon, LevelBadge } from './common.jsx';

const REASON_KEYS = {
  out_of_scope: 'appr.addScope', scope_unknown: 'appr.scopeUnknown', need_authorised: 'appr.needAuthorised',
  arming: 'appr.arming',
};

/** ApprovalCard — ux.md §6.2. Deny is the default; Approve needs a real, armed, explicit click. */
export function ApprovalCard({ a, netMode, onResolve, index, total, reduceMotion }) {
  const { t } = useT();
  const key = contentKey(a);
  const [armedAt, setArmedAt] = useState(() => Date.now());
  const [now, setNow] = useState(() => Date.now());
  const [authorised, setAuthorised] = useState(false);
  const [busy, setBusy] = useState(false);
  const [native, setNative] = useState(false);
  const [error, setError] = useState(null);
  const [details, setDetails] = useState(false);
  const denyRef = useRef(null);
  const lvl = level(a);

  // content changed => re-arm and clear the authorisation tick
  useEffect(() => { setArmedAt(Date.now()); setNow(Date.now()); setAuthorised(false); setError(null); }, [key]);
  useEffect(() => {
    if (now - armedAt >= ARM_MS) return undefined;
    const id = setTimeout(() => setNow(Date.now()), 100);
    return () => clearTimeout(id);
  }, [now, armedAt]);
  // focus goes to Deny on appearance — unless the user is typing somewhere
  useEffect(() => {
    if (shouldStealFocus(document.activeElement)) denyRef.current?.focus();
  }, [a.id]);

  const st = approveState(a, { armedAt, now, authorised, busy });
  const resolve = async (action) => {
    setBusy(true);
    setError(null);
    if (action === 'approve' && lvl === 'active') setNative(true);
    try {
      await onResolve(a, action, { authorised });
    } catch (e) {
      setError(problem(e, t));
      setBusy(false);
      setNative(false);
    }
  };
  const onApprove = (e) => {
    if (!isHumanActivation(e)) return;                 // script-dispatched clicks never approve
    if (!approveState(a, { armedAt, now: Date.now(), authorised, busy }).enabled) return;
    resolve('approve');
  };
  const onKeyDown = (e) => {
    if (e.key === 'Escape' && !busy) { e.preventDefault(); e.stopPropagation(); resolve('deny'); }
  };
  const tgt = a.target || {};
  const scopeText = tgt.in_scope === true ? t('appr.inScope') : tgt.in_scope === false ? t('appr.notInScope') : t('appr.scopeUnknown');
  const mins = Math.max(0, Math.round((Date.now() / 1000 - (a.created || 0)) / 60));
  const armPct = Math.min(100, Math.round(100 * (1 - st.armedIn / ARM_MS)));
  const reasonId = `appr-reason-${a.id}`;

  return (
    <article className={`approval-card lvl-${lvl}`} aria-labelledby={`appr-h-${a.id}`} onKeyDown={onKeyDown}>
      <header className="appr-head">
        <LevelBadge level={lvl} full />
        <h3 id={`appr-h-${a.id}`}>{t('appr.title')}</h3>
        {total > 1 && <span className="muted small">{t('appr.queue', { i: index + 1, n: total })}</span>}
        <span className="spacer" />
        <span className="muted small">{mins < 1 ? t('appr.now') : t('appr.ago', { n: mins })}</span>
      </header>
      <p className="muted small">{t('appr.case', { name: a.case })}</p>
      <p>{t('appr.asks', { who: actorName(a.actor), actor: visible(a.actor) })}</p>
      <p className="appr-what">
        <span className="mono">{visible(a.tool)}</span>
        {Array.isArray(a.args?.modules) && <span className="mono"> · {a.args.modules.map(visible).join(', ')}</span>}
        <button type="button" className="btn ghost small" aria-expanded={details} onClick={() => setDetails(!details)}>{t('common.details')} {details ? '▾' : '▸'}</button>
      </p>
      {details && <pre className="mono data-quote">{jsonText(a.args)}</pre>}
      <dl className="kv">
        <dt>{t('appr.target')}</dt>
        <dd>
          {tgt.type && <EntityIcon type={tgt.type} size={14} />} <span className="mono wrap">{visible(tgt.value || tgt.raw || '—')}</span>
          <span className={`scope-check ${tgt.in_scope === true ? 'ok-text' : tgt.in_scope === false ? 'inline-error' : 'warn-text'}`}> {scopeText}</span>
        </dd>
        {lvl === 'passive' && <><dt>{t('appr.dnsName')}</dt><dd className="mono wrap">{visible(a.args.dns_name)}</dd></>}
        <dt>{t('appr.network')}</dt><dd>{t(`net.${netMode || 'unknown'}`)}</dd>
      </dl>
      <div className="appr-why">
        <span className="muted small">{t('appr.why')}</span>
        <blockquote className="data-quote wrap">“{visible(a.reason || '—')}”</blockquote>
      </div>
      {lvl === 'active' && (
        <label className="check">
          <input type="checkbox" checked={authorised} disabled={busy} onChange={(e) => setAuthorised(e.target.checked)} />
          <span>{t('appr.authorised')}</span>
        </label>
      )}
      {error && <p className="inline-error" role="alert">{visible(error)}</p>}
      {native && <p role="status" className="warn-text">{t('appr.native')}</p>}
      <div className="appr-actions">
        <button ref={denyRef} type="button" className="btn secondary" disabled={busy} onClick={() => resolve('deny')}>{t('appr.denyEsc')}</button>
        <button type="button" className={`btn ${lvl === 'active' ? 'danger' : 'warning'} arm-btn`} disabled={!st.enabled}
          aria-describedby={st.reason ? reasonId : undefined} onClick={onApprove}>
          {!reduceMotion && st.armedIn > 0 && <span className="arm-fill" aria-hidden="true" style={{ width: `${armPct}%` }} />}
          <span className="arm-label">{t('appr.approve')}</span>
        </button>
      </div>
      {st.reason && REASON_KEYS[st.reason] && <p id={reasonId} className="muted small">{t(REASON_KEYS[st.reason])}</p>}
    </article>
  );
}

export function Receipt({ r, utc }) {
  const { t } = useT();
  const time = formatTs(r.resolved_at, utc);
  return (
    <p className={`receipt ${r.status}`} role="status">
      {r.status === 'approved' ? `✓ ${t('appr.approved', { time })}` : `✕ ${t('appr.denied', { time })}`}
      <span className="muted small mono"> · {visible(r.id)}</span>
    </p>
  );
}

/** Oldest first, one card expanded at a time (ux.md §6.2 "ApprovalQueue"). Fails closed on errors. */
export function ApprovalQueue({ approvals, error, receipts, netMode, onResolve, reduceMotion, utc, queueRef }) {
  const { t } = useT();
  const pending = approvals.filter((a) => a.status === 'pending');
  return (
    <section className="approval-queue" aria-label={t('appr.queueTitle')} ref={queueRef}>
      {error && <p className="banner danger" role="alert">{t('appr.loadError')}</p>}
      {receipts.map((r) => <Receipt key={r.id} r={r} utc={utc} />)}
      {pending.length > 0 && (
        <ApprovalCard key={pending[0].id} a={pending[0]} index={0} total={pending.length} netMode={netMode}
          onResolve={onResolve} reduceMotion={reduceMotion} />
      )}
      {!error && pending.length === 0 && receipts.length === 0 && <p className="muted small">{t('appr.none')}</p>}
    </section>
  );
}
