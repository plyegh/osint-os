import { useEffect, useRef, useState } from 'react';
import { path } from '../lib/api.js';
import { useT } from '../lib/i18n.js';
import { useLoad } from '../lib/load.js';

const SOURCE = 'https://github.com/plyegh/osint-os';
const CREDITS = [['cipher387', 'https://github.com/cipher387/osint_stuff_tool_collection', 'catalog'],
  ['Maigret', 'https://github.com/soxoj/maigret', 'maigret'], ['Kali Linux', 'https://www.kali.org/', 'kali'],
  ['GeoNames', 'https://www.geonames.org/', 'geonames']];

/** A guide that is part of the system, in the same closed frame as a report: no script, nothing is loaded. */
function DocView({ name, onClose }) {
  const { t, lang } = useT();
  const backRef = useRef(null);
  useEffect(() => { backRef.current?.focus(); }, []);
  return (
    <div className="doc-view" onKeyDown={(e) => { if (e.key === 'Escape') { e.stopPropagation(); onClose(); } }}>
      <div><button type="button" ref={backRef} className="btn secondary small" onClick={onClose}>← {t('about.back')}</button></div>
      <iframe className="report-frame" sandbox="" referrerPolicy="no-referrer" src={path.doc(name, lang)} title={t(`about.doc.${name}`)} />
    </div>
  );
}

/** Licences of what the window is made of, written by the build (vite.config.js); read when it is opened. */
function Notices() {
  const { t } = useT();
  const [text, setText] = useState(null);
  const [failed, setFailed] = useState(false);
  const load = async () => {
    setFailed(false);
    try {
      const r = await fetch('/third-party.txt', { credentials: 'same-origin', redirect: 'error' });
      if (!r.ok) throw new Error('not there');
      setText(await r.text());
    } catch { setFailed(true); }
  };
  return (
    <details onToggle={(e) => { if (e.currentTarget.open && text === null) load(); }}><summary>{t('about.third')}</summary>
      <p className="muted small">{t('about.thirdHint')}</p>
      {failed ? <p className="inline-error" role="alert">{t('about.thirdFailed')}</p>
        : <pre className="notices small" tabIndex={0} aria-label={t('about.third')}>{text ?? t('common.loading')}</pre>}
    </details>
  );
}

/** Contract 1.0.0, U7. */
export function AboutSection({ version, onOpenExternal, onKeys }) {
  const { t, lang } = useT();
  const { data } = useLoad(`/api/docs?lang=${lang === 'ko' ? 'ko' : 'en'}`, []);
  const [doc, setDoc] = useState(null);
  const from = useRef(null);
  const docs = Array.isArray(data) ? data : [];
  const close = () => { setDoc(null); setTimeout(() => document.getElementById(from.current)?.focus(), 0); };
  if (doc) return <DocView name={doc} onClose={close} />;
  const link = (url, text) => <button type="button" className="btn secondary small" onClick={() => onOpenExternal(url)}>{text}…</button>;
  return (
    <div className="about">
      <p><strong>OSINT Studio</strong> · {t('set.version', { v: version || '?' })}</p>
      <p>{t('about.use')}</p>
      {docs.length > 0 && <><h3>{t('about.docs')}</h3>
        <div className="row">{docs.map((name) => (
          <button key={name} type="button" id={`doc-${name}`} className="btn primary small" onClick={(e) => { from.current = e.currentTarget.id; setDoc(name); }}>{t(`about.doc.${name}`)}</button>))}</div></>}
      <h3>{t('about.help')}</h3>
      <p>{t('about.helpHint')}</p>
      <div className="row">{link(`${SOURCE}/issues`, t('about.issues'))}
        <button type="button" className="btn secondary small" onClick={onKeys}>{t('keys.title')}</button></div>
      <h3>{t('about.licence')}</h3>
      <p>{t('about.licenceText')}</p>
      <p className="muted small">{t('about.marks')}</p>
      <div className="row">{link(SOURCE, t('about.source'))}</div>
      <h3>{t('about.credits')}</h3>
      <ul className="plain">
        {CREDITS.map(([name, url, key]) => <li key={key}><button type="button" className="link-btn" onClick={() => onOpenExternal(url)}>{name}</button>: {t(`about.credit.${key}`)}</li>)}
      </ul>
      <Notices />
    </div>
  );
}
