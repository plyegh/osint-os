// What an account shows of itself (person.github, person.mastodon): short lists instead of raw values. All of it is UNTRUSTED text.
import { useRef, useState } from 'react';
import { fileDate } from '../lib/attrs.js';
import { useT } from '../lib/i18n.js';
import { count, visible } from '../lib/safe.js';

/** The first rows, and a button for the others. */
function Short({ id, title, list, first, row }) {
  const { t } = useT();
  const [all, setAll] = useState(false);
  const box = useRef(null);
  if (!list.length) return null;
  const more = () => { setAll(true); setTimeout(() => { const next = box.current?.children[first]; next?.setAttribute('tabindex', '-1'); next?.focus(); }, 0); };
  return (
    <section aria-labelledby={id}>
      <h3 id={id}>{title}</h3>
      <ul className="plain profile-list" ref={box}>{(all ? list : list.slice(0, first)).map((x, i) => <li key={i}>{row(x)}</li>)}</ul>
      {!all && list.length > first && <button type="button" className="btn ghost small" onClick={more}>{t('profile.more', { n: list.length - first })}</button>}
    </section>
  );
}

function LongText({ text, max }) {
  const { t } = useT();
  const [all, setAll] = useState(false);
  const long = text.length > max;
  return <><p className="wrap">{visible(all || !long ? text : `${text.slice(0, max)}…`)}</p>
    {long && <button type="button" className="btn ghost small" aria-expanded={all} onClick={() => setAll((x) => !x)}>{t(all ? 'profile.less' : 'profile.whole')}</button>}</>;
}

export function Profile({ shows, onOpen }) {
  const { t, lang } = useT();
  const { fields, repos, languages, posts, readme } = shows;
  const link = (url) => <button type="button" className="link-btn underlined small wrap note-source" onClick={() => onOpen(url)}>{visible(url)}…</button>;
  return <>
    <Short id="fields-h" title={t('profile.fields', { n: fields.length })} list={fields} first={6} row={(f) => <>
      <span className="muted small">{visible(f.name)}</span>
      {f.url ? <div>{link(f.url)}</div> : <p className="wrap">{visible(f.value)}</p>}
      {f.verified && <p className="muted small">{t('profile.verified', { date: fileDate(f.verified).slice(0, 10) || visible(f.verified) })}</p>}</>} />
    <Short id="repos-h" title={t('profile.repos', { n: repos.length })} list={repos} first={5} row={(r) => <>
      <strong className="wrap">{visible(r.name)}</strong>
      <span className="muted small"> {[r.fork && t('profile.fork'), visible(r.language), r.stars > 0 && t('profile.stars', { n: count(r.stars, lang) }), r.pushed && t('profile.pushed', { date: fileDate(r.pushed).slice(0, 10) || visible(r.pushed) })].filter(Boolean).join(' · ')}</span>
      {r.description && <p className="wrap small">{visible(r.description)}</p>}
      {r.homepage && <div>{link(r.homepage)}</div>}</>} />
    {languages && <p className="small wrap"><span className="muted">{t('profile.languages')}</span> {visible(languages)}</p>}
    <Short id="posts-h" title={t('profile.posts', { n: posts.length })} list={posts} first={3} row={(p) => <>
      <span className="muted small">{fileDate(p.date) || visible(p.date)}</span>
      {p.text && <LongText text={p.text} max={280} />}
      {p.url && <div>{link(p.url)}</div>}</>} />
    {readme && <section aria-labelledby="readme-h"><h3 id="readme-h">{t('profile.readme')}</h3><LongText text={readme} max={400} /></section>}
  </>;
}
