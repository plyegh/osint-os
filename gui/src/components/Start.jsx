import { useState } from 'react';
import { guidesFor, useGuides } from '../lib/guides.js';
import { useT } from '../lib/i18n.js';
import { EntityIcon } from './common.jsx';

// One tile per kind of input. `types`: kinds the text may turn out to be, the first is the default.
// The words are `start.<id>` and `start.<id>.sub`; the example in the input is `ex.<type>`.
export const TILES = [
  { id: 'photo', icon: 'image', file: true }, { id: 'video', icon: 'file', glyph: '▶', file: true }, { id: 'document', icon: 'file', file: true },
  { id: 'username', types: ['username'] }, { id: 'email', types: ['email'] },
  { id: 'phone', types: ['phone'] }, { id: 'person', types: ['person'] },
  { id: 'organization', types: ['organization'] }, { id: 'website', types: ['domain', 'url'] },
  { id: 'ip', types: ['ip', 'netblock'] }, { id: 'geo', types: ['geo'] },
  { id: 'crypto', types: ['crypto_address'] }, { id: 'aircraft', types: ['aircraft'] },
  { id: 'vessel', types: ['vessel'] }, { id: 'hash', types: ['hash'] },
  { id: 'keyword', types: ['keyword'] }, { id: 'unsure', icon: 'unsure', types: [] },
];

/** "What do you have?" (contract D4). A tile only prepares the input or opens the file picker. */
export function StartScreen({ onChoose, onPickFile, onGuide, busy, saves = '' }) {
  const { t } = useT();
  const [tile, setTile] = useState(null);
  return (
    <section className="start" aria-labelledby="start-h">
      <h1 id="start-h">{t('start.title')}</h1>
      <p className="muted">{t('start.hint')}</p>
      {saves && <p className="muted small">{saves}</p>}
      {onGuide && <GuideLine tile={tile} onGuide={onGuide} />}
      <ul className="start-tiles">
        {TILES.map(({ id, icon, types, file, glyph }) => (
          <li key={id}>
            <button type="button" className="start-tile" data-tile={id} disabled={file && busy}
              onClick={() => { setTile(TILES.find((x) => x.id === id)); if (file) onPickFile(); else onChoose(types); }}>
              {icon === 'unsure' || glyph ? <span className={glyph ? 'start-unsure start-glyph' : 'start-unsure'} aria-hidden="true">{glyph || '?'}</span> : <EntityIcon type={icon || types[0]} size={24} />}
              <span className="start-text"><strong>{t(`start.${id}`)}</strong><span className="muted small">{t(`start.${id}.sub`)}</span></span>
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}

/** The way into the guides: all of them, or those that fit the tile that was chosen. */
function GuideLine({ tile, onGuide }) {
  const { t, lang } = useT();
  const { list } = useGuides(lang);
  if (!list.length) return null;
  const fit = tile ? guidesFor(list, tile.types || [tile.icon]).slice(0, 3) : [];
  return (
    <p className="start-guides"><span>{t(fit.length ? 'start.guidesFor' : 'start.guides')}</span>
      {fit.map((g) => <button key={g.id} type="button" className="btn secondary small" onClick={() => onGuide(g.id)}>{g.title}</button>)}
      <button type="button" className={`btn ${fit.length ? 'ghost' : 'secondary'} small`} onClick={() => onGuide('')}>{t('start.guidesAll')}</button></p>
  );
}
