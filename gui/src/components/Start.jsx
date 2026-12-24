import { useT } from '../lib/i18n.js';
import { EntityIcon } from './common.jsx';

// One tile per kind of input. `types`: kinds the text may turn out to be, the first is the default.
// The words are `start.<id>` and `start.<id>.sub`; the example in the input is `ex.<type>`.
export const TILES = [
  { id: 'photo', icon: 'image', file: true }, { id: 'document', icon: 'file', file: true },
  { id: 'username', types: ['username'] }, { id: 'email', types: ['email'] },
  { id: 'phone', types: ['phone'] }, { id: 'person', types: ['person'] },
  { id: 'organization', types: ['organization'] }, { id: 'website', types: ['domain', 'url'] },
  { id: 'ip', types: ['ip', 'netblock'] }, { id: 'geo', types: ['geo'] },
  { id: 'crypto', types: ['crypto_address'] }, { id: 'aircraft', types: ['aircraft'] },
  { id: 'vessel', types: ['vessel'] }, { id: 'hash', types: ['hash'] },
  { id: 'keyword', types: ['keyword'] }, { id: 'unsure', icon: 'unsure', types: [] },
];

/** "What do you have?" (contract D4). A tile only prepares the input or opens the file picker. */
export function StartScreen({ onChoose, onPickFile, busy }) {
  const { t } = useT();
  return (
    <section className="start" aria-labelledby="start-h">
      <h1 id="start-h">{t('start.title')}</h1>
      <p className="muted">{t('start.hint')}</p>
      <ul className="start-tiles">
        {TILES.map(({ id, icon, types, file }) => (
          <li key={id}>
            <button type="button" className="start-tile" data-tile={id} disabled={file && busy}
              onClick={() => (file ? onPickFile() : onChoose(types))}>
              {icon === 'unsure' ? <span className="start-unsure" aria-hidden="true">?</span> : <EntityIcon type={icon || types[0]} size={24} />}
              <span className="start-text"><strong>{t(`start.${id}`)}</strong><span className="muted small">{t(`start.${id}.sub`)}</span></span>
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}
