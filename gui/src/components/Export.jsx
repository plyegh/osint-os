import { useState } from 'react';
import { api, path } from '../lib/api.js';
import { useT } from '../lib/i18n.js';
import { formatSize, visible } from '../lib/safe.js';

const FORMATS = [['archive', '.tar.zst'], ['csv', '.csv.zip'], ['graphml', '.graphml'], ['stix', '.stix.json'], ['geojson', '.geojson']];

/** Take the data elsewhere (contract E3): one plain line per format on what it is good for. */
export function ExportSection({ caseName, hasPlaces }) {
  const { t } = useT();
  const [st, setSt] = useState(null);            // {format, state: busy|ok|error, file?, msg?}
  const make = async (format) => {
    setSt({ format, state: 'busy' });
    try {
      setSt({ format, state: 'ok', file: await api.post(path.exports(caseName), { format }) });
    } catch (e) {
      setSt({ format, state: 'error', msg: e.message });
    }
  };
  return (
    <section aria-labelledby="exp-h">
      <h2 id="exp-h">{t('exp.title')}</h2>
      <p className="muted">{t('exp.hint')}</p>
      <ul className="plain export-list">
        {FORMATS.map(([f, ext]) => {
          const mine = st?.format === f ? st : null;
          const none = f === 'geojson' && !hasPlaces;
          return (
            <li key={f} className="export-row">
              <div className="export-text"><strong>{t(`exp.${f}`)}</strong> <span className="muted mono small">{ext}</span>
                <p className="muted small">{none ? t('exp.noPlaces') : t(`exp.${f}.sub`)}</p>
                <div role="status" className="small">
                  {mine?.state === 'busy' && t('exp.busy')}
                  {mine?.state === 'ok' && <span className="ok-text">✓ {t('exp.done', { name: visible(mine.file.name), size: formatSize(mine.file.size) })}</span>}
                  {mine?.state === 'error' && <span className="inline-error">{t('exp.failed', { msg: visible(mine.msg) })}</span>}
                </div></div>
              {mine?.state === 'ok'
                ? <a className="btn primary small" href={mine.file.url} download rel="noopener noreferrer">{t('ev.save')}</a>
                : <button type="button" className="btn secondary small" disabled={none || st?.state === 'busy'} onClick={() => make(f)}
                  aria-label={`${t('exp.make')}: ${t(`exp.${f}`)}`}>{t('exp.make')}</button>}
            </li>
          );
        })}
      </ul>
    </section>
  );
}
