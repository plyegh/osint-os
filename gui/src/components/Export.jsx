import { useState } from 'react';
import { api, path } from '../lib/api.js';
import { problem as why } from '../lib/errors.js';
import { useT } from '../lib/i18n.js';
import '../lib/strings-pages.js';
import { formatSize, visible } from '../lib/safe.js';
import { CommandLine } from './common.jsx';

const FORMATS = [['archive', '.tar.zst'], ['csv', '.csv.zip'], ['graphml', '.graphml'], ['stix', '.stix.json'], ['geojson', '.geojson']];

// code of core/importer.py or studio/server.py -> our sentence `exp.bad.<word>`
const BAD = { hash: 'hash', audit: 'audit', too_large: 'large', upload_too_large: 'upload', unchecked: 'unchecked' };

/** The archive was made, but it would be refused when it is imported again. */
function ImportProblem({ problem, caseName }) {
  const { t } = useT();
  const word = BAD[problem.code] || 'data';
  const title = { unchecked: 'exp.unsure', upload: 'exp.notHere' }[word] || 'exp.noImport';
  return (
    <div className="banner warn export-problem" role="alert">
      <div><strong>{t(title)}</strong>
        <p>{t(`exp.bad.${word}`)}</p>
        {word === 'upload' && <CommandLine command="osint case import" />}
        {word === 'hash' && <CommandLine command={`osint case verify ${caseName}`} />}
        <details className="small"><summary>{t('log.raw')}</summary>{visible(problem.message)}<span className="mono"> [{visible(problem.code)}]</span></details></div>
    </div>
  );
}

/** Take the data elsewhere (contract E3): one plain line per format on what it is good for. */
export function ExportSection({ caseName, hasPlaces }) {
  const { t } = useT();
  const [st, setSt] = useState(null);            // {format, state: busy|ok|error, file?, msg?}
  const make = async (format) => {
    setSt({ format, state: 'busy' });
    try {
      setSt({ format, state: 'ok', file: await api.post(path.exports(caseName), { format }) });
    } catch (e) {
      setSt({ format, state: 'error', msg: why(e, t) });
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
                </div>
                {mine?.state === 'ok' && f === 'archive' && <div className="banner warn"><div>{t('exp.archiveWhere')}{mine.file.path && <p className="mono small wrap">{visible(mine.file.path)}</p>}</div></div>}
                {mine?.state === 'ok' && mine.file.import_problem && <ImportProblem problem={mine.file.import_problem} caseName={caseName} />}</div>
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
