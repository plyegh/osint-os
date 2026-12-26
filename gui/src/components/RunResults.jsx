import { fileDate } from '../lib/attrs.js';
import { useT } from '../lib/i18n.js';
import { moduleTitle } from '../lib/modules.js';
import { altered, checkResults, errorCode, knownNote, runName } from '../lib/run.js';
import { middle, visible } from '../lib/safe.js';
import { typeLabel } from '../lib/visual.js';
import { EntityIcon, StateIcon } from './common.jsx';

/** Original English text of the engine or a source: closed, never the only thing said. */
export function RawNote({ text }) {
  const { t } = useT();
  return text ? <details className="raw-note"><summary>{t('log.raw')}</summary><span className="wrap">{visible(text)}</span></details> : null;
}

/** Messages of a check: our words for a known code, else the raw text, closed. */
export function Notes({ notes, quiet, sender }) {
  const { t } = useT();
  // `sender`: the run came with an imported case, so what it says about a signature or code was not checked here
  const theirs = (n) => sender && /^(c2pa|code)_/.test(n.code);
  const known = [...new Set((notes || []).filter((n) => !theirs(n)).map((n) => n.code).filter(knownNote))];
  const raw = (notes || []).filter((n) => !knownNote(n.code) && (!quiet || n.level !== 'info')).map((n) => n.message).join('\n');
  // `quiet`: with finds in hand a remark without words of ours is left to the run log
  return <>{(notes || []).some(theirs) && <span className="muted"> · {t('media.fromSender')}</span>}{known.map((c) => <span key={c} className="muted"> · {t(`note.${c}`)}</span>)}<RawNote text={raw} /></>;
}

const SHOWN = 2;
const ICON = { found: 'ok', facts: 'ok', nothing: 'skip', not_checked: 'attention', failed: 'attention' };

/** Checks that ended the same way without an item or text of their own share one line. */
function grouped(all) {
  const out = new Map();
  for (const c of all) {
    const own = c.n > 0 || c.message || c.notes.some((n) => !knownNote(n.code));
    const key = own || c.sign || c.module === 'media.ocr' ? c.module : [c.state, c.code, c.incomplete, ...c.notes.map((n) => n.code)].join();
    if (out.has(key)) out.get(key).modules.push(c.module); else out.set(key, { ...c, modules: [c.module] });
  }
  return [...out.values()];
}

function CheckLine({ c, input, modules, onSelect, onOcrLangs }) {
  const { t, lang } = useT();
  const rank = (x) => (x.candidate ? 2 : x.type === 'geo' ? 1 : 0);
  const items = [...c.items].sort((a, b) => rank(b) - rank(a)).slice(0, SHOWN);
  const maybe = c.items.filter((x) => x.candidate).length;        // an item that only may be the subject
  const words = c.state === 'found' ? t(maybe ? 'result.maybe' : 'result.found', { n: maybe || c.n }) : t(`result.${c.state}`);
  return (
    <li>
      <StateIcon state={c.incomplete || maybe ? 'attention' : c.sign || ICON[c.state]} />
      <span className="result-line">
        <span className="result-name">{c.modules.map((m) => moduleTitle(m, lang, modules)).join(', ')}</span>
        <span className={c.incomplete ? 'warn-text' : 'muted'}> · {c.state === 'facts' && input ? <button type="button" className="link-btn underlined" onClick={() => onSelect(input)}>{words}</button> : words}{c.code ? ` (${t(`err.code.${errorCode(c.code)}`)})` : ''}</span>
        {items.map((x) => (
          <button key={x.id} type="button" className="link-btn" onClick={() => onSelect(x.id)}>
            <EntityIcon type={x.type} size={14} /><span className="sr-only">{typeLabel(x.type, lang)}: </span>{middle(x.value, 36)}
            {fileDate(x.time) && <span className="muted"> · {fileDate(x.time)}</span>}</button>
        ))}
        {c.n > items.length && <span className="muted"> +{c.n - items.length}</span>}
        <Notes notes={c.notes} quiet={c.state === 'found' || c.state === 'facts'} />
        {onOcrLangs && c.modules.includes('media.ocr') && <button type="button" className="link-btn underlined" onClick={onOcrLangs}>{t('ocr.change')}</button>}
        <RawNote text={c.message} />
      </span>
    </li>
  );
}

/** What every check of the last run came to (X4), without opening the run log. */
export function RunResults({ runs, modules, onSelect, onClose, onOcrLangs }) {
  const { t } = useT();
  const list = (run) => <ul className="plain result-lines">{grouped(checkResults(run)).map((c) => <CheckLine key={c.module} c={c} input={run.entity?.id} modules={modules} onSelect={onSelect} onOcrLangs={onOcrLangs} />)}</ul>;
  const warning = (run) => altered(run) && <strong className="warn-text"> · {t('note.c2pa_altered')}</strong>;
  const shown = runs.filter((r) => Object.keys(r.checks).length);
  if (!shown.length) return null;
  return (
    <section className="run-results" aria-label={t('result.title')}>
      <div className="run-results-head"><h2>{t('result.title')}</h2>
        {shown.length === 1 && <span className="small">{altered(shown[0]) && <StateIcon state="attention" />} <span className="muted">{middle(runName(shown[0]), 50)}</span>{warning(shown[0])}</span>}
        <span className="spacer" />
        <button type="button" className="btn ghost icon-btn" aria-label={t('common.close')} onClick={onClose}>×</button></div>
      {shown.length === 1 ? list(shown[0]) : shown.map((r) => {
        const open = checkResults(r).filter((c) => c.incomplete).length;
        return <details key={r.run_id}><summary><StateIcon state={open || altered(r) ? 'attention' : r.found.length ? 'ok' : 'skip'} /> {middle(runName(r), 50)}{warning(r)}
          <span className="muted small"> · {t(open ? 'run.finished' : 'run.finishedOk', { f: r.found.length, e: open })}</span></summary>{list(r)}</details>;
      })}
    </section>
  );
}
