import { fileDate } from '../lib/attrs.js';
import { useT } from '../lib/i18n.js';
import { moduleTitle } from '../lib/modules.js';
import { checkResults, errorCode, inputName, knownNote } from '../lib/run.js';
import { middle, visible } from '../lib/safe.js';
import { typeLabel } from '../lib/visual.js';
import { EntityIcon, StateIcon } from './common.jsx';

/** Original English text of the engine or a source: closed, never the only thing said. */
export function RawNote({ text }) {
  const { t } = useT();
  return text ? <details className="raw-note"><summary>{t('log.raw')}</summary><span className="wrap">{visible(text)}</span></details> : null;
}

/** Messages of a check: our words for a known code, else the raw text, closed. */
export function Notes({ notes, quiet }) {
  const { t } = useT();
  const known = [...new Set((notes || []).map((n) => n.code).filter(knownNote))];
  const raw = (notes || []).filter((n) => !knownNote(n.code) && (!quiet || n.level !== 'info')).map((n) => n.message).join('\n');
  // `quiet`: with finds in hand a remark without words of ours is left to the run log
  return <>{known.map((c) => <span key={c} className="muted"> · {t(`note.${c}`)}</span>)}<RawNote text={raw} /></>;
}

const SHOWN = 2;
const ICON = { found: 'ok', facts: 'ok', nothing: 'skip', not_checked: 'attention', failed: 'attention' };

/** Checks that ended the same way without an item or text of their own share one line. */
function grouped(all) {
  const out = new Map();
  for (const c of all) {
    const own = c.n > 0 || c.message || c.notes.some((n) => !knownNote(n.code));
    const key = own ? c.module : [c.state, c.code, c.incomplete, ...c.notes.map((n) => n.code)].join();
    if (out.has(key)) out.get(key).modules.push(c.module); else out.set(key, { ...c, modules: [c.module] });
  }
  return [...out.values()];
}

function CheckLine({ c, input, modules, onSelect }) {
  const { t, lang } = useT();
  const rank = (x) => (x.candidate ? 2 : x.type === 'geo' ? 1 : 0);
  const items = [...c.items].sort((a, b) => rank(b) - rank(a)).slice(0, SHOWN);
  const maybe = c.items.filter((x) => x.candidate).length;        // an item that only may be the subject
  const words = c.state === 'found' ? t(maybe ? 'result.maybe' : 'result.found', { n: maybe || c.n }) : t(`result.${c.state}`);
  return (
    <li>
      <StateIcon state={c.incomplete || maybe ? 'attention' : ICON[c.state]} />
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
        <RawNote text={c.message} />
      </span>
    </li>
  );
}

/** What every check of the last run came to (X4), without opening the run log. */
export function RunResults({ runs, modules, onSelect, onClose }) {
  const { t } = useT();
  const list = (run) => <ul className="plain result-lines">{grouped(checkResults(run)).map((c) => <CheckLine key={c.module} c={c} input={run.entity?.id} modules={modules} onSelect={onSelect} />)}</ul>;
  const shown = runs.filter((r) => Object.keys(r.checks).length);
  if (!shown.length) return null;
  return (
    <section className="run-results" aria-label={t('result.title')}>
      <div className="run-results-head"><h2>{t('result.title')}</h2>
        {shown.length === 1 && <span className="muted small">{middle(inputName(shown[0].input), 50)}</span>}
        <span className="spacer" />
        <button type="button" className="btn ghost icon-btn" aria-label={t('common.close')} onClick={onClose}>×</button></div>
      {shown.length === 1 ? list(shown[0]) : shown.map((r) => {
        const open = checkResults(r).filter((c) => c.incomplete).length;
        return <details key={r.run_id}><summary><StateIcon state={open ? 'attention' : r.found.length ? 'ok' : 'skip'} /> {middle(inputName(r.input), 50)}
          <span className="muted small"> · {t(open ? 'run.finished' : 'run.finishedOk', { f: r.found.length, e: open })}</span></summary>{list(r)}</details>;
      })}
    </section>
  );
}
