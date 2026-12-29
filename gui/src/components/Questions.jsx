import { useMemo, useState } from 'react';
import { useT } from '../lib/i18n.js';
import { questionsFor, questionText } from '../lib/questions.js';
import { visible } from '../lib/safe.js';

/** Prepared questions (lib/questions.js). `onPick` gets the text and puts it where the investigator can change it; nothing is sent.
 *  Without it the text is copied: the page cannot type into the program beside it. */
export function Questions({ nodes, chosen, onPick, disabled = false }) {
  const { t } = useT();
  const [copied, setCopied] = useState(null);         // {text, ok}
  const offered = useMemo(() => questionsFor(nodes, chosen), [nodes, chosen]);
  const pick = async (q) => {
    const text = questionText(q, t);
    if (onPick) { onPick(text); return; }
    try {
      await navigator.clipboard.writeText(text);
      setCopied({ text, ok: true });
    } catch {
      setCopied({ text, ok: false });
    }
  };
  return (
    <div className="questions" role="group" aria-label={t('q.title')}>
      <p className="muted small">{t(onPick ? 'q.title' : 'q.titleCopy')}</p>
      <div className="link-buttons">
        {offered.map((q) => <button key={q.kind} type="button" className="btn secondary small" disabled={disabled} onClick={() => pick(q)}>{t(`q.name.${q.kind}`)}</button>)}
      </div>
      <p className="small" role="status">{copied === null ? '' : t(copied.ok ? 'q.copied' : 'q.copyFailed')}</p>
      {copied && <p className="small wrap question-text">{visible(copied.text)}</p>}
    </div>
  );
}
