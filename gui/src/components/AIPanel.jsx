import { useEffect, useRef, useState } from 'react';
import { api, streamSSE } from '../lib/api.js';
import { chats, draftKey, useDraftOf } from '../lib/drafts.js';
import { problem } from '../lib/errors.js';
import { useT } from '../lib/i18n.js';
import { keepNewest, takePictures } from '../lib/pictures.js';
import { externalUrl, jsonText, middle, visible } from '../lib/safe.js';
import { ApprovalQueue } from './Approval.jsx';
import { AiConsent, AssistantCard } from './Assistant.jsx';
import { LevelBadge, Zoomable } from './common.jsx';
import { Questions } from './Questions.jsx';

const PROVIDER_NAMES = { anthropic: 'Anthropic (Claude)', openai: 'OpenAI', xai: 'xAI (Grok)', ollama: 'Ollama' };

/** Inline markdown subset → React nodes: `code`, **bold**, *italic*; URLs become plain text + "Open…". */
function inline(text, onOpen, keyBase, t) {
  const out = [];
  const re = /(`[^`]+`|\*\*[^*]+\*\*|\*[^*]+\*|https?:\/\/[^\s<>"'`)]+)/g;
  let last = 0;
  let m;
  let i = 0;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(visible(text.slice(last, m.index)));
    const tok = m[0];
    const k = `${keyBase}-${i++}`;
    if (tok.startsWith('`')) out.push(<code key={k}>{visible(tok.slice(1, -1))}</code>);
    else if (tok.startsWith('**')) out.push(<strong key={k}>{visible(tok.slice(2, -2))}</strong>);
    else if (tok.startsWith('*')) out.push(<em key={k}>{visible(tok.slice(1, -1))}</em>);
    else {
      out.push(<span key={k} className="mono">{visible(tok)}</span>);
      out.push(<button key={`${k}-o`} type="button" className="btn ghost small" onClick={() => onOpen(tok)}>{t('common.open')}</button>);
    }
    last = m.index + tok.length;
  }
  if (last < text.length) out.push(visible(text.slice(last)));
  return out;
}

/** Assistant text: paragraphs, lists, fenced code. Never HTML, never live links or images. */
export function MarkdownLite({ text, onOpen }) {
  const { t } = useT();
  const blocks = [];
  const parts = String(text || '').split(/```/);
  parts.forEach((part, pi) => {
    if (pi % 2 === 1) {
      blocks.push(<pre key={`c${pi}`} className="mono code-block">{visible(part.replace(/^\w*\n/, ''))}</pre>);
      return;
    }
    part.split(/\n{2,}/).forEach((para, j) => {
      const lines = para.split('\n').filter((l) => l.trim());
      if (!lines.length) return;
      const k = `p${pi}-${j}`;
      if (lines.every((l) => /^\s*([-*]|\d+\.)\s+/.test(l))) {
        const ordered = /^\s*\d+\./.test(lines[0]);
        const items = lines.map((l, n) => <li key={n}>{inline(l.replace(/^\s*([-*]|\d+\.)\s+/, ''), onOpen, `${k}-${n}`, t)}</li>);
        blocks.push(ordered ? <ol key={k}>{items}</ol> : <ul key={k}>{items}</ul>);
      } else {
        blocks.push(<p key={k}>{inline(lines.join(' '), onOpen, k, t)}</p>);
      }
    });
  });
  return <div className="md">{blocks}</div>;
}

/** Pages that a web search found or an answer cites. The text comes from strangers: never a live link. */
function PageList({ pages, onOpen }) {
  const { t } = useT();
  return (
    <ul className="web-pages small">
      {pages.filter((p) => externalUrl(p?.url).ok).slice(0, 20).map((p) => (
        <li key={p.url}>
          {p.title && <>{visible(p.title)} </>}<span className="mono muted wrap">{middle(p.url, 80)}</span>
          <button type="button" className="btn ghost small" onClick={() => onOpen(p.url)}>{t('common.open')}</button>
        </li>
      ))}
    </ul>
  );
}

const SEARCH_ERRORS = new Map([['max_uses_exceeded', 'ai.searchLimit'], ['too_many_requests', 'ai.searchBusy']]);

/** The web search of the AI company itself: what it looked for, always in sight, and what it found. */
function SearchCard({ c, onOpen }) {
  const { t } = useT();
  const [open, setOpen] = useState(false);
  const r = c.result;
  const pages = Array.isArray(r?.data?.results) ? r.data.results : [];
  return (
    <div className={`toolcall ${c.status}`}>
      <button type="button" className="toolcall-head" aria-expanded={open} disabled={!pages.length} onClick={() => setOpen(!open)}>
        <span>{t('ai.search')}</span> <span className="wrap">{visible(c.args?.query)}</span>
        <span className="muted"> · {!r ? t('ai.running') : r.ok ? t('ai.searchFound', { n: pages.length }) : t(SEARCH_ERRORS.get(r.code) || 'ai.searchFailed')}</span>
        {pages.length > 0 && <span aria-hidden="true">{open ? '▾' : '▸'}</span>}
      </button>
      {open && <div className="toolcall-body"><p className="muted small">{t('ai.untrusted')}</p><PageList pages={pages} onOpen={onOpen} /></div>}
    </div>
  );
}

function ToolCallCard({ c }) {
  const { t } = useT();
  const [open, setOpen] = useState(false);
  const lvl = c.name === 'request_active' ? 'active' : 'passive';
  return (
    <div className={`toolcall ${c.status}`}>
      <button type="button" className="toolcall-head" aria-expanded={open} onClick={() => setOpen(!open)}>
        <span>{t('ai.tool')}</span> <span className="mono">{visible(c.name)}</span> <LevelBadge level={lvl} />
        <span className="muted"> · {t(`ai.${c.status}`)}</span> <span aria-hidden="true">{open ? '▾' : '▸'}</span>
      </button>
      {open && (
        <div className="toolcall-body">
          <pre className="mono small">{jsonText(c.args, 2000)}</pre>
          {c.result !== undefined && (
            <figure className="data-quote-wrap">
              <figcaption className="muted small">{t('ai.untrusted')}</figcaption>
              <pre className="mono data-quote">{jsonText(c.result, 4000)}</pre>
            </figure>
          )}
        </div>
      )}
      {c.pictures?.map((p) => (
        <figure key={p.sha256} className="seen">
          <Zoomable src={p.src} title={t('ai.seen')} />
          <figcaption className="muted small"><strong>{t('ai.seen')}</strong> · {p.width}×{p.height} · {t('ai.untrusted')}</figcaption>
        </figure>
      ))}
      {c.dropped && <p className="seen muted small">{t('ai.seenDropped')}</p>}
    </div>
  );
}

/** What an answer cites, each address once. */
export function addPages(had, more) {
  const all = [...(had || []), ...(Array.isArray(more) ? more : [])].filter((p) => typeof p?.url === 'string');
  return all.filter((p, i) => all.findIndex((q) => q.url === p.url) === i).slice(0, 20);
}

const NONE = new Map();

export function AIPanel({ caseInfo, hasPictures, onOpenExternal, onOpenSettings, approvals, approvalsError, receipts, netMode,
  onResolve, reduceMotion, tz, queueRef, onApprovalHint, composerRef, active, pane, paneTitle, onCaseSaved, onAssistantOpened, onCases, nodes = NONE, chosen = null }) {
  const { t } = useT();
  const [providers, setProviders] = useState(null);
  const [perr, setPerr] = useState(null);
  const [provider, setProvider] = useState('');
  const [items, setItems] = useState(() => chats.get(caseInfo?.name) || []);       // {role, text} | {tool}
  const [draft, setDraft] = useDraftOf(draftKey('chat', caseInfo?.name || ''));
  const [busy, setBusy] = useState(false);
  const abort = useRef(null);
  const listRef = useRef(null);
  const [prepared, setPrepared] = useState('');

  useEffect(() => {          // again whenever the panel is shown: the settings may have changed
    if (!active) return;
    api.get('/api/ai/providers').then((l) => {
      setProviders(l);
      setPerr(null);
      const usable = l.filter((p) => p.enabled && (p.configured || p.local));
      setProvider((cur) => cur || (usable.find((p) => p.local) || usable[0] || {}).id || '');
    }).catch((e) => setPerr(e.status === 503 ? t('set.aiUnavailable') : problem(e, t)));
  }, [t, active]);
  useEffect(() => { if (caseInfo?.name) chats.set(caseInfo.name, items); }, [items, caseInfo?.name]);      // still there when the panel is opened again
  useEffect(() => { listRef.current?.scrollTo?.(0, listRef.current.scrollHeight); }, [items]);
  useEffect(() => () => abort.current?.abort(), []);

  const usableProviders = (providers || []).filter((p) => p.enabled && (p.configured || p.local));
  const prov = (providers || []).find((p) => p.id === provider);
  const external = prov && !prov.local;
  const maySearch = caseInfo?.[prov?.id === 'openai' ? 'ai_web_search_openai' : 'ai_web_search'];       // each company charges: agreed one by one
  const blocked = !caseInfo || !prov || (external && !caseInfo.allow_external_llm);
  const caseApprovals = approvals.filter((a) => !caseInfo || a.case === caseInfo.name);

  const send = async (e) => {
    e.preventDefault();
    const text = draft.trim();
    if (!text || blocked || busy) return;
    const history = items.filter((x) => x.role).map((x) => ({ role: x.role, content: x.text }));
    history.push({ role: 'user', content: text });
    setItems((xs) => [...xs, { role: 'user', text }, { role: 'assistant', text: '' }]);
    setDraft('');
    setBusy(true);
    const ctl = new AbortController();
    abort.current = ctl;
    const patchLast = (fn) => setItems((xs) => {
      const copy = xs.slice();
      for (let i = copy.length - 1; i >= 0; i--) if (copy[i].role === 'assistant') { copy[i] = fn(copy[i]); break; }
      return copy;
    });
    try {
      await streamSSE('/api/ai/chat', {
        method: 'POST', signal: ctl.signal,
        body: { case: caseInfo.name, provider, messages: history.slice(-100) },
        onEvent: (_name, ev) => {
          if (ev.type === 'delta') patchLast((m) => ({ ...m, text: (m.text + String(ev.text || '')).slice(0, 200_000) }));
          else if (ev.type === 'tool_call') setItems((xs) => [...xs, { tool: { id: ev.id, name: ev.name, args: ev.args, status: 'running' } }]);
          else if (ev.type === 'tool_result') {
            const got = takePictures(ev.result);
            setItems((xs) => keepNewest(xs.map((x) => (x.tool && x.tool.id === ev.id ? { tool: { ...x.tool, status: 'done', ...got } } : x))));
          }
          else if (ev.type === 'sources') patchLast((m) => ({ ...m, sources: addPages(m.sources, ev.items) }));
          else if (ev.type === 'web_search_refused') setItems((xs) => (xs.some((x) => x.note === 'ai.searchRefused') ? xs : [...xs, { note: 'ai.searchRefused' }]));
          else if (ev.type === 'approval_required') onApprovalHint();
          else if (ev.type === 'ai_web_required') setItems((xs) => [...xs, { consent: 'ai_web' }]);
          else if (ev.type === 'ai_images_required') setItems((xs) => [...xs, { consent: 'ai_images' }]);
          else if (ev.type === 'error') setItems((xs) => [...xs, { error: String(ev.message || 'error') }]);
        },
      });
    } catch (x) {
      if (x.name !== 'AbortError') setItems((xs) => [...xs, { error: problem(x, t) }]);
    } finally {
      setBusy(false);
      abort.current = null;
    }
  };

  const queue = (
    <ApprovalQueue approvals={caseApprovals} error={approvalsError} receipts={receipts} netMode={netMode}
      onResolve={onResolve} reduceMotion={reduceMotion} tz={tz} queueRef={queueRef} />
  );
  const chatUsable = !perr && usableProviders.length > 0 && !blocked;
  const here = !!pane?.open && pane.case === caseInfo?.name;
  const beside = <AssistantCard nodes={nodes} chosen={chosen} offer={here || (!!providers && !chatUsable)} caseInfo={caseInfo} hasPictures={hasPictures} netMode={netMode} pane={pane} paneTitle={paneTitle} onCaseSaved={onCaseSaved} onOpened={onAssistantOpened} onCases={onCases} />;
  if (!perr && !providers) return <div className="ai-panel">{beside}{queue}</div>;      // nothing that moves away a moment later
  if (perr || !usableProviders.length) {
    return (
      <div className="ai-panel">
        {beside}
        {queue}
        <div className="card ai-none">
          <strong>{t('ai.none')}</strong>
          <p className="muted small">{t('ai.noneHint')}</p>
          {perr ? <p className="inline-error small">{visible(perr)}</p> : (
            <div className="row">
              <button type="button" className="btn primary small" onClick={onOpenSettings}>{t('ai.setupLocal')}</button>
              <button type="button" className="btn secondary small" onClick={onOpenSettings}>{t('ai.setupExternal')}</button>
            </div>
          )}
        </div>
      </div>
    );
  }
  return (
    <div className="ai-panel">
      {beside}
      <div className="ai-head">
        <label className="sr-only" htmlFor="ai-provider">{t('ai.provider')}</label>
        <select id="ai-provider" className="input small" value={provider} onChange={(e) => setProvider(e.target.value)}>
          {usableProviders.map((p) => <option key={p.id} value={p.id}>{visible(p.name)}</option>)}
        </select>
        {prov && <span className="muted small mono">{visible(prov.model)}</span>}
      </div>
      {external && caseInfo?.allow_external_llm && (
        <p className="banner info small">{t('ai.extNotice', { provider: PROVIDER_NAMES[prov.id] || visible(prov.name) })}</p>
      )}
      {!blocked && caseInfo.ai_web && prov.web_search === false && <p className="muted small">{t('ai.noSearch')}</p>}
      {!blocked && prov.id === 'openai' && prov.web_search && caseInfo.ai_web && maySearch !== false && <p className="muted small">{t('ai.searchOpenai')}</p>}
      {!blocked && caseInfo.ai_web && prov.web_search && maySearch === false && <p className="muted small">{t('ai.searchOld')}</p>}
      {external && caseInfo && !caseInfo.allow_external_llm && <p className="banner warn small">{t('ai.extOff')}</p>}
      {queue}
      <div className="messages" ref={listRef} aria-live="off">
        {!caseInfo && <p className="muted">{t('ai.noCase')}</p>}
        {items.map((it, i) => {
          if (it.tool?.name === 'web_search') return <SearchCard key={`t${i}`} c={it.tool} onOpen={onOpenExternal} />;
          if (it.note) return <p key={`n${i}`} className="muted small">{t(it.note)}</p>;
          if (it.tool) return <ToolCallCard key={`t${i}`} c={it.tool} />;
          if (it.consent) return <AiConsent key={`w${i}`} kind={it.consent} caseInfo={caseInfo} onCaseSaved={onCaseSaved} />;
          if (it.error) return <p key={`e${i}`} className="inline-error small">{visible(it.error)}</p>;
          return it.role === 'user'
            ? <div key={i} className="msg user"><p className="wrap">{visible(it.text)}</p></div>
            : <div key={i} className="msg assistant">{it.text ? <MarkdownLite text={it.text} onOpen={onOpenExternal} /> : busy && <span className="caret" aria-label="…" />}
              {it.sources?.length > 0 && <div className="cited"><p className="muted small">{t('ai.sources')}</p><PageList pages={it.sources} onOpen={onOpenExternal} /></div>}
            </div>;
        })}
      </div>
      {chatUsable && !here && !items.length && <Questions nodes={nodes} chosen={chosen} disabled={!!draft.trim() && draft !== prepared}
        onPick={(text) => { setDraft(text); setPrepared(text); document.getElementById('ai-composer')?.focus(); }} />}
      <form className="composer" onSubmit={send}>
        <label className="sr-only" htmlFor="ai-composer">{t('ai.placeholder')}</label>
        <textarea id="ai-composer" ref={composerRef} className="input" rows={2} value={draft} maxLength={32000}
          placeholder={blocked && caseInfo && external ? t('ai.extOff') : t('ai.placeholder')} disabled={blocked}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => { if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing && e.keyCode !== 229) { e.preventDefault(); send(e); } }} />
        {busy
          ? <button type="button" className="btn secondary" onClick={() => abort.current?.abort()}>{t('ai.stop')}</button>
          : <button type="submit" className="btn primary" disabled={blocked || !draft.trim()}>{t('ai.send')}</button>}
      </form>
    </div>
  );
}
