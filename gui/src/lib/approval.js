// Approval-card rules (docs/design/ux.md §6.2) as pure functions, so they are unit-tested
// independently of rendering. The backend enforces the same rules again (arm delay via the
// confirm nonce, scope, ACTIVE authorisation, optional native dialog).

export const ARM_MS = 1500;

/** Fields whose change re-arms the card (content changed => 1.5 s delay again). */
export function contentKey(a) {
  if (!a) return '';
  return JSON.stringify([
    a.id, a.status, a.level, a.tool, a.actor, a.reason, a.args,
    a.target && a.target.raw, a.target && a.target.in_scope, a.scope,
  ]);
}

export function level(a) {
  const l = a && a.level;
  if (l === 'passive' && a.args && typeof a.args.dns_name === 'string') return l;   // one name sent to DNS
  return l === 'direct' || l === 'active' ? l : 'active';   // unknown => strictest
}

/**
 * Decide whether Approve may be activated.
 * @returns {{enabled: boolean, reason: string|null, armedIn: number}}
 */
export function approveState(a, { armedAt, now, authorised, busy }) {
  const armedIn = Math.max(0, ARM_MS - (now - armedAt));
  const no = (reason) => ({ enabled: false, reason, armedIn });
  if (!a || a.status !== 'pending') return no('resolved');
  if (busy) return no('busy');
  if (!a.confirm) return no('no_confirm');
  const t = a.target || {};
  if (t.in_scope === false && level(a) !== 'passive') return no('out_of_scope');
  if (level(a) === 'active') {
    if (t.in_scope !== true) return no('scope_unknown');
    if (!authorised) return no('need_authorised');
  }
  if (armedIn > 0) return no('arming');
  return { enabled: true, reason: null, armedIn: 0 };
}

/**
 * Only a real user activation may approve: a trusted click (mouse, or Space/Enter on the
 * focused button). Script-dispatched clicks (el.click(), dispatchEvent) are not trusted.
 */
export function isHumanActivation(event) {
  const ne = event && (event.nativeEvent || event);
  return Boolean(ne && ne.isTrusted === true && ne.type === 'click');
}

/** Human-readable requester: "Claude (ai:anthropic)". */
const ACTORS = {
  'ai:anthropic': 'Claude',
  'ai:openai': 'OpenAI',
  'ai:xai': 'Grok',
  'ai:ollama': 'Local model',
  'mcp:claude-code': 'Claude Code',
  'mcp:codex': 'Codex',
};
export function actorName(actor) {
  const a = String(actor || '');
  if (ACTORS[a]) return ACTORS[a];
  if (a.startsWith('mcp:')) return `MCP client ${a.slice(4)}`;
  if (a.startsWith('ai:')) return `AI ${a.slice(3)}`;
  if (a === 'gui') return 'you (Studio)';
  if (a === 'cli') return 'you (terminal)';
  return a || 'unknown';
}

/** Should the card take focus (Deny) when it appears? Not while the user types. */
export function shouldStealFocus(activeElement) {
  if (!activeElement) return true;
  const tag = (activeElement.tagName || '').toLowerCase();
  if (tag === 'textarea' || activeElement.isContentEditable) return false;
  if (tag === 'input') {
    const type = (activeElement.type || 'text').toLowerCase();
    return !['text', 'search', 'password', 'email', 'url', 'tel', 'number'].includes(type);
  }
  return true;
}
