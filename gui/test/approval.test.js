import { describe, expect, it } from 'vitest';
import { actorName, approveState, ARM_MS, contentKey, isHumanActivation, level, shouldStealFocus } from '../src/lib/approval.js';

const base = { id: 'apr-1', status: 'pending', level: 'direct', confirm: 'nonce-nonce-nonce-1',
  target: { raw: '203.0.113.7', in_scope: true }, actor: 'ai:anthropic', tool: 'request_active', args: {} };
const at = (a, opts) => approveState(a, { armedAt: 0, now: ARM_MS, authorised: false, busy: false, ...opts });

describe('approveState', () => {
  it('is disabled while arming (1.5 s)', () => {
    expect(at(base, { now: 0 }).enabled).toBe(false);
    expect(at(base, { now: ARM_MS - 1 }).reason).toBe('arming');
    expect(at(base, { now: ARM_MS }).enabled).toBe(true);
  });
  it('refuses out-of-scope targets', () => {
    expect(at({ ...base, target: { in_scope: false } }).reason).toBe('out_of_scope');
  });
  it('ACTIVE needs in-scope target AND the authorisation tick', () => {
    const a = { ...base, level: 'active' };
    expect(at(a).reason).toBe('need_authorised');
    expect(at(a, { authorised: true }).enabled).toBe(true);
    expect(at({ ...a, target: { in_scope: null } }, { authorised: true }).reason).toBe('scope_unknown');
  });
  it('unknown level is treated as ACTIVE (fail closed)', () => {
    expect(level({ level: 'weird' })).toBe('active');
    expect(at({ ...base, level: 'weird' }).enabled).toBe(false);
  });
  it('needs a server nonce, a pending status and no request in flight', () => {
    expect(at({ ...base, confirm: undefined }).enabled).toBe(false);
    expect(at({ ...base, status: 'approved' }).enabled).toBe(false);
    expect(at(base, { busy: true }).enabled).toBe(false);
  });
  it('content key changes when anything shown changes (re-arm)', () => {
    expect(contentKey(base)).not.toBe(contentKey({ ...base, reason: 'changed' }));
    expect(contentKey(base)).not.toBe(contentKey({ ...base, target: { raw: 'x', in_scope: true } }));
    expect(contentKey(base)).toBe(contentKey({ ...base }));
  });
});

describe('human activation', () => {
  it('only trusted click events count', () => {
    expect(isHumanActivation({ nativeEvent: { isTrusted: true, type: 'click' } })).toBe(true);
    expect(isHumanActivation({ nativeEvent: { isTrusted: false, type: 'click' } })).toBe(false);
    expect(isHumanActivation({ nativeEvent: { isTrusted: true, type: 'keydown' } })).toBe(false);
    expect(isHumanActivation(null)).toBe(false);
  });
  it('does not steal focus from text entry', () => {
    expect(shouldStealFocus({ tagName: 'TEXTAREA' })).toBe(false);
    expect(shouldStealFocus({ tagName: 'INPUT', type: 'text' })).toBe(false);
    expect(shouldStealFocus({ tagName: 'INPUT', type: 'checkbox' })).toBe(true);
    expect(shouldStealFocus({ tagName: 'BODY' })).toBe(true);
  });
  it('names actors', () => {
    expect(actorName('ai:anthropic')).toBe('Claude');
    expect(actorName('mcp:foo')).toBe('MCP client foo');
  });
});

it('a passive request may leave the scope only when it names what is sent to DNS (C7)', () => {
  const a = { id: 'x', status: 'pending', level: 'passive', confirm: 'n', target: { in_scope: false }, args: { dns_name: 'other.test' } };
  const at = { armedAt: 0, now: ARM_MS, authorised: false, busy: false };
  expect(approveState(a, at).enabled).toBe(true);
  expect(approveState({ ...a, args: {} }, at).enabled).toBe(false);
});
