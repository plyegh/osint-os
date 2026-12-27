// Rendering tests in jsdom: untrusted data stays text; the approval card fails safe.
import { act } from 'react';
import { createRoot } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { MarkdownLite } from '../src/components/AIPanel.jsx';
import { ApprovalCard } from '../src/components/Approval.jsx';
import { EntityChip } from '../src/components/common.jsx';

globalThis.IS_REACT_ACT_ENVIRONMENT = true;
const EVIL = '<img src=x onerror="window.__pwned=1"><script>window.__pwned=1</script>';
let host;
let root;
beforeEach(() => { host = document.createElement('div'); document.body.appendChild(host); root = createRoot(host); });
afterEach(() => { act(() => root.unmount()); host.remove(); vi.useRealTimers(); });

describe('untrusted data is rendered as text', () => {
  it('EntityChip', () => {
    act(() => root.render(<EntityChip type="domain" value={EVIL} max={500} />));
    expect(host.querySelector('img')).toBeNull();
    expect(host.querySelector('script')).toBeNull();
    expect(host.textContent).toContain('<img src=x');
    expect(window.__pwned).toBeUndefined();
  });
  it('MarkdownLite never creates links, images or raw HTML', () => {
    const md = `Hello **bold** ${EVIL}\n\n- [click](javascript:alert(1))\n- https://evil.example/x\n\n\`\`\`\n<b>code</b>\n\`\`\`\n![img](https://evil.example/i.png)`;
    act(() => root.render(<MarkdownLite text={md} onOpen={() => {}} />));
    expect(host.querySelector('a, img, script, iframe')).toBeNull();
    expect(host.querySelector('strong').textContent).toBe('bold');
    expect(host.querySelector('pre').textContent).toContain('<b>code</b>');
    expect([...host.querySelectorAll('button')].length).toBeGreaterThan(0);   // "Open…" actions only
  });
});

describe('ApprovalCard', () => {
  const approval = { id: 'apr-1', case: 'acme', status: 'pending', level: 'active', confirm: 'n'.repeat(32),
    actor: 'ai:anthropic', tool: 'request_active', args: { target: '203.0.113.7', modules: ['infra.portscan'] },
    reason: EVIL, created: Date.now() / 1000, target: { raw: '203.0.113.7', type: 'ip', value: '203.0.113.7', in_scope: true } };

  it('focuses Deny, keeps Approve disabled while arming and without the authorisation tick', () => {
    vi.useFakeTimers();
    const onResolve = vi.fn(async () => {});
    act(() => root.render(<ApprovalCard a={approval} netMode="direct" onResolve={onResolve} index={0} total={1} />));
    const [deny, approve] = host.querySelectorAll('.appr-actions button');
    expect(document.activeElement).toBe(deny);
    expect(approve.disabled).toBe(true);
    expect(host.querySelector('img')).toBeNull();                     // reason rendered as text
    act(() => { vi.advanceTimersByTime(2000); });
    expect(approve.disabled).toBe(true);                               // ACTIVE: checkbox still unticked
    const box = host.querySelector('input[type=checkbox]');
    act(() => { box.click(); });
    act(() => { vi.advanceTimersByTime(200); });
    expect(approve.disabled).toBe(false);
    act(() => { approve.click(); });                                    // script click: isTrusted=false
    expect(onResolve).not.toHaveBeenCalled();
  });

  it('Escape denies', async () => {
    const onResolve = vi.fn(async () => {});
    act(() => root.render(<ApprovalCard a={{ ...approval, level: 'direct' }} netMode="tor" onResolve={onResolve} index={0} total={1} />));
    const card = host.querySelector('.approval-card');
    await act(async () => { card.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true })); });
    expect(onResolve).toHaveBeenCalledWith(expect.objectContaining({ id: 'apr-1' }), 'deny', expect.anything());
  });

  it('out-of-scope target can never be approved', () => {
    vi.useFakeTimers();
    act(() => root.render(<ApprovalCard a={{ ...approval, level: 'direct', target: { raw: 'x', in_scope: false } }}
      netMode="direct" onResolve={vi.fn()} index={0} total={1} />));
    act(() => { vi.advanceTimersByTime(3000); });
    const approve = host.querySelectorAll('.appr-actions button')[1];
    expect(approve.disabled).toBe(true);
    expect(host.textContent).toContain('Add it to the authorised targets in the case settings first');
  });
});
