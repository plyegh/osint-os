// 0.8.0: graph layout, network badge, source check, languages, codes, signature, frames, "looks alike".
import { act } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { relationLabel } from '../src/components/Graph.jsx';
import { Inspector } from '../src/components/Inspector.jsx';
import { OcrLanguages } from '../src/components/Settings.jsx';
import { TopBar } from '../src/components/Shell.jsx';
import { SourceCheck } from '../src/components/SourceCheck.jsx';
import { translate } from '../src/lib/i18n.js';
import { placing, startLayout } from '../src/lib/layout.js';
import { codesOf, framesOf, listed, shortTime, signatureOf } from '../src/lib/media.js';
import { checkResults, newRun, notesIncomplete, reduceRun } from '../src/lib/run.js';
import { checkEvent, groupSources, sourceState } from '../src/lib/sources.js';
import { click, json, mount, tick } from './helpers.jsx';

const EVIL = '<img src=x onerror="window.__pwned=1">';
let view;
afterEach(async () => { await view?.done(); view = null; delete globalThis.EventSource; });
const t = (k, p) => translate('en', k, p);

const run = (nodes, edges, opt) => { const g = placing(nodes, edges, opt); let r; do r = g.next(); while (!r.done); return r.value; };
/** Hubs with items of the same connections, small stars, loose items. */
function sample(n, seed = 5) {
  let s = seed;
  const rnd = () => { s = (s * 48271) % 2147483647; return s / 2147483647; };
  const nodes = [];
  const edges = [];
  const add = (id) => { nodes.push({ id, w: 54 + Math.floor(rnd() * 150), h: 58 }); return id; };
  while (nodes.length < n * 0.7) {
    const hub = add(`hub${nodes.length}`);
    const ips = [1, 2, 3].map((i) => add(`${hub}-ip${i}`));
    for (let i = 0; i < 30; i += 1) { const x = add(`${hub}-${i}`); edges.push({ source: x, target: hub }); if (i % 3) edges.push({ source: x, target: ips[i % 3] }); }
  }
  while (nodes.length < n * 0.9) { const f = add(`file${nodes.length}`); for (let i = 0; i < 5; i += 1) edges.push({ source: add(`${f}-${i}`), target: f }); }
  while (nodes.length < n) add(`loose${nodes.length}`);
  return { nodes, edges };
}
function overlaps(nodes, at) {
  let n = 0;
  nodes.forEach((a, i) => nodes.slice(i + 1).forEach((b) => {
    const [p, q] = [at.get(a.id), at.get(b.id)];
    if (Math.abs(p.x - q.x) < (a.w + b.w) / 2 - 1 && Math.abs(p.y - q.y) < (a.h + b.h) / 2 - 1) n += 1;
  }));
  return n;
}

describe('graph layout', () => {
  it('places every item, no box on another one, the same way each time', () => {
    for (const n of [1, 2, 3, 12, 120, 300]) {
      const { nodes, edges } = sample(n);
      const at = run(nodes, edges, { seed: 3 });
      expect(at.size).toBe(nodes.length);
      expect([...at.values()].every((p) => Number.isFinite(p.x) && Number.isFinite(p.y))).toBe(true);
      expect([n, overlaps(nodes, at)]).toEqual([n, 0]);
      expect([...run(nodes, edges, { seed: 3 })]).toEqual([...at]);
    }
  });
  it('copes with tangled graphs, loops, double and dangling lines', () => {
    const nodes = Array.from({ length: 80 }, (_, i) => ({ id: `n${i}`, w: 100, h: 58 }));
    const edges = nodes.flatMap((a, i) => [1, 7, 19].map((k) => ({ source: a.id, target: `n${(i * k + k) % 80}` })));
    edges.push({ source: 'n1', target: 'n1' }, { source: 'n1', target: 'nobody' }, edges[0]);
    expect(overlaps(nodes, run(nodes, edges))).toBe(0);
    expect(run([], []).size).toBe(0);
  });
  it('leaves items that have a place where they are and puts new ones into free space near their neighbour', () => {
    const { nodes, edges } = sample(100);
    const first = run(nodes, edges);
    const old = nodes.map((n) => ({ ...n, ...first.get(n.id) }));
    const fresh = [...Array.from({ length: 6 }, (_, i) => ({ id: `new${i}`, w: 120, h: 58 })), { id: 'alone', w: 90, h: 58 }];
    const more = run([...old, ...fresh], [...edges, ...fresh.slice(0, 6).map((n) => ({ source: n.id, target: 'hub0' }))]);
    expect([...more.keys()].sort()).toEqual(fresh.map((n) => n.id).sort());
    const all = new Map([...first, ...more]);
    expect(overlaps([...nodes, ...fresh], all)).toBe(0);
    const [hub, box] = [first.get('hub0'), [...first.values()]];
    const farthest = Math.max(...box.map((p) => Math.hypot(p.x - hub.x, p.y - hub.y)));
    expect(Math.hypot(more.get('new0').x - hub.x, more.get('new0').y - hub.y)).toBeLessThan(farthest);
  });
  it('puts what comes from a single first item around it', () => {
    const more = run([{ id: 'a', w: 90, h: 58, x: 500, y: -200 }, ...[1, 2, 3].map((i) => ({ id: `b${i}`, w: 90, h: 58 }))], [1, 2, 3].map((i) => ({ source: `b${i}`, target: 'a' })));
    expect(more.has('a')).toBe(false);
    for (const p of more.values()) expect(Math.hypot(p.x - 500, p.y + 200)).toBeLessThan(250);
  });
  it('gives the page its turn, can be cancelled, and can be told to finish', async () => {
    const { nodes, edges } = sample(300);
    let clock = 0;
    let turns = 0;
    const opt = { now: () => (clock += 5), later: (f) => { turns += 1; setTimeout(f, 0); } };
    expect((await startLayout(nodes, edges, opt).promise).size).toBe(300);
    expect(turns).toBeGreaterThan(10);
    const stopped = startLayout(nodes, edges, opt);
    stopped.cancel();
    expect(await stopped.promise).toBeNull();
    turns = 0;
    const hurried = startLayout(nodes, edges, opt);
    hurried.finish();
    const at = await hurried.promise;
    expect(overlaps(nodes, at)).toBe(0);
  });
});

describe('network badge', () => {
  const bar = (over) => <TopBar cases={[]} caseName={null} onCase={() => {}} onNewCase={() => {}} netMode="tor" status={{ state: 'loading', n: 0 }} pending={0} {...over} />;
  it('says the mode while the self-test is still running, and waits only for its own answer', async () => {
    view = await mount(bar());
    const pill = (s) => view.host.querySelector(`.pill[class*="${s}"]`);
    expect(pill('net-').textContent).toContain('Tor');
    expect(pill('net-').getAttribute('aria-label')).toContain('Tor: investigation traffic');
    expect(pill('net-').className).not.toContain('loading');
    expect(pill('sec-').textContent).toContain('…');
    await view.done();
    view = await mount(bar({ netMode: 'loading', status: { state: 'ok', n: 0 } }));
    expect(pill('net-').textContent).toContain('Reading');
    expect(pill('sec-').textContent).toContain('Protected');
  });
});

class FakeStream {
  static last = null;
  static CLOSED = 2;
  constructor(url) { this.url = url; this.on = {}; this.readyState = 1; FakeStream.last = this; }
  addEventListener(k, f) { this.on[k] = f; }
  close() { this.readyState = 2; }
  send(kind, data, module = '') { return act(async () => this.on.run({ data: JSON.stringify({ kind, module, data }) })); }
  end() { return act(async () => { this.on.end({ data: '{}' }); await Promise.resolve(); }); }
}

describe('source check', () => {
  const src = (name, state, code = '', more = {}) => ({ name, title: `T ${name}`, title_ko: `한 ${name}`, state, code, detail: '', ms: state ? 1200 : null, at: state ? 1_700_000_000 : null, ...more });
  const rowsOf = () => [...view.host.querySelectorAll('[data-source]')].map((x) => x.dataset.source);
  const button = (name) => [...view.host.querySelectorAll('button')].find((b) => b.textContent.trim() === name || b.getAttribute('aria-label') === name);

  it('sorts problems first and knows only the states of the contract', () => {
    const g = groupSources([src('a', 'works'), src('b', 'skipped', 'large_tool'), src('c', 'unreachable', 'timeout'), src('d', null), src('e', 'needs_key'), src('f', 'changed'), src('g', EVIL), null]);
    expect(g.asked.map((s) => s.name)).toEqual(['f', 'c', 'e', 'a']);
    expect(g.bad.map((s) => s.name)).toEqual(['f', 'c']);
    expect(g.skipped.map((s) => s.name)).toEqual(['b']);
    expect(g.never.map((s) => s.name)).toEqual(['d', 'g']);
    expect(g.offline).toBe(false);
    expect(groupSources(['a', 'b', 'c'].map((n) => src(n, 'unreachable', 'offline'))).offline).toBe(true);
    expect(sourceState(undefined)).toBe('none');
    expect(checkEvent('no json')).toBeNull();
    expect(checkEvent('null')).toBeNull();
    expect(checkEvent('{"kind":"entity"}')).toBeNull();
  });
  it('asks nothing by itself; the button starts it, shows progress and results, and stops it', async () => {
    globalThis.EventSource = FakeStream;
    const sent = [];
    let list = { checked_at: null, running: null, sources: [src('infra.a', null), src('infra.b', null)] };
    globalThis.fetch = vi.fn(async (url, o = {}) => {
      sent.push(`${o.method || 'GET'} ${url} ${o.body || ''}`.trim());
      if (o.method === 'POST') return json({ id: 'r1' });
      if (o.method === 'DELETE') return new Response(null, { status: 204 });
      return json(list);
    });
    view = await mount(<SourceCheck utc />);
    await tick();
    expect(sent).toEqual(['GET /api/sources']);
    expect(view.host.textContent).toContain('Never checked');
    expect(view.host.querySelector('#sc-what').textContent).toContain('never anything from your cases');
    expect(button('Check the sources').getAttribute('aria-describedby')).toBe('sc-what');
    await click(button('Check the sources'));
    await tick();
    expect(sent.at(-1)).toBe('POST /api/sources/check {}');
    const es = FakeStream.last;
    expect(es.url).toBe('/api/sources/check/r1/events');
    await es.send('sources_started', { names: ['infra.a', 'infra.b'] });
    expect(view.host.querySelector('[data-source="infra.a"]').textContent).toContain('Asking now');
    await es.send('source_checked', src('infra.a', 'changed', 'changed_form', { detail: `odd (${EVIL})` }), 'infra.a');
    expect(view.host.querySelector('[role=status]').textContent).toBe('1 of 2 asked');
    expect(view.host.textContent).toContain('Answers differently than expected');
    expect(view.host.textContent).toContain(EVIL);
    expect(view.host.querySelector('img')).toBeNull();
    await click(button('Stop'));
    await tick();
    expect(sent.at(-1)).toBe('DELETE /api/sources/check');
    list = { checked_at: 1_700_000_000, running: null, sources: [src('infra.a', 'changed', 'changed_form'), src('infra.b', 'works')] };
    await es.end();
    await tick();
    expect(rowsOf()).toEqual(['infra.a', 'infra.b']);
    expect(view.host.textContent).toContain('Last check 2023-11-14 22:13:20 UTC');
    await click(button('Ask again: T infra.a'));
    await tick();
    expect(sent.at(-1)).toBe('POST /api/sources/check {"names":["infra.a"]}');
  });
  it('joins a check that runs already', async () => {
    globalThis.EventSource = FakeStream;
    let running = null;
    globalThis.fetch = vi.fn(async (url, o = {}) => (o.method === 'POST' ? new Response('{"detail":"x","code":"check_running"}', { status: 409, headers: { 'content-type': 'application/json' } })
      : json({ checked_at: null, running, sources: [src('infra.a', null)] })));
    view = await mount(<SourceCheck />, 'ko');
    await tick();
    running = 'r9';
    await click(button('출처 확인하기'));
    await tick();
    expect(FakeStream.last.url).toBe('/api/sources/check/r9/events');
    expect(view.host.querySelector('[role=alert]')).toBeNull();
    expect(button('멈추기')).toBeTruthy();
  });
});

describe('languages of the text recognition', () => {
  const langs = [['eng', 'English', '영어', true], ['kor', 'Korean', '한국어', true], ['jpn', 'Japanese', '일본어', true], ['rus', 'Russian', '러시아어', true], ['ara', 'Arabic', '아랍어', false]]
    .map(([id, name, name_ko, installed]) => ({ id, name, name_ko, installed }));
  const boxes = () => [...view.host.querySelectorAll('input[type=checkbox]')].map((x) => `${x.parentNode.textContent.trim()}${x.checked ? '*' : ''}${x.disabled ? '-' : ''}`);
  it('offers installed ones only, one to three', async () => {
    globalThis.fetch = vi.fn(async () => json(langs));
    const onChange = vi.fn();
    view = await mount(<OcrLanguages chosen={['eng', 'kor']} onChange={onChange} />);
    await tick();
    expect(boxes()).toEqual(['English*', 'Korean*', 'Japanese', 'Russian']);
    await click(view.host.querySelectorAll('input')[2]);
    expect(onChange).toHaveBeenLastCalledWith(['eng', 'kor', 'jpn']);
    await view.done();
    view = await mount(<OcrLanguages chosen={['eng', 'kor', 'jpn']} onChange={onChange} />, 'ko');
    await tick();
    expect(boxes()).toEqual(['영어*', '한국어*', '일본어*', '러시아어-']);
    await view.done();
    view = await mount(<OcrLanguages chosen={['eng', 'ara']} onChange={onChange} />);
    await tick();
    expect(boxes()[0]).toBe('English*-');
    expect(view.host.textContent).toContain('Not installed on this computer: Arabic');
  });
});

describe('codes, signature, frames, looks alike', () => {
  const frame = (code, i) => ({ id: i, kind: 'derived_from', src: `image:v.mp4 @ ${code}`, dst: 'file:v.mp4', attrs: { role: 'video_frame', time_code: code } });
  const show = async (ent, props = {}, lang) => {
    globalThis.fetch = vi.fn(async () => json({ trust: 'untrusted', sources: [], evidence: [], relations: [], notes: [], attrs: {}, ...ent }));
    view = await mount(<Inspector caseName="c" entityId={ent.id} modules={[]} onSelect={() => {}} onPivot={() => {}} onOpenExternal={() => { throw new Error('opened'); }} {...props} />, lang);
    await tick();
  };
  it('shows what a code holds as text only, never as a link or button, and never a secret', async () => {
    const codes = [{ format: 'QR', kind: 'url', text: 'https://evil.example/\u202Egpj.exe' }, { format: 'QR', kind: 'text', text: EVIL, cut: true },
      { format: 'QR', kind: 'two_factor', secret: true, text: 'otpauth://totp/x?secret=ABC' }, { format: 'QR', kind: 'wifi', network: 'Cafe', security: 'WPA' }, { format: 'X', kind: '__proto__', text: 'q' }, 'junk'];
    await show({ id: 'image:a.png', type: 'image', value: 'a.png', attrs: { codes } });
    const box = view.host.querySelector('.codes');
    expect(box.querySelectorAll('li')).toHaveLength(5);
    expect(box.querySelectorAll('a, button, img')).toHaveLength(0);
    expect(box.textContent).toContain('https://evil.example/⟨U+202E⟩gpj.exe');
    expect(box.textContent).toContain(EVIL);
    expect(box.textContent).toContain('key of a two-factor login');
    expect(box.textContent).not.toContain('otpauth');
    expect(box.textContent).toContain('Cafe (WPA)');
    expect(codesOf({ codes: 'x' })).toEqual([]);
    expect(codesOf({ codes: [{ kind: 'text', text: { a: 1 } }] })[0].text).toBe('');
  });
  it('says each signature result in one sentence with what it does not prove', () => {
    const say = (c) => signatureOf({ c2pa: c }, t);
    expect(say({ result: 'valid', signer: 'Leica', tool: 'M11' }).text).toBe('Signed by Leica with M11 and unchanged since then. This says who signed it, not that the scene is true.');
    expect(say({ result: 'unknown_signer', signer: `\u202E${EVIL}`, reason: 'expired' }).text).toContain('⟨U+202E⟩<img');
    expect(say({ result: 'unknown_signer', signer: 'X', reason: 'constructor' }).text).toContain('not on the list of known signers');
    expect(say({ result: 'altered' }).state).toBe('attention');
    expect(say({ result: 'none' }).text).toContain('This proves nothing');
    expect(say({ result: 'none' }).state).toBe('info');
    expect(say({ result: 'none', remote: 'x.example' }).more.join()).toContain('It was not fetched');
    expect(say({ result: 'fine' })).toBeNull();
    expect(signatureOf({}, t)).toBeNull();
  });
  it('shows the frames of a video as pictures with their time, not among the connections', async () => {
    const onSelect = vi.fn();
    const relations = [frame('00:01:02.500', 1), frame('00:00:03.000', 2), frame('00:00:03.400', 3), { id: 4, kind: 'mentions', src: 'file:v.mp4', dst: 'url:https://a.example', attrs: {} }];
    await show({ id: 'file:v.mp4', type: 'file', value: 'v.mp4', relations }, { onSelect });
    const frames = [...view.host.querySelectorAll('.frame')];
    expect(frames.map((b) => b.getAttribute('aria-label'))).toEqual(['Picture at 3.000', 'Picture at 3.400', 'Picture at 1:02'].map((x) => x.replace('at 3.', 'at 0:03.')));
    expect(frames[2].querySelector('img').getAttribute('src')).toBe('/api/cases/c/thumbnails/image%3Av.mp4%20%40%2000%3A01%3A02.500');
    await click(frames[2]);
    expect(onSelect).toHaveBeenCalledWith('image:v.mp4 @ 00:01:02.500');
    expect(view.host.textContent).toContain('Connections (1)');
    await act(async () => frames[0].querySelector('img').dispatchEvent(new Event('error')));
    expect(frames[0].querySelector('.frame-none')).toBeTruthy();
  });
  it('orders and shortens times', () => {
    expect([shortTime('00:00:07.100'), shortTime('01:02:03.000'), shortTime(EVIL)]).toEqual(['0:07', '1:02:03', `${EVIL.slice(0, 20)}…`]);
    const ent = { id: 'file:v.mp4', relations: [frame('00:10:00.000', 1), frame('00:02:00.000', 2), { ...frame('x', 3), dst: 'file:other' }] };
    expect(framesOf(ent).map((f) => f.label)).toEqual(['2:00', '10:00']);
    expect(listed(ent)).toHaveLength(1);
  });
  it('never calls a similar picture the same', async () => {
    expect(relationLabel('links_to', t, 'looks_alike')).toBe('looks alike');
    expect(relationLabel('links_to', t, 'other')).toBe('links to');
    expect(relationLabel('derived_from', t, 'video_frame')).toBe('picture from the video');
    const link = (n) => ({ id: 9, kind: 'links_to', src: 'image:a.png', dst: 'image:b.png', attrs: { role: 'looks_alike', distance: n } });
    await show({ id: 'image:b.png', type: 'image', value: 'b.png', relations: [link(4)] });
    const group = view.host.querySelector('.rel-group').textContent;
    expect(group).toContain('looks alike');
    expect(group).not.toContain('points to this item');
    expect(group).toContain('(difference 4 of 64)');
    expect(group).toContain('does not mean that it is the same picture');
    await view.done();
    await show({ id: 'image:b.png', type: 'image', value: 'b.png', relations: [link('4<b>')] }, {}, 'ko');
    expect(view.host.querySelector('.rel-group').textContent).toContain('비슷해 보임');
    expect(view.host.querySelector('.rel-group').textContent).not.toContain('64');
  });
  it('does not call a picture that could not be read empty', () => {
    const note = (code) => ['started', 'log', 'module_finished'].reduce((r, kind) => reduceRun(r, { kind, module: kind === 'started' ? '' : 'media.codes',
      data: kind === 'started' ? { modules: ['media.codes'] } : kind === 'log' ? { level: 'info', message: 'm', code } : { outcome: 'nothing' } }), newRun('c', 'r'));
    expect(checkResults(note('picture_heic'))[0]).toMatchObject({ state: 'not_checked', incomplete: true });
    expect(checkResults(note('no_codes'))[0]).toMatchObject({ state: 'nothing', incomplete: false });
    expect(notesIncomplete([{ code: 'picture_heic' }], 'nothing')).toBe(true);
  });
});
