// 0.8.0, repairs after the review. What the engine writes comes from its own output (fixtures/engine-080.json).
import { act } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { FindingsView } from '../src/components/Findings.jsx';
import { GraphView } from '../src/components/Graph.jsx';
import { Inspector } from '../src/components/Inspector.jsx';
import { RunHistory } from '../src/components/RunLog.jsx';
import { RunResults } from '../src/components/RunResults.jsx';
import { OcrLanguages } from '../src/components/Settings.jsx';
import { SourceCheck } from '../src/components/SourceCheck.jsx';
import { StartScreen } from '../src/components/Start.jsx';
import { findHits, labelsThatFit } from '../src/lib/graph.js';
import { translate } from '../src/lib/i18n.js';
import { codesOf, framesOf, fullTime } from '../src/lib/media.js';
import { newRun, reduceRun, runName } from '../src/lib/run.js';
import { groupSources, stoppedAt } from '../src/lib/sources.js';
import engine from './fixtures/engine-080.json';
import { click, json, mount, tick, type } from './helpers.jsx';

// the real library without a canvas; the size of the picture is ours
const stage = vi.hoisted(() => ({ cy: null, w: 1200, h: 680 }));
vi.mock('cytoscape', async (original) => {
  const real = (await original()).default;
  return { default: ({ container, ...o }) => {
    const cy = real({ ...o, headless: true, styleEnabled: true });
    cy.width = () => stage.w;
    cy.height = () => stage.h;
    stage.cy = cy;
    return cy;
  } };
});

let view;
afterEach(async () => { await view?.done(); view = null; delete globalThis.EventSource; });
const words = (lang) => (k, p) => translate(lang, k, p);
const none = () => {};
const text = () => view.host.textContent;
const show = async (ent, lang = 'en', props = {}) => {
  await view?.done();
  globalThis.fetch = vi.fn(async () => json(ent));
  view = await mount(<Inspector caseName="c" entityId={ent.id} modules={[]} onSelect={none} onPivot={none} onOpenExternal={none} {...props} />, lang);
  await tick();
};
const icons = (el = view.host) => [...el.querySelectorAll('.state-icon')].map((x) => x.className.split('state-')[2]);
const play = (events) => events.reduce(reduceRun, newRun('c', 'r1'));

describe('a secret in a code', () => {
  it('is said in one sentence with its kind', async () => {
    const ent = engine.entities['qr_otp.png'];
    expect(ent.attrs.codes[0].withheld).toBe(true);
    await show(ent);
    expect(view.host.querySelector('.codes').textContent).toBe('QRWhat looks like a secret was left out: key of a two-factor login. Look at the picture for the rest.');
    await show(ent, 'ko');
    expect(view.host.querySelector('.codes').textContent).toBe('QR비밀 정보로 보이는 내용이 있어서 뺐어요: 2단계 인증 키. 나머지는 사진에서 확인하세요.');
    expect(codesOf({ codes: [{ kind: 'new_kind', withheld: true, text: 'x' }] })[0]).toMatchObject({ kind: 'other', secret: true, text: '' });
  });
});

describe('a file that was changed after signing', () => {
  const results = (runs, lang, props) => mount(<RunResults runs={runs} modules={[]} onSelect={none} onClose={none} {...props} />, lang);
  it('has a warning sign and the sentence beside the name of the file', async () => {
    view = await results([play(engine.run_altered)], 'ko');
    const head = view.host.querySelector('.run-results-head');
    expect(head.textContent).toContain('c2pa_altered.jpg · 파일이 서명과 맞지 않아요');
    expect(icons(head)).toEqual(['attention']);
    const line = [...view.host.querySelectorAll('li')][0];
    expect(line.textContent).toContain('파일이 서명과 맞지 않아요');
    expect(icons(line)).toEqual(['attention']);
  });
  it('also when several files were added', async () => {
    const good = play(engine.run_altered.map((e) => (e.data.notes ? { ...e, data: { ...e.data, notes: [] } } : e)).filter((e) => e.kind !== 'log'));
    view = await results([play(engine.run_altered), { ...good, run_id: 'r2' }]);
    const rows = [...view.host.querySelectorAll('summary')];
    expect(rows[0].textContent).toContain('c2pa_altered.jpg · the file does not match its signature');
    expect(icons(rows[0])).toEqual(['attention']);
    expect(rows[1].textContent).not.toContain('signature');
    expect(icons(rows[1])).not.toContain('attention');
  });
  it('keeps the warning sign in the run log, and in the findings after a verdict', async () => {
    const run = { id: 'r', input: 'c2pa_altered.jpg', started: 5, finished: 6, status: 'ok', stats: {}, level_max: 'passive', actor: 'gui', results: [{ module: 'media.signature', outcome: 'found', notes: [{ level: 'warning', message: 'm', code: 'c2pa_altered' }] }] };
    const line = [{ kind: 'module.finish', run_id: 'r', module: 'media.signature', ts: 5 }];
    globalThis.fetch = vi.fn(async (url) => json(String(url).endsWith('/runs') ? { live: [], history: [run] } : line));
    view = await mount(<RunHistory caseName="c" version={0} modules={[]} />);
    await tick();
    expect(icons()).toEqual(['attention', 'attention']);
    await view.done();
    const f = { ...engine.findings.find((x) => x.kind === 'signature_altered'), status: 'confirmed' };
    view = await mount(<FindingsView findings={{ list: [f], reload: none }} graph={{ nodes: new Map() }} modules={[]} onSelect={none} />);
    expect(text()).toContain('The file does not match its signature');
    expect(icons()).toEqual(['attention']);
  });
});

describe('key findings about pictures', () => {
  it('have words for every kind of the engine', async () => {
    for (const lang of ['en', 'ko']) {
      view = await mount(<FindingsView findings={{ list: engine.findings, reload: none }} graph={{ nodes: new Map() }} modules={[]} onSelect={none} />, lang);
      for (const f of engine.findings) expect(text()).not.toContain(f.kind.replace(/_/g, ' ') + ':');
      expect(text()).not.toMatch(/undefined|\[object|\{|finding\.|codes\./);
      await view.done();
    }
    view = null;
  });
});

describe('a stopped source check', () => {
  const src = (name, state, code = '') => ({ name, title: name, state, code, detail: '', ms: 5, at: state ? 1_700_000_000 : null });
  class Stream {
    static last = null;
    static CLOSED = 2;
    constructor() { this.on = {}; Stream.last = this; }
    addEventListener(k, f) { this.on[k] = f; }
    close() {}
    send(kind, data) { return act(async () => this.on.run({ data: JSON.stringify({ kind, data }) })); }
    end() { return act(async () => { this.on.end({ data: '{}' }); await Promise.resolve(); }); }
  }
  it('says how far it came, and nothing about the connection of this computer', async () => {
    const names = ['a', 'b', 'c', 'd', 'e', 'f'];
    const rows = [src('a', 'unreachable', 'offline'), src('b', 'skipped', 'large_tool'), src('c', 'unreachable', 'timeout'), src('d', 'unreachable', 'offline')];
    globalThis.EventSource = Stream;
    let stored = names.map((n) => src(n, null));
    globalThis.fetch = vi.fn(async (_, o = {}) => (o.method === 'POST' ? json({ id: 'r' }) : json({ checked_at: 1_700_000_000, running: null, sources: stored })));
    view = await mount(<SourceCheck />, 'ko');
    await tick();
    await click(view.host.querySelector('.source-check button'));
    await tick();
    await Stream.last.send('sources_started', { names });
    for (const r of rows) await Stream.last.send('source_checked', r);
    expect(view.host.querySelector('[role=status]').textContent).toBe('6개 중 4개 처리');
    stored = [...rows, src('e', 'unreachable', 'offline'), src('f', null)];        // e: from an earlier check, not counted
    await Stream.last.end();
    await tick();
    expect(view.host.querySelector('.summary').textContent).toBe('중간에 멈췄어요. 6개 중 3개만 물었어요. 문제가 있는 출처: 3개.');
    expect(text()).not.toContain('인터넷에 연결되지 않은');
    expect(text()).toContain('이 출처에 연결하지 못했어요');
  });
  it('draws the conclusion only when every source was asked', () => {
    const off = ['a', 'b', 'c'].map((n) => src(n, 'unreachable', 'offline'));
    expect(groupSources(off).offline).toBe(true);
    expect(groupSources([...off, src('d', null)]).offline).toBe(false);
    expect(stoppedAt({ names: ['a'], done: ['a'] }, off)).toBeNull();
    expect(stoppedAt({ names: [], done: [] }, off)).toBeNull();
    expect(translate('en', 'sc.stopped', { n: 3, total: 60 })).toBe('Stopped. Only 3 of 60 were asked.');
  });
});

describe('search and labels of the graph', () => {
  const nodes = ['shop.a.example', 'a.example', 'a.example.org', 'b.test', 'mail.a.example'].map((v) => ({ id: `domain:${v}`, type: 'domain', value: v, trust: 'untrusted' }));
  const graphOf = (ns, edges = []) => ({ nodes: new Map(ns.map((n) => [n.id, n])), edges: new Map(edges.map((e, i) => [i, { id: `e${i}`, kind: 'links_to', ...e }])), reset: false });
  const graph = (props) => <GraphView graph={graphOf(nodes)} selected={null} onSelect={none} onOpenInspector={none} onPivot={none} reduceMotion positions={new Map()} {...props} />;
  const settled = async () => { for (let i = 0; i < 40; i += 1) { await tick(10); if (stage.cy?.nodes().nonempty() && !stage.cy.nodes('.off').length) return; } };

  it('finds the same value first, then the beginning, then the middle; Enter goes on', async () => {
    expect(findHits(nodes, 'a.example').map((n) => n.value)).toEqual(['a.example', 'a.example.org', 'shop.a.example', 'mail.a.example']);
    const onSelect = vi.fn();
    view = await mount(graph({ onSelect }));
    await settled();
    await type(view.host.querySelector('#graph-find'), 'A.example');
    const enter = () => act(async () => { view.host.querySelector('form').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true })); });
    for (let i = 0; i < 5; i += 1) await enter();
    expect(onSelect.mock.calls.map(([id]) => id.slice(7))).toEqual(['a.example', 'a.example.org', 'shop.a.example', 'mail.a.example', 'a.example']);
    expect(view.host.querySelector('.graph-find [role=status]').textContent).toBe('1 of 4');
  });
  it('shows labels only where they have room, the first ones first', () => {
    const at = (id, x, y) => ({ id, x, y, w: 200 });
    expect(labelsThatFit([at('hub', 0, 0), at('near', 100, 10), at('below', 0, 60), at('far', 260, 0)], 38)).toEqual(['hub', 'below', 'far']);
  });
  it('does that around a selected item of a crowded graph', async () => {
    const many = Array.from({ length: 150 }, (_, i) => ({ id: `domain:host${i}.a.example`, type: 'domain', value: `host${i}.a.example`, trust: 'untrusted' }));
    const g = graphOf([nodes[1], ...many], many.map((n) => ({ src: n.id, dst: nodes[1].id })));
    stage.h = 300;
    view = await mount(graph({ graph: g, selected: nodes[1].id }));
    await settled();
    stage.h = 680;
    const keys = stage.cy.nodes('.key');
    expect(stage.cy.getElementById(nodes[1].id).hasClass('key')).toBe(true);
    expect(keys.length).toBeGreaterThan(3);
    expect(keys.length).toBeLessThan(100);
  });
  it('brings an item opened by its address into the part beside the Details panel', async () => {
    stage.w = 1200;
    const id = nodes[0].id;
    view = await mount(graph({ selected: id }));
    await settled();
    const cy = stage.cy;
    cy.pan({ x: 1000 - cy.getElementById(id).position('x') * cy.zoom(), y: cy.pan().y });       // at the right edge
    stage.w = 800;
    await act(async () => { cy.emit('resize'); });
    const x = cy.getElementById(id).renderedPosition('x');
    expect(x).toBeGreaterThan(0);
    expect(x).toBeLessThan(800);
    stage.w = 1200;
  });
});

describe('languages of a picture', () => {
  it('says in which it was read, with the way to the setting', async () => {
    const onOcrLangs = vi.fn();
    await show(engine.entities['sign.png'], 'ko', { onOcrLangs });
    expect(view.host.querySelector('.ocr-used').textContent).toContain('읽은 언어: 영어, 한국어');
    await click(view.host.querySelector('.ocr-used button'));
    expect(onOcrLangs).toHaveBeenCalledTimes(1);
    await show(engine.entities['sign.png']);
    expect(text()).toContain('Read as: English, Korean');
  });
  it('the setting is beside the result of the reading, also when nothing was read', async () => {
    const onOcrLangs = vi.fn();
    view = await mount(<RunResults runs={[play(engine.run_altered)]} modules={[]} onSelect={none} onClose={none} onOcrLangs={onOcrLangs} />);
    const b = [...view.host.querySelectorAll('button')].filter((x) => x.textContent === 'Languages for reading');
    expect(b).toHaveLength(1);
    await click(b[0]);
    expect(onOcrLangs).toHaveBeenCalled();
  });
  it('says why the last one cannot be taken out', async () => {
    globalThis.fetch = vi.fn(async () => json([{ id: 'eng', name: 'English', name_ko: '영어', installed: true }, { id: 'kor', name: 'Korean', name_ko: '한국어', installed: true }]));
    view = await mount(<OcrLanguages chosen={['kor']} onChange={none} />);
    await tick();
    const last = view.host.querySelector('input:checked');
    expect(last.disabled).toBe(true);
    expect(document.getElementById(last.getAttribute('aria-describedby')).textContent).toBe('One language has to stay. To take Korean out, tick another one first.');
    await view.done();
    view = await mount(<OcrLanguages chosen={['kor', 'eng']} onChange={none} />);
    await tick();
    expect(view.host.querySelector('#ocr-last')).toBeNull();
  });
});

describe('similar pictures and videos', () => {
  it('says how many points differ', async () => {
    await show(engine.entities['forwarded.jpg'], 'ko');
    expect(text()).toContain('대강 비교한 64곳 중 1곳이 달라요');
  });
  it('writes all times of a video in one form and says how to go on', async () => {
    const video = engine.entities['cafe.mp4'];
    const labels = framesOf(video).map((f) => f.label);
    expect(labels).toHaveLength(12);
    expect(labels.every((x) => /^\d:\d\d\.\d$/.test(x))).toBe(true);
    const at = (...codes) => framesOf({ id: 'v', relations: codes.map((c, i) => ({ id: i, kind: 'derived_from', src: c, dst: 'v', attrs: { role: 'video_frame', time_code: c } })) }).map((f) => f.label);
    expect(at('00:59:59.000', '01:00:01.000')).toEqual(['0:59:59', '1:00:01']);
    expect(at('00:00:01.501', '00:00:01.502', '00:00:09.000')).toEqual(['0:01.501', '0:01.502', '0:09.000']);
    expect([fullTime('00:00:04.100'), fullTime('00:01:04.000'), fullTime(undefined)]).toEqual(['0:04.1', '1:04', '']);
    await show(video, 'ko');
    expect(text()).toContain('장면을 누르고 ‘여기서 더 조사’를 고르면 글자와 코드를 읽어요.');
    expect(text()).toContain('서명이 없는 파일이 대부분');
    expect(text()).not.toContain('없는 사진');
  });
  it('names a run by its item, never by the raw id', () => {
    const id = 'image:cafe.mp4 @ 00:00:04.100';
    expect(runName({ input: id, entity: { id, type: 'image', value: 'cafe.mp4 @ 00:00:04.100' } })).toBe('cafe.mp4 @ 00:00:04.100');
    expect(runName({ input: id, entity_id: id })).toBe('cafe.mp4 @ 00:00:04.100');
    expect(runName({ input: '/cases/c/files/a.jpg', entity: { id: 'image:a.jpg', value: 'a.jpg' } })).toBe('a.jpg');
    expect(runName({ input: 'https://a.example/x' })).toBe('https://a.example/x');
  });
});

describe('start screen', () => {
  it('names codes and signature, and has a tile for a video that opens the file picker', async () => {
    globalThis.fetch = vi.fn(async () => json([]));
    const pick = vi.fn();
    view = await mount(<StartScreen onChoose={none} onPickFile={pick} />);
    expect(view.host.querySelector('[data-tile=photo]').textContent).toContain('codes, signature');
    await click(view.host.querySelector('[data-tile=video]'));
    expect(pick).toHaveBeenCalledTimes(1);
  });
});

describe('results that came with an imported case', () => {
  const EN = 'Result from the sender, not checked here';
  it('take the place of every verdict in Details', async () => {
    for (const [name, never] of [['c2pa_altered.jpg', 'does not match'], ['c2pa_signed.jpg', 'Unchanged'], ['qr_wifi.png', 'Nothing in them']]) {
      await show(engine.imported[name]);
      expect(text()).toContain(EN);
      expect(text()).not.toContain(never);
      expect(new Set(icons())).toEqual(new Set(['unknown']));
    }
    await show(engine.imported['qr_otp.png'], 'ko');
    expect(text()).toContain('보낸 사람이 넣은 결과예요. 여기서 확인하지 않았어요');
  });
  it('until the check of this part ran here', async () => {
    const ent = structuredClone(engine.imported['c2pa_altered.jpg']);
    delete ent.attrs.checked_here;                                     // another check ran, this one did not
    await show(ent);
    expect(text()).toContain(EN);
    delete ent.attrs.c2pa.checked_here;
    await show(ent);
    expect(text()).toContain('does not match its signature');
    expect(text()).not.toContain(EN);
  });
  it('in the findings and in the runs that came with the file', async () => {
    const list = engine.imported_findings.filter((f) => /^(signature|code)/.test(f.kind));
    expect(list.length).toBeGreaterThan(2);
    view = await mount(<FindingsView findings={{ list, reload: none }} graph={{ nodes: new Map() }} modules={[]} onSelect={none} />);
    expect(text().split(EN)).toHaveLength(list.length + 1);
    expect(text()).not.toMatch(/does not match|unchanged|left out/);
    expect(new Set(icons())).toEqual(new Set(['unknown']));
    await view.done();
    const run = { id: 'r', input: 'a.jpg', started: 5, finished: 6, status: 'ok', stats: {}, level_max: 'passive', actor: 'gui', results: [{ module: 'media.signature', outcome: 'found', notes: [{ level: 'info', message: 'm', code: 'c2pa_valid' }] }] };
    globalThis.fetch = vi.fn(async (url) => json(String(url).endsWith('/runs') ? { live: [], history: [run] } : [{ kind: 'module.finish', run_id: 'r', module: 'media.signature', ts: 5 }]));
    view = await mount(<RunHistory caseName="c" version={0} modules={[]} imported={{ at: 10 }} />);
    await tick();
    expect(text()).toContain(EN);
    expect(text()).not.toContain('signed by a known signer');
    expect(words('ko')('media.fromSender')).toContain('보낸 사람');
  });
});
