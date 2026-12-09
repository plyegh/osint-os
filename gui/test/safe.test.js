import { describe, expect, it } from 'vitest';
import { externalUrl, formatTs, hasInvisible, idnInfo, middle, suggestCaseName, visible } from '../src/lib/safe.js';
import { parseSSEChunk } from '../src/lib/api.js';

describe('visible()', () => {
  it('shows bidi overrides and controls as escapes', () => {
    expect(visible('abc\u202Egpj.exe')).toBe('abc⟨U+202E⟩gpj.exe');
    expect(visible('a\u0000b\u200Bc\u2066')).toBe('a⟨U+0000⟩b⟨U+200B⟩c⟨U+2066⟩');
    expect(visible('line1\nline2\ttab')).toBe('line1\nline2\ttab');
    expect(visible(null)).toBe('');
    expect(hasInvisible('x\u202Ey')).toBe(true);
    expect(hasInvisible('plain')).toBe(false);
  });
  it('keeps markup as literal text (rendering is text-only)', () => {
    expect(visible('<img src=x onerror=alert(1)>')).toBe('<img src=x onerror=alert(1)>');
  });
});

describe('middle()', () => {
  it('middle-ellipsises long values and is surrogate safe', () => {
    expect(middle('short')).toBe('short');
    const m = middle('averyveryverylongsubdomain.example.com', 20);
    expect(Array.from(m)).toHaveLength(20);
    expect(m).toContain('…');
    expect(middle('😀'.repeat(40), 10)).not.toMatch(/�/);
  });
});

describe('IDN / external URLs', () => {
  it('exposes punycode and mixed scripts', () => {
    const i = idnInfo('пример.com');
    expect(i.isIdn).toBe(true);
    expect(i.ascii).toBe('xn--e1afmkfd.com');
    expect(idnInfo('еxample.com').mixedScript).toBe(true);   // Cyrillic e + Latin
    expect(idnInfo('example.com').isIdn).toBe(false);
  });
  it('only opens http(s) without credentials', () => {
    expect(externalUrl('javascript:alert(1)').ok).toBe(false);
    expect(externalUrl('file:///etc/passwd').ok).toBe(false);
    expect(externalUrl('data:text/html,hi').ok).toBe(false);
    expect(externalUrl('https://user:pw@example.com/').ok).toBe(false);
    expect(externalUrl('https://example.com/a?b=1').ok).toBe(true);
    expect(externalUrl('https://пример.com/').idn.ascii).toBe('xn--e1afmkfd.com');
  });
});

describe('misc', () => {
  it('suggests valid case names', () => {
    const n = suggestCaseName('Example.COM', new Date(2026, 11, 9));
    expect(n).toBe('example-com-2026-12-09');
    expect(/^[a-z0-9][a-z0-9._-]{0,63}$/.test(suggestCaseName('@@@'))).toBe(true);
    expect(suggestCaseName('x'.repeat(200)).length).toBeLessThanOrEqual(64);
  });
  it('formats UTC timestamps with a zone', () => {
    expect(formatTs(0)).toBe('—');
    expect(formatTs(1765289551, true)).toBe('2025-12-09 14:12:31 UTC');
  });
  it('parses SSE chunks and ignores comments / bad JSON', () => {
    expect(parseSSEChunk(': ping')).toBeNull();
    expect(parseSSEChunk('event: run\nid: 3\ndata: {"kind":"entity"}')).toEqual({ event: 'run', data: { kind: 'entity' } });
    expect(parseSSEChunk('data: {not json')).toBeNull();
  });
});
