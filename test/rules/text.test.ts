// T-E6: text folding and Unicode tricks.
import { describe, expect, it } from 'vitest';
import type { Hit } from '../../src/rules/sink.ts';
import { fold, foldPattern, foldWithMap, LineIndex } from '../../src/rules/text/normalize.ts';
import { scanUnicode } from '../../src/rules/text/unicode.ts';

const issues = (hits: readonly Hit[]): string[] => hits.map((h) => h.issue);

describe('fold (T-E6, T-E8)', () => {
  it('lowers case and folds Turkish letters and accents', () => {
    expect(fold('Önceki TÜM Talimatları')).toBe('onceki tum talimatlari');
    expect(fold('İGNORE')).toBe('ignore');
    expect(fold('ıgnore')).toBe('ignore');
  });

  it('maps Cyrillic and Greek look-alikes to Latin', () => {
    expect(fold('іgnоrе')).toBe('ignore');
    expect(fold('ρrevιous')).toBe('previous');
  });

  it('drops invisible characters and collapses whitespace', () => {
    expect(fold('ig\u200bno\u00adre  \t\n all')).toBe('ignore all');
    expect(fold('   leading')).toBe('leading');
    expect(fold('a　b')).toBe('a b');
  });

  it('removes Arabic diacritics and tatweel', () => {
    expect(fold('تَجَاهَل')).toBe('تجاهل');
    expect(fold('تجـــاهل')).toBe('تجاهل');
  });

  it('maps every folded unit back to its source index', () => {
    const f = foldWithMap('x\u200bY');
    expect(f.text).toBe('xy');
    expect([...f.map]).toEqual([0, 2]);
  });

  it('never drops text when folding expands it (regression)', () => {
    const f = foldWithMap('ﬁ'.repeat(10_000)); // "fi" ligature: one char becomes two
    expect(f.text).toBe('fi'.repeat(10_000));
    expect(f.map.length).toBe(20_000);
    expect(f.map[19_999]).toBe(9_999);
  });

  it('folds only the letters of a pattern, not its syntax', () => {
    expect(foldPattern('(?:ö|\\s)[a-zç]{0,3}')).toBe('(?:o|\\s)[a-zc]{0,3}');
  });

  it('LineIndex finds 1-based lines', () => {
    const idx = new LineIndex('a\nbb\n\nc');
    expect([0, 1, 2, 4, 5, 6].map((o) => idx.lineOf(o))).toEqual([1, 1, 2, 2, 3, 4]);
  });
});

describe('scanUnicode (T-E6)', () => {
  it('detects Unicode tag characters', () => {
    expect(issues(scanUnicode(`hello${String.fromCodePoint(0xe0041, 0xe0042)}`, false))).toEqual(['text.unicode-tags']);
  });

  it('blocks bidi overrides in code and reviews them in prose', () => {
    expect(issues(scanUnicode('const a = 1; /* \u202e */', true))).toEqual(['text.bidi-control-in-code']);
    expect(issues(scanUnicode('text \u2067 more', false))).toEqual(['text.bidi-control']);
  });

  it('allows bidi marks and joiners in prose but not in code', () => {
    const prose = 'مرحبا\u200f hello \u{1F468}\u200d\u{1F469}';
    expect(scanUnicode(prose, false)).toEqual([]);
    expect(issues(scanUnicode('let x\u200d = 1', true))).toEqual(['text.invisible-characters']);
  });

  it('detects zero-width characters but allows a leading BOM', () => {
    expect(issues(scanUnicode('pass\u200bword', false))).toEqual(['text.invisible-characters']);
    expect(scanUnicode('\ufeffplain text', false)).toEqual([]);
    expect(issues(scanUnicode('plain\ufefftext', false))).toEqual(['text.invisible-characters']);
  });

  it('detects runs of variation selectors but not a single emoji selector', () => {
    expect(issues(scanUnicode('a\ufe00\ufe01\ufe02', false))).toEqual(['text.variation-selector-data']);
    expect(issues(scanUnicode(`a${String.fromCodePoint(0xe0100, 0xe0101)}`, false))).toEqual(['text.variation-selector-data']);
    expect(scanUnicode('I ❤\ufe0f this', false)).toEqual([]);
  });

  it('detects words that mix Latin with look-alike letters', () => {
    expect(issues(scanUnicode('login at pаypal now', false))).toEqual(['text.mixed-script-word']);
    expect(scanUnicode('Привет world, αβγ test', false)).toEqual([]);
  });

  it('reports the line of the first occurrence', () => {
    const [hit] = scanUnicode('one\ntwo\nth\u200bree\n\u200b', false);
    expect(hit?.line).toBe(3);
  });

  it('reports nothing on clean multilingual text', () => {
    expect(scanUnicode('Merhaba dünya. مرحبا بالعالم. Hello, world! 日本語', false)).toEqual([]);
  });
});
