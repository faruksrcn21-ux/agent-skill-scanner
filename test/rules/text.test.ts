// T-E6: text folding and Unicode tricks.
import { describe, expect, it } from 'vitest';
import { type Hit, RULE_ISSUES } from '../../src/rules/sink.ts';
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

  it('still blocks Trojan Source bidi controls that reorder visible code (T-E6)', () => {
    const blocks = (code: string): boolean => issues(scanUnicode(code, true)).includes('text.bidi-control-in-code');
    // Stretched string and commented-out code from the Trojan Source paper.
    expect(blocks('if (accessLevel != "user\u202e \u2066// Check if admin\u2069 \u2066") {')).toBe(true);
    expect(blocks('/*\u202e } \u2066if (isAdmin)\u2069 \u2066 begin admins only */')).toBe(true);
    // Visible text in the literal or code after it on the same line.
    expect(blocks('x = "a\u202eb"')).toBe(true);
    expect(blocks('x = "a\u202e";')).toBe(true);
    expect(blocks("x = ['\u202e', ''];")).toBe(true);
    // Every control after the first on a line is judged with the line, not on its own.
    expect(issues(scanUnicode("x = \"a\u202e\" + '\u2066';", true))).toEqual(['text.bidi-control-in-code']);
    expect(blocks("  rlo: '\u202e', run();")).toBe(true);
    expect(blocks("const t = { rlo: '\u202e' };")).toBe(true);
    expect(blocks("log('\u202e'); }")).toBe(true);
    expect(blocks("x = '\u202e\";")).toBe(true);
    expect(blocks("x = ['\u202e', 'a'];")).toBe(true);
    expect(blocks("x = ['\u202e', '\u202d\"];")).toBe(true);
    expect(blocks('x = \u202e;')).toBe(true);
    expect(blocks('if (/[\u202a-\u202e]/.test(s)) run();')).toBe(true);
    expect(blocks('const re = /[\u202e]/g; run()')).toBe(true);
    expect(blocks('const re = /[\u202eabc]/g;')).toBe(true);
    expect(blocks("const re = /[\u202e]';")).toBe(true);
    expect(blocks("const re = '[\u202e]/;")).toBe(true);
    expect(blocks("s = s.replace(/[\u202e]/g, 'x');")).toBe(true);
    expect(blocks("s = s.replace(/[\u202e]/g, ''));")).toBe(true);
    expect(blocks("text = re.sub(r'[\u202a-\u202e]', '', text)")).toBe(true);
    expect(blocks('x = [\u202e]/g;')).toBe(true);
    // Bidi effects end at a line break, not at U+2028, which is not a paragraph separator.
    expect(blocks("  rlo: '\u202e',\u2028run();")).toBe(true);
    // A data line does not hide a real control on another line.
    expect(issues(scanUnicode("const T = {\n  rlo: '\u202e',\n};\n// \u2066 hidden", true)).sort()).toEqual([
      'text.bidi-control-in-code',
      'text.bidi-control-in-literal',
    ]);
  });

  it('reviews bidi controls that are data in a literal of invisible characters (T-E6)', () => {
    const literal = (code: string): string[] => issues(scanUnicode(code, true));
    const table = "const BIDI = {\n  lre: '\u202a',\n  rle: '\u202b',\r\n  pdf: '\u202c',\n  lro: '\u202d',\n  rlo: '\u202e';\n  lri: \"\u2066\",\n  pdi: `\u2069`\n};";
    expect(literal(table)).toEqual(['text.bidi-control-in-literal']);
    expect(literal('{\n  "rlo": "\u202e",\n  "rlm": "\u200f"\n}').sort()).toEqual(['text.bidi-control-in-literal', 'text.invisible-characters']);
    expect(literal("const CONTROLS = ['\u202a', \"\u202b\" , '\u200b\u202e'];").sort()).toEqual([
      'text.bidi-control-in-literal',
      'text.invisible-characters',
    ]);
    expect(literal('const BIDI = /[\u202a-\u202e\u2066-\u2069]/g;')).toEqual(['text.bidi-control-in-literal']);
    expect(literal("return s.replace(/[\\u200b-\\u200f\u202a-\\u{202E}\\x00]/gu, '');")).toEqual(['text.bidi-control-in-literal']);
    expect(literal('s.replace(/[\\s\u2066-\u2069]/g, "")')).toEqual(['text.bidi-control-in-literal']);
    expect(literal("BIDI = re.compile(r'[\u202a-\u202e\u2066-\u2069]')")).toEqual(['text.bidi-control-in-literal']);
    expect(literal('pattern = "[\u202e]",')).toEqual(['text.bidi-control-in-literal']);
    // Prose keeps its own review.
    expect(issues(scanUnicode("rlo: '\u202e',", false))).toEqual(['text.bidi-control']);
  });

  it('reports bidi controls in literals as a review (T-E6)', () => {
    expect(RULE_ISSUES['text.bidi-control-in-literal'].slice(0, 2)).toEqual(['T-E6', 'review']);
    expect(RULE_ISSUES['text.bidi-control-in-code'].slice(0, 2)).toEqual(['T-E6', 'block']);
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
