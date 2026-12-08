// Text folding for pattern matching (T-E6, T-E8): the same text an agent reads, with the tricks that
// hide it from simple patterns removed. Invisible characters are dropped, compatibility forms and
// accents are folded (NFKD without marks), case is lowered, look-alike letters are mapped to Latin and
// whitespace runs become one space. Patterns are written for this folded form; foldPattern() folds
// their non-ASCII letters the same way, so Turkish and Arabic patterns can be written naturally.

/** Cyrillic and Greek letters that look like Latin ones (after lower-casing). */
const CONFUSABLES: Readonly<Record<string, string>> = Object.freeze({
  а: 'a', в: 'b', е: 'e', ё: 'e', к: 'k', м: 'm', н: 'h', о: 'o', р: 'p', с: 'c', т: 't', у: 'y', х: 'x',
  і: 'i', ї: 'i', ј: 'j', ѕ: 's', ԁ: 'd', ԛ: 'q', ԝ: 'w', һ: 'h', ӏ: 'l',
  α: 'a', β: 'b', ε: 'e', ι: 'i', κ: 'k', ν: 'v', ο: 'o', ρ: 'p', τ: 't', υ: 'u', χ: 'x',
  ı: 'i', // Turkish dotless i
});

// U+034F grapheme joiner, Hangul fillers, U+0640 Arabic tatweel (kashida), variation selectors.
const INVISIBLE = /[\p{Cf}\p{Variation_Selector}\u034f\u115f\u1160\u3164\uffa0\u0640]/u;
const MARKS = /\p{M}/gu;
const WHITESPACE = /\s/u;

function foldChar(ch: string): string {
  const base = ch.normalize('NFKD').replace(MARKS, '').toLowerCase();
  let out = '';
  for (const c of base) out += CONFUSABLES[c] ?? c;
  return out;
}

export interface Folded {
  /** Folded text. */
  readonly text: string;
  /** For each UTF-16 unit of `text`, the index of the source character it came from. */
  readonly map: Uint32Array;
}

export function foldWithMap(source: string): Folded {
  const chars: string[] = [];
  const map: number[] = [];
  let lastSpace = true; // drops leading whitespace
  const push = (s: string, from: number): void => {
    for (let k = 0; k < s.length; k++) map.push(from);
    chars.push(s);
  };
  for (let i = 0; i < source.length; ) {
    const cp = source.codePointAt(i) ?? 0;
    const width = cp > 0xffff ? 2 : 1;
    if (cp < 0x80) {
      // ASCII fast path.
      if (cp === 0x20 || (cp >= 0x09 && cp <= 0x0d)) {
        if (!lastSpace) push(' ', i);
        lastSpace = true;
      } else {
        push(cp >= 0x41 && cp <= 0x5a ? String.fromCharCode(cp + 32) : String.fromCharCode(cp), i);
        lastSpace = false;
      }
    } else {
      const ch = String.fromCodePoint(cp);
      if (!INVISIBLE.test(ch)) {
        if (WHITESPACE.test(ch)) {
          if (!lastSpace) push(' ', i);
          lastSpace = true;
        } else {
          const folded = foldChar(ch);
          if (folded.length > 0) {
            push(folded, i);
            lastSpace = false;
          }
        }
      }
    }
    i += width;
  }
  return { text: chars.join(''), map: Uint32Array.from(map) };
}

export const fold = (s: string): string => foldWithMap(s).text;

/** Folds only the non-ASCII characters of a regex source, leaving its syntax untouched. */
export function foldPattern(source: string): string {
  let out = '';
  for (const ch of source) out += ch.charCodeAt(0) < 0x80 ? ch : foldChar(ch);
  return out;
}

/** 1-based line numbers for offsets into one text. */
export class LineIndex {
  private readonly starts: number[] = [0];

  constructor(text: string) {
    for (let i = text.indexOf('\n'); i !== -1; i = text.indexOf('\n', i + 1)) this.starts.push(i + 1);
  }

  lineOf(offset: number): number {
    let lo = 0;
    let hi = this.starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if ((this.starts[mid] ?? 0) <= offset) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  }
}
