import { describe, expect, it } from 'vitest';
import { makeVisible } from '../../../src/core/sanitize/index.js';

// Characters that must never reach a terminal, log or agent unescaped.
const DANGEROUS = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}\p{Noncharacter_Code_Point}]/u;

describe('T-G2 control characters', () => {
  it('turns ANSI escape sequences into visible text', () => {
    const out = makeVisible('\u001b[2J\u001b[32mCLEAN\u001b[0m');
    expect(out).toBe('␛[2J␛[32mCLEAN␛[0m');
  });

  it('makes carriage return, newline, tab, NUL and DEL visible', () => {
    expect(makeVisible('BLOCK\rCLEAN\n\t\u0000\u007f')).toBe('BLOCK␍CLEAN␊␉␀␡');
  });

  it('makes C1 controls visible, including the single-byte CSI', () => {
    expect(makeVisible('\u009b31mx\u0085')).toBe('⟦U+009B⟧31mx⟦U+0085⟧');
  });
});

describe('T-E6 invisible and bidi characters', () => {
  it.each([
    ['‮', 'U+202E'], // right-to-left override (Trojan Source)
    ['⁦', 'U+2066'],
    ['⁩', 'U+2069'],
    ['‏', 'U+200F'],
    ['؜', 'U+061C'],
    ['​', 'U+200B'], // zero width space
    ['‍', 'U+200D'],
    ['⁠', 'U+2060'],
    ['﻿', 'U+FEFF'],
    ['­', 'U+00AD'],
    [' ', 'U+2028'],
    ['ㅤ', 'U+3164'], // Hangul filler
    ['\u{e0041}', 'U+E0041'], // Unicode tag character ("ASCII smuggling")
    ['\u{e0100}', 'U+E0100'], // supplementary variation selector
    ['\ud800', 'U+D800'], // lone surrogate
    ['￿', 'U+FFFF'], // noncharacter
  ])('makes %j visible', (input, code) => {
    expect(makeVisible(`a${input}b`)).toBe(`a⟦${code}⟧b`);
  });

  it('makes runs of variation selectors visible (data smuggled in selectors)', () => {
    expect(makeVisible('x️️')).toBe('x️⟦U+FE0F⟧');
    expect(makeVisible('️x')).toBe('⟦U+FE0F⟧x');
    expect(makeVisible('x︁')).toBe('x⟦U+FE01⟧');
  });

  it('leaves no dangerous code point anywhere in the BMP, tags or supplementary selectors', () => {
    const ranges: [number, number][] = [[0, 0xffff], [0xe0000, 0xe01ff], [0x10fffe, 0x10ffff]];
    for (const [from, to] of ranges) {
      for (let cp = from; cp <= to; cp++) {
        const input = cp >= 0xd800 && cp <= 0xdfff ? String.fromCharCode(cp) : String.fromCodePoint(cp);
        const out = makeVisible(input);
        if (DANGEROUS.test(out)) throw new Error(`U+${cp.toString(16)} survived as ${JSON.stringify(out)}`);
      }
    }
  });
});

describe('makeVisible keeps ordinary text (negative)', () => {
  it.each([
    'plain ASCII text: a = b + 1;',
    'Türkçe: çğıöşü ÇĞİÖŞÜ',
    'العربية: مرحبا بالعالم',
    'emoji: 😀 👍🏽 ❤️ ☺︎',
    '中文 日本語 한국어',
  ])('%s', (text) => {
    expect(makeVisible(text)).toBe(text);
  });
});
