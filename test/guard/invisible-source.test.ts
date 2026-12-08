// T-E6 applied to ourselves: no raw invisible, bidi or line-separator character in our own source or tests.
// Test data that needs one writes it as an escape (\u202e), so a reviewer sees exactly what the code does.
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const ROOT = fileURLToPath(new URL('../..', import.meta.url));
const RANGES: readonly (readonly [number, number])[] = [
  [0x00ad, 0x00ad], // soft hyphen
  [0x034f, 0x034f], // combining grapheme joiner
  [0x115f, 0x1160], // Hangul fillers
  [0x200b, 0x200f], // zero-width characters, LRM, RLM
  [0x2028, 0x2029], // line and paragraph separators
  [0x202a, 0x202e], // bidi embeddings and overrides
  [0x2060, 0x2064], // word joiner, invisible operators
  [0x2066, 0x2069], // bidi isolates
  [0x3164, 0x3164], // Hangul filler
  [0xfe00, 0xfe0f], // variation selectors
  [0xfeff, 0xfeff], // byte order mark
  [0xffa0, 0xffa0], // halfwidth Hangul filler
  [0xe0000, 0xe007f], // tag characters
];

const isHidden = (cp: number): boolean => RANGES.some(([a, b]) => cp >= a && cp <= b);

function hiddenIn(text: string): string[] {
  const found: string[] = [];
  text.split('\n').forEach((line, i) => {
    for (const ch of line) {
      const cp = ch.codePointAt(0) ?? 0;
      if (isHidden(cp)) found.push(`line ${i + 1}: U+${cp.toString(16).toUpperCase().padStart(4, '0')}`);
    }
  });
  return found;
}

const files = (dir: string): string[] =>
  readdirSync(join(ROOT, dir), { recursive: true, encoding: 'utf8' })
    .filter((f) => /\.(?:ts|js|mjs|json|md)$/.test(f))
    .map((f) => join(dir, f));

describe('no hidden characters in our own files (T-E6)', () => {
  it('the check finds them', () => {
    expect(hiddenIn(`a${String.fromCodePoint(0x202e)}b\nc${String.fromCodePoint(0xe0041)}`)).toEqual(['line 1: U+202E', 'line 2: U+E0041']);
    expect(hiddenIn('çok önemli ❤ عربى')).toEqual([]);
  });

  it.each([...files('src'), ...files('test'), ...files('docs'), 'THREAT_MODEL.md', 'CLAUDE.md', 'package.json'])('%s', (file) => {
    expect(hiddenIn(readFileSync(join(ROOT, file), 'utf8'))).toEqual([]);
  });
});
