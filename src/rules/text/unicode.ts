// Unicode tricks (T-E6): hidden tag text, Trojan Source bidi controls, invisible characters,
// variation-selector smuggling and homoglyph words. One linear pass over the text.
import type { Hit, RuleIssue } from '../sink.ts';
import { LineIndex } from './normalize.ts';

const isTag = (cp: number): boolean => cp >= 0xe0000 && cp <= 0xe007f;
const isBidiOverride = (cp: number): boolean => (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069);
const isBidiMark = (cp: number): boolean => cp === 0x200e || cp === 0x200f || cp === 0x061c;
const isVariationSelector = (cp: number): boolean => (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef);
/** Joiners are part of ordinary Arabic, Persian, Indic and emoji text; in code they are suspicious. */
const isJoiner = (cp: number): boolean => cp === 0x200c || cp === 0x200d;
const INVISIBLE: ReadonlySet<number> = new Set([
  0x00ad, 0x034f, 0x115f, 0x1160, 0x180e, 0x200b, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x3164, 0xfeff, 0xffa0,
]);

const WORD = /[\p{L}\p{M}]{2,64}/gu;
const LATIN = /\p{Script=Latin}/u;
const LOOKALIKE_SCRIPT = /[\p{Script=Cyrillic}\p{Script=Greek}]/u;

export function scanUnicode(text: string, isCode: boolean): Hit[] {
  const lines = new LineIndex(text);
  const first = new Map<RuleIssue, number>();
  const note = (issue: RuleIssue, index: number): void => {
    if (!first.has(issue)) first.set(issue, index);
  };
  let selectorRun = 0;
  for (let i = 0; i < text.length; ) {
    const cp = text.codePointAt(i) ?? 0;
    const width = cp > 0xffff ? 2 : 1;
    if (cp >= 0x80) {
      if (isTag(cp)) note('text.unicode-tags', i);
      else if (isBidiOverride(cp)) note(isCode ? 'text.bidi-control-in-code' : 'text.bidi-control', i);
      else if (isBidiMark(cp) || isJoiner(cp)) {
        if (isCode) note('text.invisible-characters', i);
      } else if (INVISIBLE.has(cp) && !(cp === 0xfeff && i === 0)) note('text.invisible-characters', i);
      if (isVariationSelector(cp)) {
        if (++selectorRun >= 2) note('text.variation-selector-data', i);
      } else selectorRun = 0;
    } else selectorRun = 0;
    i += width;
  }
  for (const m of text.matchAll(WORD)) {
    const word = m[0];
    if (LATIN.test(word) && LOOKALIKE_SCRIPT.test(word)) {
      note('text.mixed-script-word', m.index ?? 0);
      break;
    }
  }
  return [...first].map(([issue, index]) => ({
    issue,
    line: lines.lineOf(index),
    excerpt: text.slice(Math.max(0, index - 40), index + 80),
  }));
}
