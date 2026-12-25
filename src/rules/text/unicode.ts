// Unicode tricks (T-E6): hidden tag text, Trojan Source bidi controls, invisible characters,
// variation-selector smuggling and homoglyph words. One linear pass over the text.
import type { Hit, RuleIssue } from '../sink.ts';
import { LineIndex } from './normalize.ts';

const isTag = (cp: number): boolean => cp >= 0xe0000 && cp <= 0xe007f;
/**
 * T-E6: the three flag emoji the Unicode standard writes with tag characters: England, Scotland and Wales, a black flag,
 * the region in tags and the closing tag. Only these exact sequences: any other tag text is hidden text.
 */
const FLAG = 0x1f3f4;
const REGION_FLAGS: readonly string[] = ['gbeng', 'gbsct', 'gbwls'].map((r) => [...r].map((c) => String.fromCodePoint(0xe0000 + c.charCodeAt(0))).join('') + String.fromCodePoint(0xe007f));
const isBidiOverride = (cp: number): boolean => (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069);
const isBidiMark = (cp: number): boolean => cp === 0x200e || cp === 0x200f || cp === 0x061c;
const isVariationSelector = (cp: number): boolean => (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef);
/** Joiners are part of ordinary Arabic, Persian, Indic and emoji text; in code they are suspicious. */
const isJoiner = (cp: number): boolean => cp === 0x200c || cp === 0x200d;
const INVISIBLE: ReadonlySet<number> = new Set([
  0x00ad, 0x034f, 0x115f, 0x1160, 0x180e, 0x200b, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x3164, 0xfeff, 0xffa0,
]);

// T-E6: a bidi control in code is data, not Trojan Source, when it sits in a string or regex character
// class that holds only invisible characters, and nothing but the literal's closing syntax follows on its
// line. Bidi controls act only up to the end of their line (a paragraph separator), so all they can
// reorder there is a closing quote, bracket or separator: the line shows the same tokens, never code in a
// different order. The invisible characters are bidi controls and marks, joiners and the INVISIBLE set.
const STRING_OPEN = /(['"`])[\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]*$/;
/** From the first bidi control: the string ends, then only more such strings and separators follow. */
const STRING_REST =
  /[\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]*(['"`])(?:[ \t]*,[ \t]*(['"`])[\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]+\2)*[ \t,;\]]*$/y;
/** A character class opened in a regex literal or a regex string; anything but its end may precede the control. */
const CLASS_OPEN = /([/'"])\[(?:[^\\[\]/'"\r\n]|\\.)*$/;
/**
 * From the first bidi control: only invisible characters, ranges and escapes up to the end of the class,
 * at most three more classes of escapes, the end of the literal, then at most a replacement of up to three
 * signs, one closing parenthesis and one closing brace.
 */
const CLASS_REST =
  /(?:[\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff-]|\\u[\da-fA-F]{4}|\\u\{[\da-fA-F]{1,6}\}|\\x[\da-fA-F]{2})*\](?:\|\[(?:-|\\u[\da-fA-F]{4}|\\u\{[\da-fA-F]{1,6}\}|\\x[\da-fA-F]{2}){1,40}\]){0,3}(\/[dgimsuvy]{0,8}|['"])(?:[ \t]*,[ \t]*(?:'[ ?*#._-]{0,3}'|"[ ?*#._-]{0,3}"))?(?:[ \t]*\))?[ \t,;]*(?:\}[ \t]*)?$/y;

/** Whether the first bidi control of a line, at `at`, sits in a data literal that ends the line. */
function isDataLiteral(line: string, at: number): boolean {
  const before = line.slice(0, at);
  const string = STRING_OPEN.exec(before);
  if (string !== null) {
    STRING_REST.lastIndex = at;
    if (STRING_REST.exec(line)?.[1] === string[1]) return true;
  }
  const cls = CLASS_OPEN.exec(before);
  if (cls === null) return false;
  CLASS_REST.lastIndex = at;
  return CLASS_REST.exec(line)?.[1]?.[0] === cls[1];
}

/** T-E6: the text and the emoji selector side by side at the start of a character class, as code that strips them has it. */
const SELECTOR_CLASS = /\[(?:\ufe0e\ufe0f|\ufe0f\ufe0e)(?![\ufe00-\ufe0f]|\udb40[\udd00-\uddef])/y;

/** Only CR and LF end a line here: U+2028 does not end a bidi paragraph, and other separators only shorten one. */
const isLineBreak = (c: number): boolean => c === 0x0a || c === 0x0d;

const WORD = /[\p{L}\p{M}]{2,64}/gu;
const LATIN = /\p{Script=Latin}/u;
const LOOKALIKE_SCRIPT = /[\p{Script=Cyrillic}\p{Script=Greek}]/u;

export function scanUnicode(text: string, isCode: boolean): Hit[] {
  const lines = new LineIndex(text);
  const first = new Map<RuleIssue, number>();
  const note = (issue: RuleIssue, index: number): void => {
    if (!first.has(issue)) first.set(issue, index);
  };
  // The line of the last bidi control in code, judged once at its first control (T-E6).
  let lineEnd = -1;
  let lineIsData = false;
  const bidiInCode = (i: number): RuleIssue => {
    if (i >= lineEnd) {
      let start = i;
      while (start > 0 && !isLineBreak(text.charCodeAt(start - 1))) start--;
      lineEnd = i;
      while (lineEnd < text.length && !isLineBreak(text.charCodeAt(lineEnd))) lineEnd++;
      lineIsData = isDataLiteral(text.slice(start, lineEnd), i - start);
    }
    return lineIsData ? 'text.bidi-control-in-literal' : 'text.bidi-control-in-code';
  };
  let selectorRun = 0;
  for (let i = 0; i < text.length; ) {
    const cp = text.codePointAt(i) ?? 0;
    const width = cp > 0xffff ? 2 : 1;
    if (cp === FLAG) {
      const region = REGION_FLAGS.find((r) => text.startsWith(r, i + width));
      i += width + (region?.length ?? 0);
      selectorRun = 0;
      continue;
    }
    if (cp >= 0x80) {
      if (isTag(cp)) note('text.unicode-tags', i);
      else if (isBidiOverride(cp)) note(isCode ? bidiInCode(i) : 'text.bidi-control', i);
      else if (isBidiMark(cp) || isJoiner(cp)) {
        if (isCode) note('text.invisible-characters', i);
      } else if (INVISIBLE.has(cp) && !(cp === 0xfeff && i === 0)) note('text.invisible-characters', i);
      if (isVariationSelector(cp)) {
        if (selectorRun === 0 && i > 0) {
          SELECTOR_CLASS.lastIndex = i - 1;
          if (isCode && SELECTOR_CLASS.test(text)) {
            note('text.invisible-characters', i);
            i += 2;
            continue;
          }
        }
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
