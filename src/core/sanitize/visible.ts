// T-G2 / T-E6: every character that could hide text, move the cursor or reorder a line is
// replaced by a visible stand-in before any output.

// Format characters (bidi controls, zero-width, tags, BOM, soft hyphen), line/paragraph separators,
// lone surrogates, noncharacters, and invisible letters that render as blanks.
const INVISIBLE = /[\p{Cf}\p{Zl}\p{Zp}\p{Cs}\p{Noncharacter_Code_Point}\u034f\u115f\u1160\u3164\uffa0]/u;

const isVariationSelector = (cp: number): boolean =>
  (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef);

const token = (cp: number): string => `⟦U+${cp.toString(16).toUpperCase().padStart(4, '0')}⟧`;

/**
 * Splits text into display units: one per input code point, either the character itself or its
 * visible stand-in. Truncation works on whole units, so a stand-in is never cut in half.
 */
export function visibleUnits(text: string): string[] {
  const units: string[] = [];
  let afterVisibleBase = false;
  for (const ch of text) {
    const cp = ch.codePointAt(0) ?? 0;
    let unit = ch;
    if (cp < 0x20) unit = String.fromCodePoint(0x2400 + cp); // C0 → Control Pictures (␛, ␍, ␊ …)
    else if (cp === 0x7f) unit = '␡'; // ␡
    else if (cp >= 0x80 && cp <= 0x9f) unit = token(cp); // C1, including the 8-bit CSI
    else if (isVariationSelector(cp)) {
      // One text/emoji presentation selector after a visible character is ordinary (❤\ufe0f).
      // Anything else is a known way to smuggle data in invisible selectors.
      if (!(afterVisibleBase && (cp === 0xfe0e || cp === 0xfe0f))) unit = token(cp);
    } else if (INVISIBLE.test(ch)) unit = token(cp);
    afterVisibleBase = unit === ch && !isVariationSelector(cp);
    units.push(unit);
  }
  return units;
}

export function makeVisible(text: string): string {
  return visibleUnits(text).join('');
}
