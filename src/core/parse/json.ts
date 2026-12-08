// Safe JSON reading (T-A4, T-B4). JSON.parse never executes anything; the risks are prototype keys and
// size, which toSafeData handles. Nesting is measured first so deep input never reaches the parser.
import { type DataLimits, ParseFail, type ParseOutcome, outcomeOf, toSafeData } from './safe-data.ts';

/** Maximum bracket nesting outside strings, stopping early once `limit` is passed. */
function nestingExceeds(text: string, limit: number): boolean {
  let depth = 0;
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (inString) {
      if (c === 0x5c) i++; // backslash: skip the escaped character
      else if (c === 0x22) inString = false;
    } else if (c === 0x22) inString = true;
    else if (c === 0x5b || c === 0x7b) {
      if (++depth > limit) return true;
    } else if (c === 0x5d || c === 0x7d) depth--;
  }
  return false;
}

export function parseJsonText(text: string, limits: DataLimits): ParseOutcome {
  return outcomeOf(() => {
    const source = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
    if (nestingExceeds(source, limits.maxDataDepth)) throw new ParseFail('too-deep');
    let parsed: unknown;
    try {
      parsed = JSON.parse(source);
    } catch {
      throw new ParseFail('syntax');
    }
    return toSafeData(parsed, limits);
  });
}
