// T-A4, T-E15: skill frontmatter that is not valid YAML but plain `key: value` lines. Many real skills write
// `description: Draw diagrams: create, update ...`, where the unquoted ": " is a YAML error. Read line by line,
// such frontmatter still gives the name and description to compare with the code. Anything that is not
// plain lines is refused, so the caller keeps its parse failure (T-G6). Linear, no regex backtracking (T-B5).
import type { SafeObject } from '../../core/parse/index.ts';

/** A top-level line: a key at column 0, a colon, then nothing or a space and the value. */
const KEY_LINE = /^([A-Za-z_][\w.-]{0,63}):(?:[ \t]+(.*))?$/;
const FORBIDDEN: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype']);
/** More keys than any skill uses: such text is not a skill header. */
const MAX_KEYS = 100;

const unquote = (v: string): string =>
  v.length >= 2 && (v[0] === '"' || v[0] === "'") && v[v.length - 1] === v[0] ? v.slice(1, -1) : v;

/**
 * The frontmatter as plain `key: value` lines, or undefined when it is anything else: a line that is
 * neither a key, an indented continuation, a comment nor blank; a continuation before any key; a duplicate
 * or forbidden key; no key at all; or more than MAX_KEYS keys. Continuations are joined with a space.
 */
export function looseFrontmatter(text: string): SafeObject | undefined {
  const values = new Map<string, string>();
  let last: string | undefined;
  for (const raw of text.split('\n')) {
    const line = raw.endsWith('\r') ? raw.slice(0, -1) : raw;
    if (line.trim() === '' || line.startsWith('#')) continue;
    if (line.startsWith(' ') || line.startsWith('\t')) {
      if (last === undefined) return undefined;
      const prev = values.get(last) ?? '';
      values.set(last, prev === '' ? line.trim() : `${prev} ${line.trim()}`);
      continue;
    }
    const m = KEY_LINE.exec(line);
    const key = m?.[1];
    if (key === undefined || FORBIDDEN.has(key) || values.has(key) || values.size >= MAX_KEYS) return undefined;
    values.set(key, (m?.[2] ?? '').trim());
    last = key;
  }
  if (values.size === 0) return undefined;
  const out: Record<string, string> = Object.create(null) as Record<string, string>;
  for (const [k, v] of values) out[k] = unquote(v);
  return Object.freeze(out);
}
