// The claim of a pyproject.toml (T-E15): name and description of [project] (PEP 621), else [tool.poetry].
// This is not a TOML parser. It reads top-level key = "string" lines, keeps track of tables, strings,
// comments, arrays and inline tables so that text inside them is never taken for a key, and gives up on
// anything it does not understand. Giving up means "no claim": a claim can only lower a finding, so a
// misread one is worse than a missing one. One pass over the text, no regex (T-B5).
import type { SafeData } from '../../core/parse/index.ts';
import { Malformed, Reader, SEP } from '../../core/parse/toml.ts';

const CLAIM_TABLES = ['project', `tool${SEP}poetry`] as const;
const CLAIM_KEYS = ['name', 'description'] as const;

/** Every key = "string" outside arrays and inline tables, by its full path. Throws Malformed. */
function readStrings(text: string): Map<string, string> {
  const r = new Reader(text);
  const found = new Map<string, string>();
  const seen = new Set<string>();
  const tables = new Set<string>();
  let table = '';
  while (!r.done) {
    r.skipBlanks();
    const c = r.peek();
    if (c === '\n' || c === '\r' || c === '#') {
      r.endLine();
      continue;
    }
    if (c === '[') {
      const array = r.peek(1) === '[';
      r.i += array ? 2 : 1;
      const name = r.key();
      if (r.peek() !== ']' || (array && r.peek(1) !== ']')) throw new Malformed();
      r.i += array ? 2 : 1;
      r.endLine();
      // Keys of an array of tables are never claims. TOML forbids defining a table twice.
      if (array) table = SEP;
      else {
        if (tables.has(name)) throw new Malformed();
        tables.add(name);
        table = name;
      }
      continue;
    }
    const key = r.key();
    if (r.peek() !== '=') throw new Malformed();
    r.i++;
    r.skipBlanks();
    const full = table === '' ? key : `${table}${SEP}${key}`;
    // TOML forbids defining a key twice; two readers could each pick a different one.
    if (seen.has(full)) throw new Malformed();
    seen.add(full);
    const v = r.peek();
    if (v === '"' || v === "'") {
      const value = r.string();
      found.set(full, value);
      r.endLine();
    } else r.skipValue();
  }
  return found;
}

/**
 * Name and description of a pyproject.toml as manifest data: [project] if it has either, else
 * [tool.poetry]. An empty object when there is none or the file is not understood: it still counts as a
 * manifest, one that claims nothing.
 */
export function pyprojectManifest(text: string): SafeData {
  let strings: Map<string, string>;
  try {
    strings = readStrings(text);
  } catch (e) {
    if (e instanceof Malformed) return {};
    throw e;
  }
  for (const table of CLAIM_TABLES) {
    const out: Record<string, string> = {};
    for (const key of CLAIM_KEYS) {
      const value = strings.get(`${table}${SEP}${key}`);
      if (value !== undefined) out[key] = value;
    }
    if (Object.keys(out).length > 0) return out;
  }
  return {};
}
