// The claim of a pyproject.toml (T-E15): name and description of [project] (PEP 621), else [tool.poetry].
// This is not a TOML parser. It reads top-level key = "string" lines, keeps track of tables, strings,
// comments, arrays and inline tables so that text inside them is never taken for a key, and gives up on
// anything it does not understand. Giving up means "no claim": a claim can only lower a finding, so a
// misread one is worse than a missing one. One pass over the text, no regex (T-B5).
import type { SafeData } from '../../core/parse/index.ts';

/** Key paths are joined with NUL, which a key part may not contain. */
const SEP = '\0';
const CLAIM_TABLES = ['project', `tool${SEP}poetry`] as const;
const CLAIM_KEYS = ['name', 'description'] as const;

const isBareKeyChar = (c: string): boolean => (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c === '_' || c === '-';
const isHex = (c: string): boolean => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
const isBlank = (c: string | undefined): boolean => c === ' ' || c === '\t';

class Malformed extends Error {}

class Reader {
  i = 0;
  private readonly s: string;

  constructor(s: string) {
    this.s = s;
  }

  get done(): boolean {
    return this.i >= this.s.length;
  }

  peek(offset = 0): string | undefined {
    return this.s[this.i + offset];
  }

  startsWith(t: string): boolean {
    return this.s.startsWith(t, this.i);
  }

  skipBlanks(): void {
    while (isBlank(this.peek())) this.i++;
  }

  /** Skips a comment, up to (not past) the end of the line. */
  skipComment(): void {
    if (this.peek() !== '#') return;
    while (!this.done && this.peek() !== '\n') this.i++;
  }

  /** Blanks and a comment, then the end of the line (or of the text). */
  endLine(): void {
    this.skipBlanks();
    this.skipComment();
    if (this.peek() === '\r') this.i++;
    if (this.done) return;
    if (this.peek() !== '\n') throw new Malformed();
    this.i++;
  }

  /** A string of any of the four kinds, decoded. Throws on an unterminated one or a bad escape. */
  string(): string {
    if (this.startsWith('"""')) return this.multiline('"""', true);
    if (this.startsWith("'''")) return this.multiline("'''", false);
    const quote = this.peek();
    this.i++;
    let out = '';
    for (;;) {
      const c = this.peek();
      if (c === undefined || c === '\n') throw new Malformed();
      this.i++;
      if (c === quote) return out;
      out += quote === '"' && c === '\\' ? this.escape() : c;
    }
  }

  private multiline(delim: string, basic: boolean): string {
    this.i += 3;
    if (this.startsWith('\r\n')) this.i += 2;
    else if (this.peek() === '\n') this.i++;
    let out = '';
    for (;;) {
      if (this.done) throw new Malformed();
      // Up to two quotes may stand right before the closing delimiter.
      if (this.startsWith(delim) && !this.s.startsWith(delim, this.i + 1)) {
        this.i += 3;
        return out;
      }
      const c = this.peek() ?? '';
      this.i++;
      if (basic && c === '\\') {
        // A backslash at the end of a line trims the line break and the blanks after it.
        let j = this.i;
        while (isBlank(this.s[j])) j++;
        if (this.s[j] === '\n' || this.s.startsWith('\r\n', j)) {
          this.i = j;
          while (isBlank(this.peek()) || this.peek() === '\n' || this.peek() === '\r') this.i++;
        } else out += this.escape();
      } else out += c;
    }
  }

  private escape(): string {
    const c = this.peek();
    this.i++;
    switch (c) {
      case '"': return '"';
      case '\\': return '\\';
      case 'b': return '\b';
      case 't': return '\t';
      case 'n': return '\n';
      case 'f': return '\f';
      case 'r': return '\r';
      case 'u':
      case 'U': {
        const len = c === 'u' ? 4 : 8;
        const hex = this.s.slice(this.i, this.i + len);
        if (hex.length !== len || ![...hex].every(isHex)) throw new Malformed();
        const code = Number.parseInt(hex, 16);
        if (code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) throw new Malformed();
        this.i += len;
        return String.fromCodePoint(code);
      }
      default:
        throw new Malformed();
    }
  }

  /**
   * A dotted key: bare or quoted parts, blanks allowed around the dots. Parts are joined with NUL, so the
   * quoted key "project.description" stays one part and never reads as [project] description.
   */
  key(): string {
    const parts: string[] = [];
    for (;;) {
      this.skipBlanks();
      const c = this.peek();
      if (c === '"' || c === "'") {
        if (this.startsWith('"""') || this.startsWith("'''")) throw new Malformed();
        const part = this.string();
        if (part.includes(SEP)) throw new Malformed();
        parts.push(part);
      } else {
        const start = this.i;
        while (!this.done && isBareKeyChar(this.peek() ?? '')) this.i++;
        if (this.i === start) throw new Malformed();
        parts.push(this.s.slice(start, this.i));
      }
      this.skipBlanks();
      if (this.peek() !== '.') return parts.join(SEP);
      this.i++;
    }
  }

  /**
   * Skips any value (strings, arrays and inline tables over several lines, numbers, dates, booleans) and
   * the rest of its line.
   */
  skipValue(): void {
    let depth = 0;
    for (;;) {
      const c = this.peek();
      if (c === undefined) {
        if (depth !== 0) throw new Malformed();
        return;
      }
      if (c === '"' || c === "'") this.string();
      else if (c === '#') this.skipComment();
      else if (c === '\n') {
        if (depth === 0) return;
        this.i++;
      } else {
        if (c === '[' || c === '{') depth++;
        else if (c === ']' || c === '}') {
          depth--;
          if (depth < 0) throw new Malformed();
        }
        this.i++;
      }
    }
  }
}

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
