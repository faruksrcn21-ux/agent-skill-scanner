// Safe TOML reading (T-A4, T-B4, T-B5). One pass over the text, no regex on it, nothing is executed. Keys and nesting
// are checked like those of JSON (toSafeData). Numbers, dates and the like are read as null: no caller needs them, and
// a number must not pass for a string. What TOML forbids and what is not understood is a failure, never a guess.
import { type DataLimits, newObject, ParseFail, type ParseOutcome, outcomeOf, type SafeData, toSafeData } from './safe-data.ts';

/** Key paths are joined with NUL, which a key part may not contain. */
export const SEP = '\0';

const isBareKeyChar = (c: string): boolean => (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c === '_' || c === '-';
const isHex = (c: string): boolean => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
const isBlank = (c: string | undefined): boolean => c === ' ' || c === '\t';

export class Malformed extends Error {}

export class Reader {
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

type Table = Record<string, SafeData>;

class Document {
  private readonly r: Reader;
  private readonly maxDepth: number;
  /** Tables with a [header] of their own, and values that nothing may be added to later. */
  private readonly named = new Set<SafeData>();
  private readonly closed = new Set<SafeData>();
  /** Lists made by [[header]]. */
  private readonly lists = new Set<SafeData>();

  constructor(text: string, maxDepth: number) {
    this.r = new Reader(text);
    this.maxDepth = maxDepth;
  }

  read(): SafeData {
    const { r } = this;
    const root = newObject();
    let table = root;
    while (!r.done) {
      r.skipBlanks();
      const c = r.peek();
      if (c === '[') table = this.header(root);
      else if (c !== undefined && c !== '\n' && c !== '\r' && c !== '#') this.pair(table, 0);
      r.endLine();
    }
    return root;
  }

  private header(root: Table): Table {
    const { r } = this;
    const list = r.peek(1) === '[';
    r.i += list ? 2 : 1;
    const path = r.key().split(SEP);
    if (!r.startsWith(list ? ']]' : ']')) throw new Malformed();
    r.i += list ? 2 : 1;
    const last = path.pop() as string;
    const parent = this.descend(root, path);
    const old = Object.hasOwn(parent, last) ? parent[last] : undefined;
    if (list) {
      const table = newObject();
      if (old === undefined) {
        const tables: SafeData[] = [table];
        parent[last] = tables;
        this.lists.add(tables);
      } else if (this.lists.has(old)) (old as SafeData[]).push(table);
      else throw new Malformed();
      return table;
    }
    const table = old === undefined ? (parent[last] = newObject()) : this.open(old);
    if (this.named.has(table) || (old !== undefined && this.lists.has(old))) throw new Malformed();
    this.named.add(table);
    return table;
  }

  /** The table that keys can be added to: the value itself, or the last one of a [[list]]. */
  private open(value: SafeData): Table {
    const table = this.lists.has(value) ? (value as readonly SafeData[]).at(-1) : value;
    if (typeof table !== 'object' || table === null || Array.isArray(table) || this.closed.has(table)) throw new Malformed();
    return table as Table;
  }

  private descend(from: Table, path: readonly string[]): Table {
    let table = from;
    for (const part of path) table = Object.hasOwn(table, part) ? this.open(table[part] as SafeData) : ((table[part] = newObject()) as Table);
    return table;
  }

  private pair(table: Table, depth: number): void {
    const { r } = this;
    const path = r.key().split(SEP);
    if (r.peek() !== '=') throw new Malformed();
    r.i++;
    r.skipBlanks();
    const value = this.value(depth);
    const last = path.pop() as string;
    const parent = this.descend(table, path);
    if (Object.hasOwn(parent, last)) throw new ParseFail('duplicate-key');
    parent[last] = value;
  }

  private value(depth: number): SafeData {
    const { r } = this;
    const c = r.peek();
    if (c === '"' || c === "'") return r.string();
    if (c !== '[' && c !== '{') return this.scalar();
    if (depth >= this.maxDepth) throw new ParseFail('too-deep');
    const list: SafeData[] = [];
    const table = newObject();
    const close = c === '[' ? ']' : '}';
    r.i++;
    for (;;) {
      this.gap();
      if (r.peek() === close) break;
      if (c === '[') list.push(this.value(depth + 1));
      else this.pair(table, depth + 1);
      this.gap();
      if (r.peek() === ',') r.i++;
      else if (r.peek() !== close) throw new Malformed();
    }
    r.i++;
    const value = c === '[' ? list : table;
    this.closed.add(value);
    return value;
  }

  /** Blanks, line breaks and comments inside brackets. */
  private gap(): void {
    for (let c = this.r.peek(); isBlank(c) || c === '\n' || c === '\r' || c === '#'; c = this.r.peek()) {
      if (c === '#') this.r.skipComment();
      else this.r.i++;
    }
  }

  private scalar(): boolean | null {
    const { r } = this;
    let text = '';
    for (let c = r.peek(); c !== undefined && (isBareKeyChar(c) || c === '+' || c === '.' || c === ':'); c = r.peek()) {
      text += c;
      r.i++;
      // A date and a time may have one blank between them.
      if (text.length === 10 && /^\d{4}-\d\d-\d\d$/.test(text) && r.peek() === ' ' && /^\d$/.test(r.peek(1) ?? '')) r.i++;
    }
    if (text === 'true' || text === 'false') return text === 'true';
    if (!/^(?:\d|[+-]?(?:\d|inf$|nan$))/.test(text)) throw new Malformed();
    return null;
  }
}

export function parseToml(text: string, limits: DataLimits): ParseOutcome {
  return outcomeOf(() => toSafeData(new Document(text.charCodeAt(0) === 0xfeff ? text.slice(1) : text, limits.maxDataDepth).read(), limits));
}
