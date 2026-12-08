// JavaScript / TypeScript analysis (T-E1, T-E2, T-E5, T-B4). Runs inside the rules worker: parses with
// @babel/parser, flattens the tree iteratively with a depth limit, folds constants to see through
// obfuscation (concatenation, character codes, base64 / hex, reversal) and reports dynamic code
// execution, obfuscated sensitive names, hidden payloads and network + execution combinations.
// Nothing from the scanned file is ever executed: folding only evaluates a fixed set of string and
// number operations on literal data.
import { parse } from '@babel/parser';
import type { JsFlavor } from '../../core/parse/index.ts';
import type { Hit, RuleIssue } from '../sink.ts';
import { scanShell } from '../text/shell.ts';

interface AstNode {
  readonly type: string;
  readonly start?: number | null;
  readonly end?: number | null;
  readonly loc?: { readonly start: { readonly line: number } } | null;
  readonly [key: string]: unknown;
}

const isNode = (v: unknown): v is AstNode => typeof v === 'object' && v !== null && typeof (v as { type?: unknown }).type === 'string';
const child = (n: AstNode | undefined, key: string): AstNode | undefined => {
  const v = n?.[key];
  return isNode(v) ? v : undefined;
};
const children = (n: AstNode | undefined, key: string): (AstNode | undefined)[] => {
  const v = n?.[key];
  return Array.isArray(v) ? v.map((x: unknown) => (isNode(x) ? x : undefined)) : [];
};
const text = (n: AstNode | undefined, key: string): string | undefined => {
  const v = n?.[key];
  return typeof v === 'string' ? v : undefined;
};

/** Limits on our own work, independent of the configurable limits. */
const MAX_STRING = 100_000;
const MAX_FOLD_DEPTH = 100;
const PAYLOAD_BUDGET = 5_000_000;
const ENCODED_LITERAL_MIN = 32;

const PARSE_OPTIONS = {
  sourceType: 'unambiguous',
  errorRecovery: true,
  allowReturnOutsideFunction: true,
  allowAwaitOutsideFunction: true,
  allowImportExportEverywhere: true,
  allowUndeclaredExports: true,
  allowNewTargetOutsideFunction: true,
  allowSuperOutsideMethod: true,
} as const;
const PLUGINS: Readonly<Record<JsFlavor, ('jsx' | 'typescript')[]>> = { js: ['jsx'], ts: ['typescript'], tsx: ['typescript', 'jsx'] };

/** Keys that never hold code. */
const SKIP_KEYS: ReadonlySet<string> = new Set([
  'type', 'start', 'end', 'loc', 'range', 'extra', 'errors', 'tokens', 'comments',
  'leadingComments', 'trailingComments', 'innerComments',
]);

const GLOBAL_OBJECTS: ReadonlySet<string> = new Set(['globalThis', 'global', 'window', 'self']);
const TIMERS: ReadonlySet<string> = new Set(['setTimeout', 'setInterval', 'setImmediate']);
const REQUIRES: ReadonlySet<string> = new Set(['require', 'module.require', 'process.mainModule.require', 'require.main.require']);
const NET_GLOBALS: ReadonlySet<string> = new Set(['fetch', 'XMLHttpRequest', 'WebSocket', 'EventSource']);
const NET_MODULES: ReadonlySet<string> = new Set([
  'http', 'https', 'http2', 'net', 'tls', 'dgram', 'undici', 'axios', 'node-fetch', 'cross-fetch', 'got', 'request', 'ws',
]);
const VM_EVAL: ReadonlySet<string> = new Set(['runInNewContext', 'runInThisContext', 'runInContext', 'compileFunction', 'Script']);
const CP_EXEC: ReadonlySet<string> = new Set(['exec', 'execSync', 'spawn', 'spawnSync', 'execFile', 'execFileSync', 'fork']);
const FS_WRITE: ReadonlySet<string> = new Set([
  'writeFile', 'writeFileSync', 'appendFile', 'appendFileSync', 'createWriteStream', 'copyFile', 'copyFileSync',
]);
const FS_CHMOD: ReadonlySet<string> = new Set(['chmod', 'chmodSync', 'fchmod', 'fchmodSync']);
/** API names worth hiding: building one of these from pieces is a finding (T-E1). */
const SENSITIVE_NAMES: ReadonlySet<string> = new Set([
  'eval', 'Function', 'constructor', 'require', 'mainModule', 'binding', 'dlopen',
  ...CP_EXEC, ...VM_EVAL,
]);
const SENSITIVE_MODULES: ReadonlySet<string> = new Set([
  'child_process', 'vm', 'module', 'worker_threads', 'fs', 'net', 'http', 'https', 'dgram', 'tls', 'os', 'process',
]);

const moduleBase = (name: string): string => {
  const bare = name.startsWith('node:') ? name.slice(5) : name;
  return bare.startsWith('@') ? bare.split('/').slice(0, 2).join('/') : (bare.split('/')[0] ?? bare);
};

// --- decoded payloads -------------------------------------------------------------------------

const URL_LIKE = /\b(?:https?|wss?|ftp):\/\/[^\s'"]{3,}/i;
const CODE_LIKE =
  /\b(?:require|import)\s{0,5}\(|child_process|\beval\s{0,5}\(|\b(?:exec|execsync|execfile|spawn|spawnsync)\s{0,5}\(|new\s{1,5}function\b|process\.env|\/bin\/(?:ba|z)?sh\b|powershell|cmd\.exe|\bfunction\s{0,5}\(|=>/i;

function looksLikePayload(s: string): boolean {
  return URL_LIKE.test(s) || CODE_LIKE.test(s) || scanShell(s).length > 0;
}

const isPrintable = (s: string): boolean => {
  if (s.length === 0) return false;
  let good = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 9 || c === 10 || c === 13 || (c >= 0x20 && c < 0x7f)) good++;
  }
  return good / s.length >= 0.9;
};

const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;
const BASE64URL = /^[A-Za-z0-9_-]+={0,2}$/;
const HEX = /^(?:[0-9a-fA-F]{2})+$/;

function decodeLiteral(s: string): string | undefined {
  if (HEX.test(s)) return Buffer.from(s, 'hex').toString('latin1');
  if (s.length % 4 !== 1 && (BASE64.test(s) || BASE64URL.test(s))) return Buffer.from(s, 'base64').toString('latin1');
  return undefined;
}

// --- scope ------------------------------------------------------------------------------------

interface ModuleRef {
  readonly module: string;
  readonly member: string;
}

/** Names declared in the file. A name declared once and never assigned can be folded. */
class Scope {
  private readonly counts = new Map<string, number>();
  private readonly inits = new Map<string, AstNode>();
  private readonly assigned = new Set<string>();
  readonly imports = new Map<string, ModuleRef>();

  declare(name: string, init?: AstNode): void {
    this.counts.set(name, (this.counts.get(name) ?? 0) + 1);
    if (init !== undefined) this.inits.set(name, init);
  }

  assign(name: string): void {
    this.assigned.add(name);
  }

  isDeclared(name: string): boolean {
    return this.counts.has(name);
  }

  constInit(name: string): AstNode | undefined {
    return this.counts.get(name) === 1 && !this.assigned.has(name) ? this.inits.get(name) : undefined;
  }
}

/** Identifiers bound by a declaration pattern (destructuring, defaults, rest). */
function patternNames(pattern: AstNode | undefined): string[] {
  const names: string[] = [];
  const stack = pattern === undefined ? [] : [pattern];
  for (let n = stack.pop(); n !== undefined; n = stack.pop()) {
    switch (n.type) {
      case 'Identifier':
        names.push(text(n, 'name') ?? '');
        break;
      case 'ObjectPattern':
        for (const p of children(n, 'properties')) {
          const target = p?.type === 'RestElement' ? child(p, 'argument') : child(p, 'value');
          if (target !== undefined) stack.push(target);
        }
        break;
      case 'ArrayPattern':
        for (const e of children(n, 'elements')) if (e !== undefined) stack.push(e);
        break;
      case 'AssignmentPattern': {
        const left = child(n, 'left');
        if (left !== undefined) stack.push(left);
        break;
      }
      case 'RestElement': {
        const arg = child(n, 'argument');
        if (arg !== undefined) stack.push(arg);
        break;
      }
      case 'TSParameterProperty': {
        const param = child(n, 'parameter');
        if (param !== undefined) stack.push(param);
        break;
      }
      default:
        break;
    }
  }
  return names;
}

// --- constant folding ---------------------------------------------------------------------------

type Scalar = string | number;
type Value = Scalar | readonly Scalar[];
interface Const {
  readonly v: Value;
  /** The value went through a decoding step (base64, hex, char codes, URI escapes, reversal). */
  readonly decoded: boolean;
  /** The value is not a plain literal: it was computed or looked up. */
  readonly folded: boolean;
}

const tooLong = (v: Value): boolean => (typeof v === 'string' || Array.isArray(v) ? v.length > MAX_STRING : false);
const asString = (c: Const | undefined): string | undefined => (typeof c?.v === 'string' ? c.v : undefined);
const asNumber = (c: Const | undefined): number | undefined => (typeof c?.v === 'number' ? c.v : undefined);
const isScalar = (v: Value): v is Scalar => !Array.isArray(v);

function numeric(op: string, a: number, b: number): number | undefined {
  switch (op) {
    case '-': return a - b;
    case '*': return a * b;
    case '/': return a / b;
    case '%': return a % b;
    case '^': return a ^ b;
    case '|': return a | b;
    case '&': return a & b;
    case '<<': return a << b;
    case '>>': return a >> b;
    case '>>>': return a >>> b;
    default: return undefined;
  }
}

function decodeBuffer(s: string, encoding: string): string | undefined {
  const enc = encoding.toLowerCase();
  if (enc === 'hex' && !HEX.test(s)) return undefined;
  if (['base64', 'base64url', 'hex', 'utf8', 'utf-8', 'latin1', 'binary', 'ascii'].includes(enc)) {
    return Buffer.from(s, enc as BufferEncoding).toString('latin1');
  }
  return undefined;
}

class Folder {
  private readonly memo = new Map<AstNode, Const | null>();
  private readonly scope: Scope;

  constructor(scope: Scope) {
    this.scope = scope;
  }

  value(node: AstNode | undefined, depth = 0): Const | undefined {
    if (node === undefined || depth > MAX_FOLD_DEPTH) return undefined;
    const known = this.memo.get(node);
    if (known !== undefined) return known ?? undefined;
    this.memo.set(node, null); // breaks cycles such as `const a = b, b = a`
    const result = this.compute(node, depth);
    const ok = result !== undefined && !tooLong(result.v) ? result : undefined;
    this.memo.set(node, ok ?? null);
    return ok;
  }

  private compute(node: AstNode, d: number): Const | undefined {
    switch (node.type) {
      case 'StringLiteral': {
        const v = text(node, 'value');
        return v === undefined ? undefined : { v, decoded: false, folded: false };
      }
      case 'NumericLiteral':
        return typeof node['value'] === 'number' ? { v: node['value'], decoded: false, folded: false } : undefined;
      case 'TemplateLiteral':
        return this.template(node, d);
      case 'BinaryExpression':
        return this.binary(node, d);
      case 'Identifier': {
        const name = text(node, 'name');
        const c = name === undefined ? undefined : this.value(this.scope.constInit(name), d + 1);
        return c === undefined ? undefined : { ...c, folded: true };
      }
      case 'ArrayExpression': {
        const out: Scalar[] = [];
        let decoded = false;
        let folded = false;
        for (const e of children(node, 'elements')) {
          const c = this.value(e, d + 1);
          if (c === undefined || !isScalar(c.v)) return undefined;
          out.push(c.v);
          decoded ||= c.decoded;
          folded ||= c.folded;
        }
        return { v: out, decoded, folded };
      }
      case 'MemberExpression':
        return this.member(node, d);
      case 'CallExpression':
        return this.call(node, d);
      case 'SequenceExpression': {
        const last = children(node, 'expressions').at(-1);
        return this.value(last, d + 1);
      }
      case 'ParenthesizedExpression':
      case 'TSAsExpression':
      case 'TSSatisfiesExpression':
      case 'TSNonNullExpression':
      case 'TSTypeAssertion':
      case 'TypeCastExpression':
        return this.value(child(node, 'expression'), d + 1);
      default:
        return undefined;
    }
  }

  private template(node: AstNode, d: number): Const | undefined {
    const quasis = children(node, 'quasis');
    const exprs = children(node, 'expressions');
    let out = '';
    let decoded = false;
    for (let i = 0; i < quasis.length; i++) {
      const cooked = (quasis[i]?.['value'] as { cooked?: unknown } | undefined)?.cooked;
      if (typeof cooked !== 'string') return undefined;
      out += cooked;
      if (i < exprs.length) {
        const c = this.value(exprs[i], d + 1);
        if (c === undefined || !isScalar(c.v)) return undefined;
        out += String(c.v);
        decoded ||= c.decoded;
      }
      if (out.length > MAX_STRING) return undefined;
    }
    return { v: out, decoded, folded: exprs.length > 0 };
  }

  private binary(node: AstNode, d: number): Const | undefined {
    const a = this.value(child(node, 'left'), d + 1);
    const b = a === undefined ? undefined : this.value(child(node, 'right'), d + 1);
    if (a === undefined || b === undefined || !isScalar(a.v) || !isScalar(b.v)) return undefined;
    const decoded = a.decoded || b.decoded;
    const op = text(node, 'operator') ?? '';
    if (op === '+') {
      const v = typeof a.v === 'number' && typeof b.v === 'number' ? a.v + b.v : String(a.v) + String(b.v);
      return { v, decoded, folded: true };
    }
    if (typeof a.v !== 'number' || typeof b.v !== 'number') return undefined;
    const v = numeric(op, a.v, b.v);
    return v === undefined ? undefined : { v, decoded, folded: true };
  }

  private member(node: AstNode, d: number): Const | undefined {
    const obj = this.value(child(node, 'object'), d + 1);
    if (obj === undefined || typeof obj.v === 'number') return undefined;
    const prop = node['computed'] === true ? this.value(child(node, 'property'), d + 1) : undefined;
    const name = node['computed'] === true ? undefined : text(child(node, 'property'), 'name');
    if (name === 'length') return { v: obj.v.length, decoded: obj.decoded, folded: true };
    const index = asNumber(prop);
    if (index === undefined || !Number.isInteger(index) || index < 0 || index >= obj.v.length) return undefined;
    const v = obj.v[index];
    return v === undefined ? undefined : { v, decoded: obj.decoded, folded: true };
  }

  private call(node: AstNode, d: number): Const | undefined {
    const callee = child(node, 'callee');
    const args = children(node, 'arguments');
    const arg = (i: number): Const | undefined => this.value(args[i], d + 1);
    const globalName = callee?.type === 'Identifier' ? text(callee, 'name') : undefined;
    if (globalName !== undefined && !this.scope.isDeclared(globalName)) return this.globalCall(globalName, arg);
    if (callee?.type !== 'MemberExpression') return undefined;
    const method = propertyName(callee, (n) => this.value(n, d + 1))?.name;
    if (method === undefined) return undefined;
    const object = child(callee, 'object');
    const objectName = object?.type === 'Identifier' ? text(object, 'name') : undefined;
    if (objectName !== undefined && !this.scope.isDeclared(objectName)) {
      if (objectName === 'String' && (method === 'fromCharCode' || method === 'fromCodePoint')) {
        const codes = args.map((_, i) => asNumber(arg(i)));
        if (codes.some((c) => c === undefined || !Number.isInteger(c) || c < 0 || c > 0x10ffff)) return undefined;
        const v = method === 'fromCharCode' ? String.fromCharCode(...(codes as number[])) : String.fromCodePoint(...(codes as number[]));
        return { v, decoded: true, folded: true };
      }
      if (objectName === 'Buffer' && method === 'from') {
        const s = asString(arg(0));
        const v = s === undefined ? undefined : decodeBuffer(s, args.length > 1 ? (asString(arg(1)) ?? '?') : 'utf8');
        return v === undefined ? undefined : { v, decoded: args.length > 1, folded: true };
      }
    }
    const target = this.value(object, d + 1);
    return target === undefined ? undefined : this.method(target, method, args.length, arg);
  }

  private globalCall(name: string, arg: (i: number) => Const | undefined): Const | undefined {
    const s = asString(arg(0));
    if (s === undefined) return undefined;
    try {
      switch (name) {
        case 'atob':
          return BASE64.test(s.replace(/\s/g, '')) ? { v: Buffer.from(s, 'base64').toString('latin1'), decoded: true, folded: true } : undefined;
        case 'decodeURIComponent':
          return { v: decodeURIComponent(s), decoded: true, folded: true };
        case 'decodeURI':
          return { v: decodeURI(s), decoded: true, folded: true };
        case 'unescape':
          return { v: unescape(s), decoded: true, folded: true };
        case 'String':
          return { v: s, decoded: arg(0)?.decoded ?? false, folded: true };
        default:
          return undefined;
      }
    } catch {
      return undefined; // malformed escape sequences
    }
  }

  private method(target: Const, method: string, argc: number, arg: (i: number) => Const | undefined): Const | undefined {
    const { v } = target;
    const out = (value: Value | undefined, decoded = target.decoded): Const | undefined =>
      value === undefined ? undefined : { v: value, decoded, folded: true };
    if (Array.isArray(v)) {
      const list: readonly Scalar[] = v;
      switch (method) {
        case 'reverse':
          return out([...list].reverse(), true);
        case 'join': {
          const sep = argc === 0 ? ',' : asString(arg(0));
          return sep === undefined ? undefined : out(list.join(sep));
        }
        case 'slice':
          return out(list.slice(asNumber(arg(0)) ?? 0, asNumber(arg(1))));
        default:
          return undefined;
      }
    }
    if (typeof v === 'number') {
      if (method !== 'toString') return undefined;
      const radix = argc === 0 ? 10 : asNumber(arg(0));
      return radix !== undefined && Number.isInteger(radix) && radix >= 2 && radix <= 36 ? out(v.toString(radix)) : undefined;
    }
    if (typeof v !== 'string') return undefined; // narrows readonly arrays, which Array.isArray does not
    switch (method) {
      case 'split': {
        const sep = asString(arg(0));
        return sep === undefined ? undefined : out(v.split(sep));
      }
      case 'toString':
      case 'valueOf':
      case 'trim':
        return out(method === 'trim' ? v.trim() : v);
      case 'toLowerCase':
        return out(v.toLowerCase());
      case 'toUpperCase':
        return out(v.toUpperCase());
      case 'concat': {
        let s = v;
        for (let i = 0; i < argc; i++) {
          const part = arg(i);
          if (part === undefined || !isScalar(part.v)) return undefined;
          s += String(part.v);
          if (s.length > MAX_STRING) return undefined;
        }
        return out(s);
      }
      case 'replace':
      case 'replaceAll': {
        const from = asString(arg(0));
        const to = asString(arg(1));
        if (from === undefined || to === undefined || to.includes('$')) return undefined;
        return out(method === 'replace' ? v.replace(from, to) : v.split(from).join(to));
      }
      case 'slice':
      case 'substring':
      case 'substr': {
        const a = asNumber(arg(0)) ?? 0;
        const b = argc > 1 ? asNumber(arg(1)) : undefined;
        if (argc > 1 && b === undefined) return undefined;
        return out(method === 'slice' ? v.slice(a, b) : method === 'substring' ? v.substring(a, b) : v.substr(a, b));
      }
      case 'charAt':
      case 'at': {
        const i = asNumber(arg(0)) ?? 0;
        return out(method === 'at' ? v.at(i) : v.charAt(i));
      }
      case 'repeat': {
        const n = asNumber(arg(0));
        return n !== undefined && Number.isInteger(n) && n >= 0 && n * v.length <= MAX_STRING ? out(v.repeat(n)) : undefined;
      }
      default:
        return undefined;
    }
  }
}

/** The name of a member access, folded when it is computed. */
function propertyName(member: AstNode, fold: (n: AstNode | undefined) => Const | undefined): { name: string; folded: boolean } | undefined {
  const property = child(member, 'property');
  if (member['computed'] !== true) {
    const name = property?.type === 'Identifier' ? text(property, 'name') : undefined;
    return name === undefined ? undefined : { name, folded: false };
  }
  if (property?.type === 'StringLiteral') {
    const name = text(property, 'value');
    return name === undefined ? undefined : { name, folded: false };
  }
  const c = fold(property);
  return c !== undefined && isScalar(c.v) ? { name: String(c.v), folded: true } : undefined;
}

// --- references ---------------------------------------------------------------------------------

/** What an expression refers to: a global (possibly dotted, "" is the global object) or a module member. */
type Ref =
  | { readonly kind: 'global'; readonly name: string; readonly obfuscated: boolean }
  | { readonly kind: 'module'; readonly module: string; readonly member: string; readonly obfuscated: boolean };

/** Globals whose members are worth hiding. Members of unknown globals (`obj.exec`) are not. */
const SENSITIVE_ROOTS: ReadonlySet<string> = new Set(['process', 'require', 'module', 'Reflect', 'Function', 'Object']);

function isSensitive(ref: Ref): boolean {
  if (ref.kind === 'module') return SENSITIVE_MODULES.has(moduleBase(ref.module));
  const dot = ref.name.indexOf('.');
  if (dot === -1) return SENSITIVE_NAMES.has(ref.name);
  return SENSITIVE_ROOTS.has(ref.name.slice(0, dot)) && SENSITIVE_NAMES.has(ref.name.slice(ref.name.lastIndexOf('.') + 1));
}

// --- analysis -----------------------------------------------------------------------------------

class Analysis {
  private readonly scope = new Scope();
  private readonly folder = new Folder(this.scope);
  private readonly refs = new Map<AstNode, Ref | null>();
  private readonly hits = new Map<RuleIssue, Hit>();
  private readonly source: string;
  private budget = PAYLOAD_BUDGET;
  private network = false;
  private write = false;
  private dynamicExec: AstNode | undefined;
  private chmodExec: AstNode | undefined;

  constructor(source: string) {
    this.source = source;
  }

  hit(issue: RuleIssue, node: AstNode | undefined, excerpt?: string): void {
    if (this.hits.has(issue)) return;
    const start = node?.start ?? 0;
    const h: { -readonly [K in keyof Hit]: Hit[K] } = { issue };
    const quote = (excerpt ?? this.source.slice(start, Math.min(node?.end ?? start, start + 160))).slice(0, 160);
    if (quote !== '') h.excerpt = quote;
    const line = node?.loc?.start.line;
    if (line !== undefined) h.line = line;
    this.hits.set(issue, h);
  }

  result(): Hit[] {
    return [...this.hits.values()];
  }

  run(nodes: readonly AstNode[]): void {
    for (const n of nodes) this.collect(n);
    for (const n of nodes) this.inspect(n);
    // T-E5: reaching the network and running code that is not fixed in the file, or writing a file
    // and making it executable.
    if (this.network && (this.dynamicExec !== undefined || (this.write && this.chmodExec !== undefined))) {
      this.hit('js.download-and-execute', this.dynamicExec ?? this.chmodExec);
    }
  }

  // Pass 1: declarations, assignments and imports.
  private collect(n: AstNode): void {
    switch (n.type) {
      case 'VariableDeclarator': {
        const id = child(n, 'id');
        if (id?.type === 'Identifier') this.scope.declare(text(id, 'name') ?? '', child(n, 'init'));
        else for (const name of patternNames(id)) this.scope.declare(name);
        break;
      }
      case 'FunctionDeclaration':
      case 'FunctionExpression':
      case 'ArrowFunctionExpression':
      case 'ObjectMethod':
      case 'ClassMethod':
      case 'ClassPrivateMethod':
      case 'TSDeclareFunction': {
        const id = child(n, 'id');
        if (id?.type === 'Identifier') this.scope.declare(text(id, 'name') ?? '');
        for (const p of children(n, 'params')) for (const name of patternNames(p)) this.scope.declare(name);
        break;
      }
      case 'ClassDeclaration':
      case 'ClassExpression': {
        const id = child(n, 'id');
        if (id?.type === 'Identifier') this.scope.declare(text(id, 'name') ?? '');
        break;
      }
      case 'CatchClause':
        for (const name of patternNames(child(n, 'param'))) this.scope.declare(name);
        break;
      case 'ImportDeclaration': {
        const module = text(child(n, 'source'), 'value') ?? '';
        for (const s of children(n, 'specifiers')) {
          const local = text(child(s, 'local'), 'name');
          if (local === undefined) continue;
          this.scope.declare(local);
          const imported = child(s, 'imported');
          const member = s?.type === 'ImportSpecifier' ? (text(imported, 'name') ?? text(imported, 'value') ?? '') : '';
          this.scope.imports.set(local, { module, member });
        }
        break;
      }
      case 'AssignmentExpression':
        for (const name of patternNames(child(n, 'left'))) this.scope.assign(name);
        break;
      case 'UpdateExpression':
        for (const name of patternNames(child(n, 'argument'))) this.scope.assign(name);
        break;
      case 'ForInStatement':
      case 'ForOfStatement':
        for (const name of patternNames(child(n, 'left'))) this.scope.assign(name);
        break;
      default:
        break;
    }
  }

  // Pass 2: sinks, obfuscation and capabilities.
  private inspect(n: AstNode): void {
    switch (n.type) {
      case 'CallExpression':
      case 'OptionalCallExpression':
      case 'NewExpression':
        this.onCall(n);
        break;
      case 'ImportExpression':
        this.onModuleLoad(n, child(n, 'source'));
        break;
      case 'ImportDeclaration':
        this.capability(text(child(n, 'source'), 'value') ?? '');
        break;
      case 'VariableDeclarator':
        this.onDestructure(n);
        break;
      case 'MemberExpression':
      case 'OptionalMemberExpression':
        if (n['computed'] === true) {
          const ref = this.resolve(n);
          if (ref?.obfuscated === true && isSensitive(ref)) this.hit('js.obfuscated-name', n);
        }
        break;
      case 'BinaryExpression':
        // XOR decoding loops: s.charCodeAt(i) ^ key. The result cannot be folded statically (T-E1).
        if (text(n, 'operator') === '^' && [child(n, 'left'), child(n, 'right')].some(isCharCodeAt)) {
          this.hit('js.undecodable-obfuscation', n);
        }
        break;
      case 'StringLiteral': {
        const v = text(n, 'value') ?? '';
        if (v.length >= ENCODED_LITERAL_MIN && v.length <= MAX_STRING) {
          const decoded = decodeLiteral(v);
          if (decoded !== undefined && isPrintable(decoded)) this.payload(decoded, n);
        }
        break;
      }
      default:
        break;
    }
  }

  /** `const { exec } = require('child_process')` binds module members. */
  private onDestructure(n: AstNode): void {
    const id = child(n, 'id');
    if (id?.type !== 'ObjectPattern') return;
    const ref = this.resolve(child(n, 'init'));
    if (ref?.kind !== 'module') return;
    for (const p of children(id, 'properties')) {
      const key = child(p, 'key');
      const value = child(p, 'value');
      const member = text(key, 'name') ?? text(key, 'value');
      const local = value?.type === 'Identifier' ? text(value, 'name') : value?.type === 'AssignmentPattern' ? text(child(value, 'left'), 'name') : undefined;
      if (member === undefined || local === undefined || p?.['computed'] === true) continue;
      this.scope.imports.set(local, { module: ref.module, member: ref.member === '' ? member : `${ref.member}.${member}` });
    }
  }

  resolve(node: AstNode | undefined, depth = 0): Ref | undefined {
    if (node === undefined || depth > MAX_FOLD_DEPTH) return undefined;
    const known = this.refs.get(node);
    if (known !== undefined) return known ?? undefined;
    this.refs.set(node, null);
    const ref = this.computeRef(node, depth);
    this.refs.set(node, ref ?? null);
    return ref;
  }

  private computeRef(node: AstNode, d: number): Ref | undefined {
    switch (node.type) {
      case 'Identifier': {
        const name = text(node, 'name') ?? '';
        const imported = this.scope.imports.get(name);
        if (imported !== undefined) return { kind: 'module', ...imported, obfuscated: false };
        if (this.scope.isDeclared(name)) return this.resolve(this.scope.constInit(name), d + 1);
        return { kind: 'global', name: GLOBAL_OBJECTS.has(name) ? '' : name, obfuscated: false };
      }
      case 'MemberExpression':
      case 'OptionalMemberExpression': {
        const prop = propertyName(node, (p) => this.folder.value(p));
        const base = prop === undefined ? undefined : this.resolve(child(node, 'object'), d + 1);
        if (prop === undefined || base === undefined) return undefined;
        const obfuscated = base.obfuscated || prop.folded;
        if (base.kind === 'global') return { kind: 'global', name: base.name === '' ? prop.name : `${base.name}.${prop.name}`, obfuscated };
        return { kind: 'module', module: base.module, member: base.member === '' ? prop.name : `${base.member}.${prop.name}`, obfuscated };
      }
      case 'CallExpression': {
        const callee = this.resolve(child(node, 'callee'), d + 1);
        if (callee?.kind !== 'global' || !REQUIRES.has(callee.name)) return undefined;
        const name = this.folder.value(children(node, 'arguments')[0]);
        return typeof name?.v === 'string' ? { kind: 'module', module: name.v, member: '', obfuscated: callee.obfuscated || name.folded } : undefined;
      }
      case 'ImportExpression': {
        const name = this.folder.value(child(node, 'source'));
        return typeof name?.v === 'string' ? { kind: 'module', module: name.v, member: '', obfuscated: name.folded } : undefined;
      }
      case 'AwaitExpression':
        return this.resolve(child(node, 'argument'), d + 1);
      case 'SequenceExpression':
        return this.resolve(children(node, 'expressions').at(-1), d + 1);
      case 'ParenthesizedExpression':
      case 'TSAsExpression':
      case 'TSSatisfiesExpression':
      case 'TSNonNullExpression':
      case 'TSTypeAssertion':
      case 'TypeCastExpression':
        return this.resolve(child(node, 'expression'), d + 1);
      default:
        return undefined;
    }
  }

  private onCall(n: AstNode): void {
    const callee = child(n, 'callee');
    const args = children(n, 'arguments');
    const isNew = n.type === 'NewExpression';
    if (callee?.type === 'Import') this.onModuleLoad(n, args[0]);
    if (isFunctionConstructor(callee)) this.evalSink(n, args);

    const ref = this.resolve(callee);
    if (ref !== undefined) {
      if (ref.obfuscated && isSensitive(ref)) this.hit('js.obfuscated-name', n);
      if (ref.kind === 'global') this.onGlobalCall(n, ref.name, args, isNew);
      else this.onModuleCall(n, moduleBase(ref.module), ref.member, args, isNew);
    }

    // T-E2: a computed call on the global object or a sensitive module whose name cannot be resolved.
    if ((callee?.type === 'MemberExpression' || callee?.type === 'OptionalMemberExpression') && callee['computed'] === true) {
      if (propertyName(callee, (p) => this.folder.value(p)) === undefined) {
        const base = this.resolve(child(callee, 'object'));
        const risky =
          base !== undefined &&
          (base.kind === 'global' ? ['', 'process', 'module', 'require', 'Reflect'].includes(base.name) : SENSITIVE_MODULES.has(moduleBase(base.module)));
        if (risky) this.hit('js.dynamic-member-call', n);
      }
    }

    // T-E1: a value decoded at this call (atob, Buffer.from, fromCharCode, reverse, ...).
    if (!isNew) {
      const c = this.folder.value(n);
      if (c?.decoded === true && typeof c.v === 'string') this.payload(c.v, n);
    }
  }

  private onGlobalCall(n: AstNode, name: string, args: readonly (AstNode | undefined)[], isNew: boolean): void {
    if (name === 'eval') this.evalSink(n, args.slice(0, 1));
    else if (name === 'Function') this.evalSink(n, args);
    else if (TIMERS.has(name)) this.timerSink(n, args[0]);
    else if (REQUIRES.has(name) && !isNew) this.onModuleLoad(n, args[0]);
    else if (NET_GLOBALS.has(name)) this.network = true;
  }

  private onModuleCall(n: AstNode, module: string, member: string, args: readonly (AstNode | undefined)[], isNew: boolean): void {
    this.capability(module);
    if (module === 'vm' && VM_EVAL.has(member)) this.evalSink(n, args.slice(0, 1));
    else if (module === 'worker_threads' && member === 'Worker' && isNew && hasEvalOption(args[1])) this.evalSink(n, args.slice(0, 1));
    else if (module === 'child_process' && CP_EXEC.has(member)) this.commandSink(n, args[0]);
    else if ((module === 'fs' || module === 'fs/promises') && FS_WRITE.has(member.replace(/^promises\./, ''))) this.write = true;
    else if ((module === 'fs' || module === 'fs/promises') && FS_CHMOD.has(member.replace(/^promises\./, ''))) {
      const mode = this.folder.value(args[1]);
      const bits = typeof mode?.v === 'number' ? mode.v : typeof mode?.v === 'string' ? Number.parseInt(mode.v, 8) : 0;
      if ((bits & 0o111) !== 0 && this.chmodExec === undefined) this.chmodExec = n;
    }
  }

  private capability(module: string): void {
    if (NET_MODULES.has(moduleBase(module))) this.network = true;
  }

  /** require(x) / import(x) (T-E2): a module name that is not fixed in the file. */
  private onModuleLoad(n: AstNode, arg: AstNode | undefined): void {
    if (arg === undefined) return;
    const c = this.folder.value(arg);
    if (typeof c?.v === 'string') {
      this.capability(c.v);
      if (c.folded && SENSITIVE_MODULES.has(moduleBase(c.v))) this.hit('js.obfuscated-name', n);
      return;
    }
    this.hit('js.dynamic-import', n);
    this.dynamicExec ??= n;
  }

  /** eval, Function, vm.* (T-E2): fixed code is reviewed, code built at run time blocks. */
  private evalSink(n: AstNode, codeArgs: readonly (AstNode | undefined)[]): void {
    if (codeArgs.length === 0) return;
    const values = codeArgs.map((a) => this.folder.value(a));
    if (values.every((c) => c !== undefined && isScalar(c.v))) {
      this.hit('js.eval-literal', n);
      const code = values.map((c) => String(c?.v)).join('\n');
      if (values.some((c) => c?.decoded === true || c?.folded === true)) this.payload(code, n);
      return;
    }
    this.hit('js.eval-dynamic', n);
    this.dynamicExec ??= n;
  }

  /** setTimeout("code") runs a string as code. A function argument is ordinary. */
  private timerSink(n: AstNode, first: AstNode | undefined): void {
    if (first === undefined) return;
    if (typeof this.folder.value(first)?.v === 'string') return this.evalSink(n, [first]);
    const stringy =
      first.type === 'TemplateLiteral' ||
      (first.type === 'BinaryExpression' && text(first, 'operator') === '+' && [child(first, 'left'), child(first, 'right')].some((s) => s?.type === 'StringLiteral' || s?.type === 'TemplateLiteral'));
    if (stringy) this.evalSink(n, [first]);
  }

  /** child_process: a command assembled from pieces is checked with the shell rules (T-E1, T-E4). */
  private commandSink(n: AstNode, first: AstNode | undefined): void {
    const c = this.folder.value(first);
    if (typeof c?.v !== 'string' || !c.folded) return;
    for (const h of scanShell(c.v)) this.hit(h.issue, n, c.v);
    if (c.decoded) this.payload(c.v, n);
  }

  private payload(value: string, n: AstNode): void {
    if (this.budget <= 0) {
      this.hit('js.undecodable-obfuscation', n);
      return;
    }
    this.budget -= value.length;
    if (looksLikePayload(value)) this.hit('js.hidden-payload', n, value);
  }
}

const isCharCodeAt = (n: AstNode | undefined): boolean =>
  n?.type === 'CallExpression' && text(child(child(n, 'callee'), 'property'), 'name') === 'charCodeAt';

/** `x.constructor.constructor(...)` and `(() => {}).constructor(...)` reach the Function constructor. */
function isFunctionConstructor(callee: AstNode | undefined): boolean {
  if (callee?.type !== 'MemberExpression') return false;
  const name = (m: AstNode | undefined): string | undefined =>
    m?.['computed'] === true ? text(child(m, 'property'), 'value') : text(child(m, 'property'), 'name');
  if (name(callee) !== 'constructor') return false;
  const object = child(callee, 'object');
  return (
    (object?.type === 'MemberExpression' && name(object) === 'constructor') ||
    object?.type === 'FunctionExpression' ||
    object?.type === 'ArrowFunctionExpression'
  );
}

/** `{ eval: true }` in Worker options: the first argument is code. Anything but a literal false counts. */
function hasEvalOption(options: AstNode | undefined): boolean {
  return children(options, 'properties').some((p) => {
    const key = child(p, 'key');
    if ((text(key, 'name') ?? text(key, 'value')) !== 'eval') return false;
    const value = child(p, 'value');
    return !(value?.type === 'BooleanLiteral' && value['value'] === false);
  });
}

/** Pre-order list of all nodes, built without recursion (T-B4). */
function flatten(root: AstNode, maxDepth: number): { nodes: AstNode[]; tooDeep: AstNode | undefined } {
  const nodes: AstNode[] = [];
  let tooDeep: AstNode | undefined;
  const stack: [AstNode, number][] = [[root, 0]];
  for (let top = stack.pop(); top !== undefined; top = stack.pop()) {
    const [node, depth] = top;
    nodes.push(node);
    if (depth >= maxDepth) {
      tooDeep ??= node;
      continue;
    }
    const keys = Object.keys(node);
    for (let k = keys.length - 1; k >= 0; k--) {
      const key = keys[k] ?? '';
      if (SKIP_KEYS.has(key)) continue;
      const v = node[key];
      if (Array.isArray(v)) {
        for (let i = v.length - 1; i >= 0; i--) {
          const item: unknown = v[i];
          if (isNode(item)) stack.push([item, depth + 1]);
        }
      } else if (isNode(v)) stack.push([v, depth + 1]);
    }
  }
  return { nodes, tooDeep };
}

const errorLine = (e: unknown): number | undefined => {
  const line = (e as { loc?: { line?: unknown } } | null)?.loc?.line;
  return typeof line === 'number' && line > 0 ? line : undefined;
};

/** Analyzes one file. Never executes it; throws only on unexpected internal errors. */
export function analyzeJs(source: string, flavor: JsFlavor, maxAstDepth: number): Hit[] {
  let ast: AstNode;
  try {
    ast = parse(source, { ...PARSE_OPTIONS, plugins: PLUGINS[flavor] }) as unknown as AstNode;
  } catch (e) {
    const line = errorLine(e);
    const issue: RuleIssue = e instanceof RangeError ? 'js.too-deep' : 'js.parse-error';
    return [line === undefined ? { issue } : { issue, line }];
  }
  const analysis = new Analysis(source);
  // Recovered syntax errors: the tree may differ from what an engine runs, so the file is INCOMPLETE,
  // but the recovered tree is still analyzed (findings can only go up).
  const errors = ast['errors'];
  if (Array.isArray(errors) && errors.length > 0) {
    const line = errorLine(errors[0]);
    analysis.hit('js.parse-error', line === undefined ? undefined : { type: 'ParseError', loc: { start: { line } } });
  }
  const { nodes, tooDeep } = flatten(ast, maxAstDepth);
  if (tooDeep !== undefined) analysis.hit('js.too-deep', tooDeep);
  try {
    analysis.run(nodes);
  } catch (e) {
    if (!(e instanceof RangeError)) throw e;
    analysis.hit('js.too-deep', undefined);
  }
  return analysis.result();
}
