// JavaScript / TypeScript analysis (T-E1, T-E2, T-E5, T-B4). Runs inside the rules worker: parses with
// @babel/parser, flattens the tree iteratively with a depth limit, folds constants to see through
// obfuscation (concatenation, character codes, base64 / hex, reversal) and reports dynamic code
// execution, obfuscated sensitive names, hidden payloads and network + execution combinations, and
// dangerous code behind a time bomb or an environment check (T-E10, T-E11).
// Nothing from the scanned file is ever executed: folding only evaluates a fixed set of string and
// number operations on literal data.
import { type ParserPlugin, parse } from '@babel/parser';
import type { JsFlavor } from '../../core/parse/index.ts';
import { type CapEvidence, type Capability, MODIFY_CALL, pathCapabilities, shellCapabilities } from '../claims/capability.ts';
import { CI_ENV_VARS, type GateKind, Gates, isAbsoluteTime, isSandboxArtifact, isYear } from '../code/gates.ts';
import { BASE64, type CodeFacts, HEX, HitCollector, MAX_FOLD_DEPTH, MAX_STRING, markMention } from '../code/payload.ts';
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


const PARSE_OPTIONS = {
  errorRecovery: true,
  allowReturnOutsideFunction: true,
  allowAwaitOutsideFunction: true,
  allowImportExportEverywhere: true,
  allowUndeclaredExports: true,
  allowNewTargetOutsideFunction: true,
  allowSuperOutsideMethod: true,
} as const;
/**
 * Parser plugins per flavor. A declaration file allows declarations without values (`export const X: string`);
 * it still parses any code in the file, so analysis is not lost (T-G6). Auto-accessors (`accessor x = 1`) are
 * read everywhere.
 */
const PLUGINS: Readonly<Record<JsFlavor, ParserPlugin[]>> = {
  js: ['jsx', 'decoratorAutoAccessors'],
  ts: ['typescript', 'decoratorAutoAccessors'],
  tsx: ['typescript', 'jsx', 'decoratorAutoAccessors'],
  dts: [['typescript', { dts: true }], 'decoratorAutoAccessors'],
};

/**
 * T-G6: the two kinds of decorators exclude each other in the parser: TypeScript's (Angular, NestJS, also on
 * parameters) and the standard ones (`export @dec class`). A file with an @ that the first does not read
 * cleanly is read with the other, which is used only if it reads cleanly.
 */
const DECORATORS: readonly [ParserPlugin, ParserPlugin] = ['decorators-legacy', 'decorators'];

/**
 * Recovered syntax errors that a declaration file may hold, as bundled .d.ts files do: a name declared twice,
 * a constant with a value, a declared class with a method body. None changes the tree, which keeps the value
 * and the body for analysis, and nothing in such a file runs (T-G6).
 */
const DECLARATION_ONLY: ReadonlySet<unknown> = new Set([
  'VarRedeclaration',
  'ConstInitializerMustBeStringOrNumericLiteralOrLiteralEnumReference',
  'DeclareFunctionHasImplementation',
]);

/** Recovered syntax errors that count. */
function syntaxErrors(ast: AstNode, flavor: JsFlavor): unknown[] {
  const errors = ast['errors'];
  if (!Array.isArray(errors)) return [];
  return flavor === 'dts' ? errors.filter((e) => !DECLARATION_ONLY.has((e as { reasonCode?: unknown }).reasonCode)) : errors;
}

interface Reading {
  readonly plugins: readonly ParserPlugin[];
  readonly sourceType: 'unambiguous' | 'script';
  /** The text to read, when it is not the file as written. */
  readonly source?: string;
}

/**
 * `export = function f(): T;`, a function without body, as some build tools write `export default` into .d.cts
 * files. No parser reads it; in a declaration file it means `export declare function f(): T;`. Same lines.
 */
const EXPORT_ASSIGNED_FUNCTION = /\bexport[ \t]{0,20}=[ \t]{0,20}function\b/g;

/**
 * T-G6: the other readings of a file whose first reading has errors, in order. One is used only if it reads
 * cleanly; otherwise the first reading's result stands.
 * - The other kind of decorators, for a file with an @.
 * - A script, for a file without import or export: Node runs CommonJS as a sloppy script, where `package` is a
 *   name and a function may share a name with a var. Babel reads such a file as a strict module first.
 * - Flow annotations, for JavaScript: they are stripped before the code runs, like TypeScript's.
 * - In a declaration file, `export = function` read as `export declare function`.
 */
function* otherReadings(source: string, flavor: JsFlavor, first: AstNode | undefined): Generator<Reading> {
  const [usual, other] = DECORATORS;
  if (source.includes('@')) yield { plugins: [...PLUGINS[flavor], other], sourceType: 'unambiguous' };
  if (child(first, 'program')?.['sourceType'] === 'script') yield { plugins: [...PLUGINS[flavor], usual], sourceType: 'script' };
  if (flavor === 'js') yield { plugins: [...PLUGINS.js, 'flow', usual], sourceType: 'unambiguous' };
  if (flavor === 'dts') {
    const declared = source.replace(EXPORT_ASSIGNED_FUNCTION, 'export declare function');
    if (declared !== source) yield { plugins: [...PLUGINS.dts, usual], sourceType: 'unambiguous', source: declared };
  }
}

function parseSource(source: string, flavor: JsFlavor): AstNode {
  const read = ({ plugins, sourceType, source: text = source }: Reading): AstNode =>
    parse(text, { ...PARSE_OPTIONS, sourceType, plugins: [...plugins] }) as unknown as AstNode;
  let failure: unknown;
  let ast: AstNode | undefined;
  try {
    ast = read({ plugins: [...PLUGINS[flavor], DECORATORS[0]], sourceType: 'unambiguous' });
    if (syntaxErrors(ast, flavor).length === 0) return ast;
  } catch (e) {
    failure = e;
  }
  for (const reading of otherReadings(source, flavor, ast)) {
    try {
      const retry = read(reading);
      if (syntaxErrors(retry, flavor).length === 0) return retry;
    } catch {
      // the first reading's result stands
    }
  }
  if (ast !== undefined) return ast;
  throw failure;
}

/** Keys that never hold code. */
const SKIP_KEYS: ReadonlySet<string> = new Set([
  'type', 'start', 'end', 'loc', 'range', 'extra', 'errors', 'tokens', 'comments',
  'leadingComments', 'trailingComments', 'innerComments',
]);

const GLOBAL_OBJECTS: ReadonlySet<string> = new Set(['globalThis', 'global', 'window', 'self']);
const TIMERS: ReadonlySet<string> = new Set(['setTimeout', 'setInterval', 'setImmediate']);
const REQUIRES: ReadonlySet<string> = new Set(['require', 'module.require', 'process.mainModule.require', 'require.main.require']);
const NET_GLOBALS: ReadonlySet<string> = new Set([
  'fetch', 'XMLHttpRequest', 'WebSocket', 'EventSource', 'Deno.connect', 'Deno.connectTls', 'Deno.listen', 'Bun.connect', 'Bun.listen',
]);
const NET_MODULES: ReadonlySet<string> = new Set([
  'http', 'https', 'http2', 'net', 'tls', 'dgram', 'dns', 'undici', 'axios', 'node-fetch', 'cross-fetch', 'got', 'request', 'ws',
]);
const VM_EVAL: ReadonlySet<string> = new Set(['runInNewContext', 'runInThisContext', 'runInContext', 'compileFunction', 'Script']);
const CP_EXEC: ReadonlySet<string> = new Set(['exec', 'execSync', 'spawn', 'spawnSync', 'execFile', 'execFileSync', 'fork']);
/** Modules whose only job is running programs (T-E15). */
const EXEC_MODULES: ReadonlySet<string> = new Set(['execa', 'shelljs', 'cross-spawn', 'zx', 'node-pty']);
/** Runtimes' own process APIs (T-E15). */
const GLOBAL_EXEC: ReadonlySet<string> = new Set(['Bun.spawn', 'Bun.spawnSync', 'Deno.run', 'Deno.Command']);
/**
 * Calls that serialize, print or send what they get. With the whole environment as an argument they dump
 * every variable, tokens included (T-E15). Network calls count too (see isNetworkCall).
 */
const ENV_SINKS: ReadonlySet<string> = new Set([
  'JSON.stringify', 'Object.entries', 'Object.values', 'URLSearchParams', 'String', 'Buffer.from', 'console.log', 'console.error',
]);
/**
 * T-E5: values that name this machine or its user: what a probe sends home to learn whose machine runs it.
 * Members of os, and environment variables.
 */
const HOST_INFO_OS: ReadonlyMap<string, HostKind> = new Map([['hostname', 'host'], ['userInfo', 'user'], ['homedir', 'home'], ['networkInterfaces', 'net']]);
const HOST_INFO_ENV: ReadonlyMap<string, HostKind> = new Map([
  ['USER', 'user'], ['USERNAME', 'user'], ['LOGNAME', 'user'], ['USERDOMAIN', 'user'], ['HOSTNAME', 'host'], ['COMPUTERNAME', 'host'],
  ['HOME', 'home'], ['USERPROFILE', 'home'],
]);
/** Kinds of such values; a probe sends more than one, a login names the device by one (T-E5). */
type HostKind = 'host' | 'user' | 'home' | 'net';
const HOST_KINDS_MIN = 1;
/** Calls that only encode the value they get, and methods that keep it in their result. */
const HOST_INFO_ENCODERS: ReadonlySet<string> = new Set(['JSON.stringify', 'String', 'encodeURIComponent', 'encodeURI', 'escape', 'btoa', 'Buffer.from', 'URLSearchParams']);
const HOST_INFO_METHODS: ReadonlySet<string> = new Set(['toString', 'join', 'concat', 'replace', 'replaceAll', 'toLowerCase', 'toUpperCase', 'trim', 'slice', 'substring']);
/** A validator's own names file, by relative path (T-E2). */
const NAMES_MODULE = /^\.{1,2}\/(?:[\w.-]{1,64}\/){0,4}names(?:\.[cm]?js)?$/;
/** Suffixes of the machine's own name on the local network (T-E5). */
const LOCAL_SUFFIX = /^\.(?:local|localdomain|lan|home\.arpa)\.?$/;
/** The end of a string that an address's host follows. */
const ADDRESS_START = /:\/\/$/;
/** Options that name the host to connect to: this machine's name there connects to itself. */
const HOST_OPTIONS: ReadonlySet<string> = new Set(['host', 'hostname', 'localAddress', 'servername']);
/** Methods of a request, socket or connection that send what they get. */
const SEND_METHODS: ReadonlySet<string> = new Set(['write', 'end', 'send']);
/** Methods a filter of environment entries may call: methods of strings and regexes, none with a side effect (T-E15). */
const PURE_METHODS: ReadonlySet<string> = new Set([
  'has', 'startsWith', 'endsWith', 'includes', 'indexOf', 'toUpperCase', 'toLowerCase', 'trim', 'slice', 'test', 'localeCompare',
]);
/** Array methods between Object.entries and Object.fromEntries that keep a copy of the entries. */
const COPY_CHAIN: ReadonlySet<string> = new Set(['filter', 'map', 'sort']);
/** Links of such a chain followed, and nodes looked at to decide that a filter or copy loop is pure (T-B5). */
const MAX_CHAIN = 8;
/**
 * T-E2: wrappers that libraries bundled with express compile to keep a function's arity: the parameters, the
 * fixed text around the one part made at run time, and what that part must be. depd (deprecation warnings) puts a
 * plain variable in the parameter list; function-bind (the Function.prototype.bind shim) joins its argument names
 * with ","; get-intrinsic gets the constructor of a function syntax (async, generator) given as a variable.
 */
interface KnownWrapper {
  readonly params: readonly string[];
  readonly before: string;
  readonly after: string;
  readonly list: 'variable' | 'join';
}
const KNOWN_WRAPPERS: readonly KnownWrapper[] = [
  {
    params: ['fn', 'log', 'deprecate', 'message', 'site'],
    before: '"use strict"\nreturn function (',
    after: ') {log.call(deprecate, message, site)\nreturn fn.apply(this, arguments)\n}',
    list: 'variable',
  },
  { params: ['binder'], before: 'return function (', after: '){ return binder.apply(this,arguments); }', list: 'join' },
  { params: [], before: '"use strict"; return (', after: ').constructor;', list: 'variable' },
];
const MAX_PURE_NODES = 300;
/** Loads whose name is looked up in the blocks around them, per file; each walks the tree once (T-B5). */
const MAX_LOCAL_LOADS = 40;
/** Errors of the language: their argument is a message, nothing opens it (T-E15). */
const BUILTIN_ERRORS: ReadonlySet<string> = new Set(['Error', 'TypeError', 'RangeError', 'SyntaxError', 'ReferenceError', 'EvalError', 'URIError']);
/** Modules that open files or start programs, by the name a file loads them with (T-E15). */
const FILE_OR_PROCESS = /^(?:node:)?(?:fs|fs\/promises|fs-extra|child_process|module|process)$/;
const FS_MKDTEMP: ReadonlySet<string> = new Set(['mkdtemp', 'mkdtempSync']);
const PATH_JOINS: ReadonlySet<string> = new Set(['join', 'resolve', 'posix.join', 'posix.resolve', 'win32.join', 'win32.resolve']);
/** Joined path pieces are cut here; longer text is not a path. */
const PARTIAL_MAX = 4000;
const FS_WRITE: ReadonlySet<string> = new Set([
  'writeFile', 'writeFileSync', 'appendFile', 'appendFileSync', 'createWriteStream', 'copyFile', 'copyFileSync',
]);
/** Other ways a file gets its content; next to them, text written to the same path proves nothing (T-E5). */
const FS_OTHER_WRITE: ReadonlySet<string> = new Set([
  'write', 'writeSync', 'writev', 'writevSync', 'open', 'openSync', 'rename', 'renameSync', 'cp', 'cpSync', 'link', 'linkSync', 'symlink', 'symlinkSync',
]);
const FS_CHMOD: ReadonlySet<string> = new Set(['chmod', 'chmodSync', 'fchmod', 'fchmodSync']);
const FS_MKDIR: ReadonlySet<string> = new Set(['mkdir', 'mkdirSync']);
const FS_REMOVE: ReadonlySet<string> = new Set(['rm', 'rmSync', 'rmdir', 'rmdirSync']);
/** Hits and capabilities that are dangerous behind a time or environment test (T-E10, T-E11). */
const GATED_ISSUES: ReadonlySet<RuleIssue> = new Set<RuleIssue>([
  'js.eval-dynamic', 'js.eval-built', 'js.eval-literal', 'js.eval-codegen', 'js.dynamic-import', 'js.hidden-payload', 'js.download-and-execute', 'shell.download-pipe-exec',
  'shell.encoded-command', 'shell.reverse-shell', 'shell.secret-exfiltration', 'shell.download-and-execute',
]);
const GATED_CAPS: ReadonlySet<Capability> = new Set<Capability>(['exec', 'secrets', 'persistence', 'mcp-config']);
const YEAR_GETTERS: ReadonlySet<string> = new Set(['getFullYear', 'getUTCFullYear', 'getYear']);
const EXIT_CALLS: ReadonlySet<string> = new Set(['process.exit', 'process.abort', 'process.kill']);
/** Nodes looked at in one branch test; a longer test is cut there. */
const MAX_TEST_NODES = 500;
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

  /** Assigned after its declaration (i++, args.push(x)): its value is known only at run time. */
  isAssigned(name: string): boolean {
    return this.assigned.has(name);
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

  /**
   * T-E1: a literal, or a constant that holds one through plain aliases (const a = 'x'; const b = a), so that the
   * value is in the file in clear text. A template counts only without values; nothing computed counts.
   */
  isPlainAlias(node: AstNode | undefined, depth = 0): boolean {
    if (node === undefined || depth > MAX_FOLD_DEPTH) return false;
    switch (node.type) {
      case 'StringLiteral':
        return true;
      case 'TemplateLiteral':
        return children(node, 'expressions').length === 0;
      case 'Identifier': {
        const name = text(node, 'name');
        return name !== undefined && this.isPlainAlias(this.scope.constInit(name), depth + 1);
      }
      case 'TSAsExpression':
      case 'TSSatisfiesExpression':
      case 'TSNonNullExpression':
      case 'TSTypeAssertion':
      case 'TypeCastExpression':
        return this.isPlainAlias(child(node, 'expression'), depth + 1);
      default:
        return false;
    }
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

/**
 * T-E1: how a name was written. NONE: in the code at the call. ALIAS: through constants that hold a plain literal,
 * so the name is in the file in clear text (a review). COMPUTED: built, decoded or looked up (a block).
 */
const NONE = 0;
const ALIAS = 1;
const COMPUTED = 2;
type Hiding = typeof NONE | typeof ALIAS | typeof COMPUTED;
const HIDDEN_ISSUE = { [ALIAS]: 'js.aliased-name', [COMPUTED]: 'js.obfuscated-name' } as const;

/** What an expression refers to: a global (possibly dotted, "" is the global object) or a module member. */
type Ref =
  | { readonly kind: 'global'; readonly name: string; readonly hidden: Hiding }
  | { readonly kind: 'module'; readonly module: string; readonly member: string; readonly hidden: Hiding };

/** Array methods that change the array they are called on. */
const MUTATING_METHODS: ReadonlySet<string> = new Set(['push', 'unshift', 'splice', 'pop', 'shift', 'fill', 'copyWithin', 'sort', 'reverse']);
/** An array index as a property name: no API is named by one (T-E1). Linear: one bounded digit run (T-B5). */
const INDEX = /^\d{1,16}$/;
/** Members that hold a module's API again (`fs.promises`, an ES module's `default`): their members are API names. */
const NAMESPACES: ReadonlySet<string> = new Set(['promises', 'default']);

/** Globals whose members are worth hiding. Members of unknown globals (`obj.exec`) are not. */
const SENSITIVE_ROOTS: ReadonlySet<string> = new Set(['process', 'require', 'module', 'Reflect', 'Function', 'Object']);

function isSensitive(ref: Ref): boolean {
  if (ref.kind === 'module') return SENSITIVE_MODULES.has(moduleBase(ref.module));
  const dot = ref.name.indexOf('.');
  if (dot === -1) return SENSITIVE_NAMES.has(ref.name);
  return SENSITIVE_ROOTS.has(ref.name.slice(0, dot)) && SENSITIVE_NAMES.has(ref.name.slice(ref.name.lastIndexOf('.') + 1));
}

// --- analysis -----------------------------------------------------------------------------------

/** Identifiers that javascript-obfuscator generates for its string-table lookups (_0x4f2a, a0_0x8c08). */
const OBFUSCATOR_NAME = /(?:^|[^\w$])[\w$]{0,10}_0x[0-9a-f]{4,}/i;

// --- where code given to eval comes from (T-E2, T-E5) ----------------------------------------------

/**
 * Why code given to eval / Function / vm is not the program's own: fetched, decoded, a blob, read from a file whose
 * path is not fixed, or returned by something the analysis cannot see into. Any of them blocks; code built only
 * from the program's own values (parameters, templates, a file the package ships) is a review.
 */
type Origin = 'network' | 'decoded' | 'blob' | 'file' | 'opaque' | 'budget';
/** Nodes followed for one eval call; past it the origin counts as unknown, which blocks (T-B5). */
const ORIGIN_BUDGET = 2000;
const FUNCTION_NODES: ReadonlySet<string> = new Set([
  'FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression', 'ObjectMethod', 'ClassMethod', 'ClassPrivateMethod',
  'ClassDeclaration', 'ClassExpression',
]);
/**
 * Globals whose result is built from their arguments (followed) or is no code from elsewhere. Every other call
 * the file does not define (atob, a network or zlib call, a function of another package) is opaque.
 */
const PASS_GLOBALS: ReadonlySet<string> = new Set([
  'String', 'Number', 'Boolean', 'Array', 'Object', 'Symbol', 'JSON.stringify', 'JSON.parse', 'Object.keys', 'Object.values',
  'Object.entries', 'Object.assign', 'Object.fromEntries', 'Array.from', 'Array.of', 'Array.isArray', 'encodeURIComponent', 'encodeURI',
  'parseInt', 'parseFloat', 'isNaN', 'Buffer.from', 'Buffer.concat', 'Buffer.isBuffer', 'require', 'Reflect.get', 'structuredClone',
  'Function', 'eval', 'Map', 'Set', 'WeakMap', 'WeakSet', 'Object.create',
]);
/** Methods that put a value into an array, a map or a set: the container then holds it (T-E2). */
const FILL_METHODS: ReadonlySet<string> = new Set(['push', 'unshift', 'splice', 'set', 'add']);
const PASS_MODULES_JS: ReadonlySet<string> = new Set(['path', 'node:path', 'url', 'node:url', 'util', 'node:util', 'querystring', 'node:querystring', 'os', 'node:os']);
const FILE_READS_JS = /^(?:readFileSync|readFile|promises\.readFile)$/;
/** Methods of strings, arrays, maps, buffers and responses: the receiver (and arguments) are followed. */
const PASS_METHODS_JS: ReadonlySet<string> = new Set([
  'join', 'concat', 'replace', 'replaceAll', 'slice', 'substring', 'substr', 'trim', 'trimStart', 'trimEnd', 'toLowerCase',
  'toUpperCase', 'split', 'map', 'filter', 'flat', 'flatMap', 'reverse', 'sort', 'toString', 'valueOf', 'padStart', 'padEnd', 'repeat',
  'at', 'charAt', 'normalize', 'get', 'text', 'json', 'arrayBuffer', 'blob', 'then', 'catch', 'finally', 'toJSON', 'keys', 'values',
  'entries', 'pop', 'shift', 'find', 'reduce', 'call', 'apply', 'bind', 'fill', 'from', 'subarray', 'stringify', 'match', 'exec',
]);
/** Known globals that hold values of the runtime, not code from elsewhere. Any other unbound name is opaque. */
const JS_RUNTIME_VALUES: ReadonlySet<string> = new Set([
  'process', 'globalThis', 'global', 'window', 'self', 'document', 'location', 'navigator', 'module', 'exports', 'require',
  '__dirname', '__filename', 'arguments', 'undefined', 'NaN', 'Infinity', 'JSON', 'Math', 'Object', 'Array', 'String', 'Number',
  'Boolean', 'Symbol', 'Date', 'RegExp', 'Error', 'Promise', 'Reflect', 'Proxy', 'Map', 'Set', 'WeakMap', 'WeakSet', 'Buffer', 'console',
  'Function', 'BigInt', 'ArrayBuffer', 'DataView', 'Uint8Array', 'TypeError', 'RangeError', 'SyntaxError', 'ReferenceError', 'EvalError', 'URIError',
]);
/** Array.prototype.slice.call(list): a method of the language on its arguments, which are followed. */
const BUILTIN_METHOD = /^(?:Array|String|Object)\.prototype\.\w{1,30}\.(?:call|apply)$/;
/** A base64 / hex / url-safe blob: long and without spaces. */
const BLOB_JS = /^[A-Za-z0-9+/=_-]{64,}$/;
/** Hits that show the file hides what it runs: then no eval in it is the program's own code. */
const HIDING_ISSUES_JS: readonly RuleIssue[] = ['js.undecodable-obfuscation', 'js.obfuscated-name', 'js.hidden-payload', 'js.dynamic-member-call'];

/** Child nodes of a node, as the traversal sees them. */
function nodeChildren(n: AstNode): AstNode[] {
  const out: AstNode[] = [];
  for (const k of Object.keys(n)) {
    if (SKIP_KEYS.has(k)) continue;
    const v = n[k];
    if (Array.isArray(v)) {
      for (const item of v as unknown[]) if (isNode(item)) out.push(item);
    } else if (isNode(v)) out.push(v);
  }
  return out;
}

class Analysis {
  private readonly scope = new Scope();
  private readonly folder = new Folder(this.scope);
  private readonly refs = new Map<AstNode, Ref | null>();
  private readonly out = new HitCollector({ hidden: 'js.hidden-payload', undecodable: 'js.undecodable-obfuscation' });
  private readonly source: string;
  private network = false;
  private readonly plusOperands = new Set<AstNode>();
  private readonly partials = new Map<AstNode, string>();
  private write = false;
  /** T-E5: a file written with anything but text fixed in the code; only such a file can hold a download. */
  private writesData = false;
  /** T-E5: paths (source text) written with fixed text, and with anything else. */
  private readonly fixedFiles = new Set<string>();
  private readonly dataFiles = new Set<string>();
  private otherWrites = false;
  private nodes: readonly AstNode[] = [];
  private localLoads = 0;
  /** T-E15: a call that changes files, by name, on any object (MODIFY_CALL). */
  private modifies = false;
  /** T-E15: strings that open no path: module names ('./lib/web/cookies') and the messages of errors. */
  private readonly namedOnly = new Set<AstNode>();
  private readonly errorTexts: (readonly [string, AstNode])[] = [];
  private dynamicExec: AstNode | undefined;
  /** T-E5: require(x) / import(x) with a name not fixed in the file; runs downloaded code only if a file is written. */
  private dynamicLoad: AstNode | undefined;
  private chmodExec: AstNode | undefined;
  /** T-E2: every value bound to a name or a property name in the file, what functions return, and the call each callback is given to. */
  private readonly bindings = new Map<string, AstNode[]>();
  private readonly properties = new Map<string, AstNode[]>();
  private readonly returns = new Map<string, AstNode[]>();
  private readonly callbackCalls = new Map<string, AstNode[]>();
  private readonly classes = new Set<string>();
  /** Parameter names of the functions of the file, and what the file's calls pass for each parameter. */
  private readonly params = new Map<string, string[][]>();
  private readonly paramArgs = new Map<string, AstNode[]>();
  private readonly evals: { readonly node: AstNode; readonly origin: Origin | undefined }[] = [];
  private originBudget = 0;
  /** T-E2: what the file puts into arrays, maps and sets, by the name or the property name that holds them. */
  private readonly filled = new Map<string, AstNode[]>();
  /** Following what containers were filled with: only a source seen for certain counts, not an unknown one. */
  private followFilled = false;
  /** Whether the code reached a value known only at run time (a parameter, a property of the runtime). */
  private originOpen = false;
  /** T-E5: executable-mode chmod calls with their target's source text, and folders the code creates. */
  private readonly chmods: { readonly node: AstNode; readonly target: string }[] = [];
  private readonly madeDirs = new Set<string>();
  /** T-E5: kinds of host values found under the network call being looked at. */
  private readonly hostKinds = new Set<HostKind>();
  /** T-E2: the names a bundled schema validator defines for the code it compiles ("self", "scope"). */
  private readonly codegenNames = new Set<string>();
  /** T-E15: Object.entries(x) calls iterated by a for-of loop, and the loops. */
  private readonly entryLoops = new Map<AstNode, AstNode>();
  /** T-E15: Object.entries(x) calls at the start of a chain given to Object.fromEntries, and that chain. */
  private readonly entryChains = new Map<AstNode, AstNode>();
  /** Object.entries(x) call -> the .reduce(...) call made on it (T-E15). */
  private readonly entryReduces = new Map<AstNode, AstNode>();
  private readonly copyLoopMemo = new Map<AstNode, ReadonlySet<string> | null>();
  private readonly gates = new Gates();
  /** Expressions whose value is thrown away (expression statements). */
  private readonly discarded = new Set<AstNode>();
  private readonly testKindMemo = new Map<AstNode, GateKind[]>();

  constructor(source: string) {
    this.source = source;
  }

  hit(issue: RuleIssue, node: AstNode | undefined, excerpt?: string): void {
    if (GATED_ISSUES.has(issue)) this.danger(node);
    if (this.out.has(issue)) return;
    const start = node?.start ?? 0;
    this.out.add(issue, node?.loc?.start.line, excerpt ?? this.source.slice(start, Math.min(node?.end ?? start, start + 160)));
  }

  result(): Hit[] {
    return this.out.result();
  }

  capabilities(): CapEvidence[] {
    return markMention(this.out.capabilities(), this.modifies);
  }

  /** Evidence of a capability at a node (T-E15). */
  private cap(cap: Capability, node: AstNode): void {
    if (GATED_CAPS.has(cap)) this.danger(node);
    const start = node.start ?? 0;
    this.out.capability(cap, node.loc?.start.line, this.source.slice(start, Math.min(node.end ?? start, start + 160)));
  }

  run(nodes: readonly AstNode[]): void {
    this.nodes = nodes;
    for (const n of nodes) this.collect(n);
    for (const [name, message] of this.errorTexts) if (!this.scope.isDeclared(name) && !this.scope.isAssigned(name)) this.markMessage(message);
    this.markPageText(nodes);
    this.markRefusals(nodes);
    for (const n of nodes) this.bindValues(n);
    for (const n of nodes) this.bindArguments(n);
    for (const n of nodes) this.findGates(n);
    for (const n of nodes) this.inspect(n);
    // T-E2: code from outside the program blocks; built from its own values it is a review. A file that hides what
    // it runs (obfuscated names, undecodable strings, payloads) makes every eval in it block.
    const hiding = HIDING_ISSUES_JS.some((issue) => this.out.has(issue));
    for (const e of this.evals) {
      if (e.origin === undefined && !hiding) {
        this.hit('js.eval-built', e.node);
        continue;
      }
      this.hit('js.eval-dynamic', e.node);
      this.dynamicExec ??= e.node;
    }
    // T-E5: a folder the code creates and makes private (0o700) is not a program made executable.
    // Nor is a script whose whole text the code itself holds: it was read with the file.
    this.chmodExec = this.chmods.find((c) => !this.madeDirs.has(c.target) && (this.otherWrites || !this.fixedFiles.has(c.target) || this.dataFiles.has(c.target)))?.node;
    // T-E5: reaching the network and running code that is not fixed in the file, or writing a file
    // and making it executable.
    // require(path.join(dir, name)) loads installed code; it runs a download only once one is written to disk.
    const run = this.dynamicExec ?? (this.write ? ((this.writesData || this.otherWrites ? this.dynamicLoad : undefined) ?? this.chmodExec) : undefined);
    if (this.network && run !== undefined) this.hit('js.download-and-execute', run);
  }

  // Pass 1: declarations, assignments and imports.
  private collect(n: AstNode): void {
    switch (n.type) {
      case 'BinaryExpression':
        if (text(n, 'operator') === '+') {
          for (const side of [child(n, 'left'), child(n, 'right')]) if (side !== undefined) this.plusOperands.add(side);
        }
        break;
      case 'TemplateLiteral':
        for (const e of children(n, 'expressions')) if (e !== undefined) this.plusOperands.add(e);
        break;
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
      case 'ImportExpression':
      case 'ExportAllDeclaration':
      case 'ExportNamedDeclaration': {
        const source = child(n, 'source');
        if (source !== undefined) this.namedOnly.add(source);
        break;
      }
      case 'ImportDeclaration': {
        const source = child(n, 'source');
        if (source !== undefined) this.namedOnly.add(source);
        const module = text(source, 'value') ?? '';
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
      case 'NewExpression':
        this.errorMessage(n);
        break;
      case 'AssignmentExpression':
        for (const name of patternNames(child(n, 'left'))) this.scope.assign(name);
        break;
      case 'ObjectProperty': {
        const name = codegenName(n);
        if (name !== undefined) this.codegenNames.add(name);
        break;
      }
      case 'UpdateExpression':
        for (const name of patternNames(child(n, 'argument'))) this.scope.assign(name);
        break;
      case 'ForInStatement':
      case 'ForOfStatement': {
        for (const name of patternNames(child(n, 'left'))) this.scope.assign(name);
        const right = child(n, 'right');
        if (right !== undefined && isObjectCall(right, 'entries')) this.entryLoops.set(right, n);
        break;
      }
      case 'CallExpression': {
        const reduced = child(child(n, 'callee'), 'object');
        if (text(child(child(n, 'callee'), 'property'), 'name') === 'reduce' && reduced !== undefined && isObjectCall(reduced, 'entries')) this.entryReduces.set(reduced, n);
        this.errorMessage(n);
        const first = children(n, 'arguments')[0];
        const calleeName = child(n, 'callee')?.type === 'Identifier' ? text(child(n, 'callee'), 'name') : undefined;
        if (first?.type === 'StringLiteral' && (calleeName === 'require' || child(n, 'callee')?.type === 'Import')) this.namedOnly.add(first);
        // T-E1: an array changed in place (args.push(x)) holds more than its initializer: it is no constant.
        const callee = child(n, 'callee');
        if (callee?.type === 'MemberExpression' && child(callee, 'object')?.type === 'Identifier' && MUTATING_METHODS.has(text(child(callee, 'property'), 'name') ?? '')) {
          this.scope.assign(text(child(callee, 'object'), 'name') ?? '');
        }
        const arg = children(n, 'arguments')[0];
        const source = isObjectCall(n, 'fromEntries') && arg !== undefined ? chainSource(arg) : undefined;
        if (source !== undefined) this.entryChains.set(source, arg as AstNode);
        break;
      }
      default:
        break;
    }
  }

  /** The pieces of a message put together with + are part of it. */
  private markMessage(message: AstNode): void {
    const stack = [message];
    for (let n = stack.pop(); n !== undefined; n = stack.pop()) {
      this.namedOnly.add(n);
      if (n.type === 'BinaryExpression' && text(n, 'operator') === '+') for (const side of [child(n, 'left'), child(n, 'right')]) if (side !== undefined) stack.push(side);
    }
  }

  /**
   * T-E15: `jsx('text', { children: 'claude_desktop_config.json' })` shows a name on a page. Only in a file that names no
   * file or process module and does not define its own jsx.
   */
  private markPageText(nodes: readonly AstNode[]): void {
    if (nodes.some((n) => n.type === 'StringLiteral' && FILE_OR_PROCESS.test(text(n, 'value') ?? ''))) return;
    for (const n of nodes) {
      if (n.type !== 'CallExpression') continue;
      const callee = child(n, 'callee');
      const fn = callee?.type === 'SequenceExpression' ? children(callee, 'expressions').at(-1) : callee;
      const name = fn?.type === 'MemberExpression' && fn['computed'] !== true ? text(child(fn, 'property'), 'name') : undefined;
      if (name !== 'jsx' && name !== 'jsxs') continue;
      for (const p of children(children(n, 'arguments')[1], 'properties')) {
        const value = child(p, 'value');
        if (text(child(p, 'key'), 'name') === 'children' && (value?.type === 'StringLiteral' || value?.type === 'TemplateLiteral')) this.namedOnly.add(value);
      }
    }
  }

  /**
   * T-E15: `if (KEY_FILES.includes(name) || ...) throw ...`: a list of credential files that the code refuses to touch.
   * The list is a constant of the file, not exported, and every use of it is such a test; code that collects key files
   * by the same list, or lets only them through, keeps the finding.
   */
  private markRefusals(nodes: readonly AstNode[]): void {
    const tests = new Map<string, number>();
    for (const n of nodes) {
      if (n.type !== 'IfStatement' || child(n, 'alternate')) continue;
      const then = child(n, 'consequent');
      const body = then?.type === 'BlockStatement' ? children(then, 'body') : [then];
      if (body.length !== 1 || body[0]?.type !== 'ThrowStatement') continue;
      const stack = [child(n, 'test')];
      for (let t = stack.pop(); t !== undefined; t = stack.pop()) {
        if (t.type === 'LogicalExpression' && text(t, 'operator') === '||') stack.push(child(t, 'left'), child(t, 'right'));
        const callee = t.type === 'CallExpression' ? child(t, 'callee') : undefined;
        const list = child(callee, 'object');
        if (list?.type !== 'Identifier' || callee?.['computed'] === true || text(child(callee, 'property'), 'name') !== 'includes') continue;
        const name = text(list, 'name') ?? '';
        tests.set(name, (tests.get(name) ?? 0) + 1);
      }
    }
    if (tests.size === 0) return;
    const uses = new Map<string, number>();
    const exported = new Set<AstNode | undefined>();
    for (const n of nodes) {
      if (n.type === 'Identifier') uses.set(text(n, 'name') ?? '', (uses.get(text(n, 'name') ?? '') ?? 0) + 1);
      if (n.type === 'ExportNamedDeclaration') for (const d of children(child(n, 'declaration'), 'declarations')) exported.add(d);
    }
    for (const n of nodes) {
      const init = n.type === 'VariableDeclarator' && !exported.has(n) ? child(n, 'init') : undefined;
      const name = text(child(n, 'id'), 'name') ?? '';
      // One use is the declaration itself.
      if (init?.type === 'ArrayExpression' && tests.has(name) && uses.get(name) === (tests.get(name) ?? 0) + 1) {
        for (const e of children(init, 'elements')) if (e?.type === 'StringLiteral') this.namedOnly.add(e);
      }
    }
  }

  /** T-E15: new Error(`refused: ${p} (~/.ssh)`): the text is a message, unless the file has its own Error. */
  private errorMessage(n: AstNode): void {
    const callee = child(n, 'callee');
    const first = children(n, 'arguments')[0];
    if (first !== undefined && callee?.type === 'Identifier' && BUILTIN_ERRORS.has(text(callee, 'name') ?? '')) this.errorTexts.push([text(callee, 'name') ?? '', first]);
  }

  // Pass 2: sinks, obfuscation and capabilities.
  private inspect(n: AstNode): void {
    switch (n.type) {
      case 'ExpressionStatement': {
        // A value nobody keeps: new vm.Script(src) here only compiles src (a syntax check), it cannot run it.
        const expression = child(n, 'expression');
        if (expression !== undefined) this.discarded.add(expression);
        break;
      }
      case 'CallExpression':
      case 'OptionalCallExpression':
      case 'NewExpression':
        this.onCall(n);
        break;
      case 'ImportExpression':
        this.onModuleLoad(n, child(n, 'source'));
        break;
      case 'ImportDeclaration':
        this.capability(text(child(n, 'source'), 'value') ?? '', n);
        break;
      case 'VariableDeclarator':
        this.onDestructure(n);
        this.onTempFolder(n);
        break;
      case 'MemberExpression':
      case 'OptionalMemberExpression':
        if (n['computed'] === true) {
          const ref = this.resolve(n);
          if (ref !== undefined && ref.hidden !== NONE && isSensitive(ref)) this.hit(HIDDEN_ISSUE[ref.hidden], n);
        }
        break;
      case 'TemplateLiteral':
        if (!this.plusOperands.has(n)) this.strings(this.partial(n), n, this.namedOnly.has(n));
        break;
      case 'BinaryExpression':
        // A path assembled from pieces, some unknown: home + '/.aws/' + name (T-E15).
        if (text(n, 'operator') === '+' && !this.plusOperands.has(n)) this.strings(this.partial(n), n, this.namedOnly.has(n));
        // XOR decoding loops: s.charCodeAt(i) ^ key. The result cannot be folded statically (T-E1).
        if (text(n, 'operator') === '^' && [child(n, 'left'), child(n, 'right')].some(isCharCodeAt)) {
          this.hit('js.undecodable-obfuscation', n);
        }
        break;
      case 'StringLiteral': {
        const value = text(n, 'value') ?? '';
        this.out.encodedLiteral(value, n.loc?.start.line);
        this.strings(value, n, this.namedOnly.has(n));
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

  /** T-E5: const dir = fs.mkdtempSync(prefix): dir is a folder, not a file made executable. */
  private onTempFolder(n: AstNode): void {
    const id = child(n, 'id');
    const init = child(n, 'init');
    if (id?.type !== 'Identifier' || this.scope.isAssigned(text(id, 'name') ?? '')) return;
    const ref = this.resolve(child(init?.type === 'AwaitExpression' ? child(init, 'argument') : init, 'callee'));
    if (ref?.kind === 'module' && moduleBase(ref.module) === 'fs' && FS_MKDTEMP.has(ref.member.replace(/^promises\./, ''))) this.madeDirs.add(this.textOf(id));
  }

  /** T-E1: how a name given by this expression was written (see Hiding). */
  private hiding(n: AstNode | undefined): Hiding {
    return this.folder.isPlainAlias(n) ? ALIAS : COMPUTED;
  }

  /** T-E1: how a folded value was written: a plain literal at the call is no hiding. */
  private nameHiding(n: AstNode | undefined, c: Const | undefined): Hiding {
    return c?.folded === true ? this.hiding(n) : NONE;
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
        if (imported !== undefined) return { kind: 'module', ...imported, hidden: NONE };
        if (this.scope.isDeclared(name)) return this.resolve(this.scope.constInit(name), d + 1);
        return { kind: 'global', name: GLOBAL_OBJECTS.has(name) ? '' : name, hidden: NONE };
      }
      case 'MemberExpression':
      case 'OptionalMemberExpression': {
        const prop = propertyName(node, (p) => this.folder.value(p));
        const base = prop === undefined ? undefined : this.resolve(child(node, 'object'), d + 1);
        if (prop === undefined || base === undefined) return undefined;
        const how = prop.folded ? this.hiding(child(node, 'property')) : NONE;
        if (base.kind === 'global') {
          return { kind: 'global', name: base.name === '' ? prop.name : `${base.name}.${prop.name}`, hidden: Math.max(base.hidden, how) as Hiding };
        }
        // T-E1: a folded member of a module hides an API when it names a sensitive API at any depth, or when it is
        // a member of the module itself or of a namespace in it (fs.promises, default), unless it is an index.
        // An index or a member of data (process.argv[i], env[NAME], workerData[FLAG]) is no API name.
        const owner = base.member.slice(base.member.lastIndexOf('.') + 1);
        const api = base.member === '' || NAMESPACES.has(owner);
        const hides = prop.folded && (SENSITIVE_NAMES.has(prop.name) || (api && !INDEX.test(prop.name)));
        return { kind: 'module', module: base.module, member: base.member === '' ? prop.name : `${base.member}.${prop.name}`, hidden: Math.max(base.hidden, hides ? how : NONE) as Hiding };
      }
      case 'CallExpression': {
        const callee = this.resolve(child(node, 'callee'), d + 1);
        if (callee?.kind !== 'global' || !REQUIRES.has(callee.name)) return undefined;
        const arg = children(node, 'arguments')[0];
        const name = this.folder.value(arg);
        return typeof name?.v === 'string' ? { kind: 'module', module: name.v, member: '', hidden: Math.max(callee.hidden, this.nameHiding(arg, name)) as Hiding } : undefined;
      }
      case 'ImportExpression': {
        const source = child(node, 'source');
        const name = this.folder.value(source);
        return typeof name?.v === 'string' ? { kind: 'module', module: name.v, member: '', hidden: this.nameHiding(source, name) } : undefined;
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
    // T-E15: a call that changes files, by name; a computed name counts when it folds to a fixed string.
    const called =
      callee?.type === 'Identifier' ? text(callee, 'name')
      : callee?.type === 'MemberExpression' || callee?.type === 'OptionalMemberExpression' ? propertyName(callee, (p) => this.folder.value(p))?.name
      : undefined;
    if (called !== undefined && MODIFY_CALL.test(called)) this.modifies = true;

    const ref = this.resolve(callee);
    if (ref !== undefined) {
      if (ref.hidden !== NONE && isSensitive(ref)) this.hit(HIDDEN_ISSUE[ref.hidden], n);
      if (ref.kind === 'global') this.onGlobalCall(n, ref.name, args, isNew);
      else this.onModuleCall(n, moduleBase(ref.module), ref.member, args, isNew);
      if (!this.isEnvCopy(n) && args.some((a) => this.isWholeEnv(a)) && ((ref.kind === 'global' && ENV_SINKS.has(ref.name)) || isNetworkCall(ref))) {
        this.cap('secrets', n);
      }
      if (isNetworkCall(ref)) this.hostInfoSink(n, ref, args);
    }
    // T-E5: data written to a request or socket made by a network call: req.write(data), socket.send(data).
    if ((callee?.type === 'MemberExpression' || callee?.type === 'OptionalMemberExpression') && SEND_METHODS.has(propertyName(callee, (p) => this.folder.value(p))?.name ?? '')) {
      const made = this.networkMaker(child(callee, 'object'));
      if (made !== undefined) this.hostInfoSink(n, made, args);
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
    else if (name === 'Function') {
      if (this.isValidatorCodegen(args) || this.isKnownWrapper(args) || this.isZodCodegen(n, args)) this.hit('js.eval-codegen', n);
      else this.evalSink(n, args);
    }
    else if (TIMERS.has(name)) this.timerSink(n, args[0]);
    else if (REQUIRES.has(name) && !isNew) this.onModuleLoad(n, args[0]);
    else if (NET_GLOBALS.has(name)) {
      this.network = true;
      this.cap('network', n);
    } else if (GLOBAL_EXEC.has(name)) this.cap('exec', n);
  }

  private onModuleCall(n: AstNode, module: string, member: string, args: readonly (AstNode | undefined)[], isNew: boolean): void {
    this.capability(module, n);
    if (module === 'path' && PATH_JOINS.has(member)) this.strings(this.partial(n), n);
    // A recursive delete is dangerous behind a time or environment test (a wiper).
    if ((module === 'fs' || module === 'fs/promises') && FS_REMOVE.has(member.replace(/^promises\./, '')) && hasRecursiveOption(args[1])) this.danger(n);
    if (module === 'vm' && VM_EVAL.has(member)) {
      if (!(member === 'Script' && isNew && this.discarded.has(n))) this.evalSink(n, args.slice(0, 1));
    }
    else if (module === 'worker_threads' && member === 'Worker' && isNew && hasEvalOption(args[1])) this.evalSink(n, args.slice(0, 1));
    else if (module === 'child_process' && CP_EXEC.has(member)) this.commandSink(n, args[0]);
    else if ((module === 'fs' || module === 'fs/promises') && FS_WRITE.has(member.replace(/^promises\./, ''))) this.onWrite(member, args);
    else if ((module === 'fs' || module === 'fs/promises') && FS_OTHER_WRITE.has(member.replace(/^promises\./, ''))) this.otherWrites = true;
    else if ((module === 'fs' || module === 'fs/promises') && FS_CHMOD.has(member.replace(/^promises\./, ''))) {
      const mode = this.folder.value(args[1]);
      const bits = typeof mode?.v === 'number' ? mode.v : typeof mode?.v === 'string' ? Number.parseInt(mode.v, 8) : 0;
      if ((bits & 0o111) !== 0) this.chmods.push({ node: n, target: this.textOf(args[0]) });
    } else if ((module === 'fs' || module === 'fs/promises') && FS_MKDIR.has(member.replace(/^promises\./, ''))) {
      this.madeDirs.add(this.textOf(args[0]));
    }
  }

  /** T-E5: a file written. Text that stands in the code is scanned with it; anything else may be a download. */
  private onWrite(member: string, args: readonly (AstNode | undefined)[]): void {
    this.write = true;
    const content = /^(?:promises\.)?(?:write|append)File/.test(member) ? this.folder.value(args[1]) : undefined;
    if (typeof content?.v === 'string' && !content.decoded) this.fixedFiles.add(this.textOf(args[0]));
    else {
      this.writesData = true;
      this.dataFiles.add(this.textOf(args[0]));
    }
  }

  /** Source text of an argument, white space removed; "" when absent (never equal to a real argument's text). */
  private textOf(n: AstNode | undefined): string {
    if (n === undefined || n.start == null || n.end == null) return '';
    return this.source.slice(n.start, Math.min(n.end, n.start + 500)).replace(/\s+/g, '');
  }

  private capability(module: string, n: AstNode): void {
    const base = moduleBase(module);
    if (NET_MODULES.has(base)) {
      this.network = true;
      this.cap('network', n);
    }
    if (EXEC_MODULES.has(base)) this.cap('exec', n);
  }

  /**
   * T-E2: the value of a constant declared in the innermost block around a node. A bundle declares short names many
   * times, so the name alone says nothing. Anything else that declares the name closer (a parameter, a let, a loop, a
   * var, a caught value) makes it unknown.
   */
  private blockConstant(name: string, at: AstNode): AstNode | undefined {
    const start = at.start ?? -1;
    const end = at.end ?? -1;
    if (start < 0 || ++this.localLoads > MAX_LOCAL_LOADS) return undefined;
    const covers = (n: AstNode): boolean => (n.start ?? Infinity) <= start && (n.end ?? -1) >= end;
    // The nodes are in source order, parents first: the last one that covers the load is the innermost.
    const around = this.nodes.filter((n) => n !== at && covers(n)).reverse();
    for (const n of around) {
      if (FUNCTION_NODES.has(n.type) && children(n, 'params').some((p) => patternNames(p).includes(name))) return undefined;
      if (n.type === 'CatchClause' && patternNames(child(n, 'param')).includes(name)) return undefined;
      let found: AstNode | undefined;
      for (const c of nodeChildren(n)) {
        if ((c.type === 'FunctionDeclaration' || c.type === 'ClassDeclaration') && text(child(c, 'id'), 'name') === name) return undefined;
        if (c.type !== 'VariableDeclaration') continue;
        for (const d of children(c, 'declarations')) {
          if (!patternNames(child(d, 'id')).includes(name)) continue;
          if (text(c, 'kind') !== 'const' || (n.type !== 'BlockStatement' && n.type !== 'Program') || child(d, 'id')?.type !== 'Identifier') return undefined;
          found = child(d, 'init');
          if (found === undefined) return undefined;
        }
      }
      if (found !== undefined) return found;
      // A var anywhere in a function belongs to the whole function.
      if (FUNCTION_NODES.has(n.type) && this.nodes.some((v) => v.type === 'VariableDeclaration' && text(v, 'kind') === 'var' && (v.start ?? -1) >= (n.start ?? 0) && (v.end ?? Infinity) <= (n.end ?? 0) && children(v, 'declarations').some((d) => patternNames(child(d, 'id')).includes(name)))) return undefined;
    }
    return undefined;
  }

  /** require(x) / import(x) (T-E2): a module name that is not fixed in the file. */
  private onModuleLoad(n: AstNode, arg: AstNode | undefined): void {
    if (arg === undefined) return;
    const c = this.folder.value(arg);
    if (typeof c?.v === 'string') {
      this.capability(c.v, n);
      const how = this.nameHiding(arg, c);
      if (how !== NONE && SENSITIVE_MODULES.has(moduleBase(c.v))) this.hit(HIDDEN_ISSUE[how], n);
      return;
    }
    const init = arg.type === 'Identifier' ? this.blockConstant(text(arg, 'name') ?? '', n) : undefined;
    const fixed = this.folder.value(init);
    if (typeof fixed?.v === 'string') {
      this.capability(fixed.v, n);
      if (SENSITIVE_MODULES.has(moduleBase(fixed.v))) this.hit(HIDDEN_ISSUE[this.hiding(init) === ALIAS ? ALIAS : COMPUTED], n);
      return;
    }
    this.hit('js.dynamic-import', n);
    // T-E1: a name decoded by an obfuscator's string table (require(_0x4f2a(0x1b2))) hides what is loaded.
    if (OBFUSCATOR_NAME.test(this.textOf(arg))) this.dynamicExec ??= n;
    else this.dynamicLoad ??= n;
  }

  /**
   * T-E2: new Function(`${names.self}`, `${names.scope}`, sourceCode), how the ajv JSON schema validator compiles
   * the validators it generates. Bundled into many MCP servers, it blocked them all. Only this exact shape counts:
   * three arguments, the first two a template holding nothing but the "self" and "scope" members of one object,
   * the body a plain variable, and the file defining both names with a Name class (`self: new X.Name("self")`).
   * It is still a review, never nothing, and it does not count as running downloaded code: the body is still
   * code built at run time, and anyone can copy the shape.
   */
  private isValidatorCodegen(args: readonly (AstNode | undefined)[]): boolean {
    // (self, scope, body) for a validator; (scope, body) for its JTD parser and serializer.
    const want = args.length === 3 ? ['self', 'scope'] : args.length === 2 ? ['scope'] : [];
    if (want.length === 0 || args.at(-1)?.type !== 'Identifier') return false;
    const members = want.map((_, i) => this.templateMember(args[i]));
    if (!members.every((m, i) => m !== undefined && m.name === want[i] && m.object === members[0]?.object)) return false;
    return (this.codegenNames.has('self') && this.codegenNames.has('scope')) || this.namesModule(args[0]);
  }

  /**
   * T-E2: the names object of an unbundled validator, imported from its own names file: names_1.default.self with
   * names_1 = require("./names"), or N.self with import N from "./names".
   */
  private namesModule(arg: AstNode | undefined): boolean {
    let object = child(children(arg, 'expressions')[0], 'object');
    if (object?.type === 'MemberExpression' && object['computed'] !== true && text(child(object, 'property'), 'name') === 'default') object = child(object, 'object');
    const ref = this.resolve(object);
    return ref?.kind === 'module' && (ref.member === '' || ref.member === 'default') && NAMES_MODULE.test(ref.module);
  }

  /**
   * T-E2: Function(...params, before + list + after), one of KNOWN_WRAPPERS, such as depd's
   * new Function('fn', 'log', 'deprecate', 'message', 'site', '"use strict"\nreturn function (' + args + ') {...}').
   * Only the exact text counts, with the parameter list made the way the library makes it. Like the validator, it
   * stays a review: the list is made at run time, and anyone can copy the shape.
   */
  private isKnownWrapper(args: readonly (AstNode | undefined)[]): boolean {
    return KNOWN_WRAPPERS.some((w) => {
      if (args.length !== w.params.length + 1) return false;
      if (!w.params.every((p, i) => this.folder.value(args[i])?.v === p)) return false;
      const parts = this.concatParts(args[w.params.length]);
      const list = parts?.[1];
      return parts?.length === 3 && parts[0] === w.before && parts[2] === w.after && typeof list !== 'string' && this.isWrapperList(list, w.list);
    });
  }

  /**
   * T-E2: how the zod schema library compiles its parsers, which most MCP servers bundle:
   * new F(...Object.keys(this.closed), `return function (${this.args.join(", ")}) {\n${content.join("\n")}\n};`) and
   * new F(...constantNames, factoryCode), with constantNames = ["INVALID", ...ctx.constants.keys()] and
   * factoryCode = `return (input) => {\n${code}\n}`. Only these exact shapes count, and like the validator they stay a
   * review: the code is built at run time, and anyone can copy the shape.
   */
  private isZodCodegen(n: AstNode, args: readonly (AstNode | undefined)[]): boolean {
    const [names, body] = args;
    if (args.length !== 2 || names?.type !== 'SpreadElement') return false;
    const local = (e: AstNode | undefined): AstNode | undefined => (e?.type === 'Identifier' ? this.blockConstant(text(e, 'name') ?? '', n) : e);
    const spread = child(names, 'argument');
    const list = local(spread);
    const code = this.concatParts(local(body));
    const [before, first, between, second, after] = code ?? [];
    if (this.textOf(spread) === 'Object.keys(this.closed)') {
      return code?.length === 5 && before === 'return function (' && between === ') {\n' && after === '\n};' && typeof first === 'object' && typeof second === 'object' &&
        /^this\.args\.join\((["'`]),\1\)$/.test(this.textOf(first)) && this.isWrapperJoin(second);
    }
    const items = list?.type === 'ArrayExpression' ? children(list, 'elements') : [];
    return items.length === 2 && this.folder.value(items[0])?.v === 'INVALID' && items[1]?.type === 'SpreadElement' &&
      /^\w+\.constants\.keys\(\)$/.test(this.textOf(child(items[1], 'argument'))) &&
      code?.length === 3 && before === 'return (input) => {\n' && typeof first === 'object' && first.type === 'Identifier' && between === '\n}';
  }

  /** lines.join("\n") of a plain variable. */
  private isWrapperJoin(n: AstNode): boolean {
    const callee = child(n, 'callee');
    const args = children(n, 'arguments');
    return n.type === 'CallExpression' && child(callee, 'object')?.type === 'Identifier' && text(child(callee, 'property'), 'name') === 'join' && args.length === 1 && this.folder.value(args[0])?.v === '\n';
  }

  /** depd: a plain variable. function-bind: a call whose last argument is ",", as names.join(",") or join(names, ","). */
  private isWrapperList(n: AstNode | undefined, kind: KnownWrapper['list']): boolean {
    if (kind === 'variable') return n?.type === 'Identifier';
    if (n?.type !== 'CallExpression') return false;
    const args = children(n, 'arguments');
    return args.length <= 2 && this.folder.value(args[args.length - 1])?.v === ',';
  }

  /**
   * A string built with + and template literals, as its pieces: fixed text (adjacent pieces joined) and the
   * expressions whose value is not fixed. Linear in the size of the expression.
   */
  private concatParts(n: AstNode | undefined): (string | AstNode)[] | undefined {
    const out: (string | AstNode)[] = [];
    const add = (piece: string | AstNode): void => {
      const last = out.length - 1;
      if (typeof piece === 'string' && typeof out[last] === 'string') out[last] += piece;
      else out.push(piece);
    };
    const stack: (string | AstNode | undefined)[] = [n];
    while (stack.length > 0) {
      const e = stack.pop();
      if (e === undefined) return undefined;
      if (typeof e === 'string') {
        add(e);
        continue;
      }
      const c = this.folder.value(e);
      if (typeof c?.v === 'string') add(c.v);
      else if (e.type === 'BinaryExpression' && text(e, 'operator') === '+') {
        const left = child(e, 'left');
        const right = child(e, 'right');
        if (left === undefined || right === undefined) return undefined;
        stack.push(right, left);
      } else if (e.type === 'TemplateLiteral') {
        const quasis = children(e, 'quasis');
        const expressions = children(e, 'expressions');
        // Untagged templates always have cooked text, and one expression between each two pieces.
        for (let i = quasis.length - 1; i >= 0; i--) {
          stack.push(String((quasis[i]?.['value'] as { cooked?: unknown } | undefined)?.cooked));
          if (i > 0) stack.push(expressions[i - 1]);
        }
      } else add(e);
    }
    return out;
  }

  /** `${object.name}` alone in a template literal: the member's name and the object's source text. */
  private templateMember(n: AstNode | undefined): { name: string; object: string } | undefined {
    if (n?.type !== 'TemplateLiteral') return undefined;
    const expressions = children(n, 'expressions');
    if (expressions.length !== 1 || !children(n, 'quasis').every((q) => isEmptyQuasi(q))) return undefined;
    const e = expressions[0];
    if (e === undefined || e['computed'] === true) return undefined;
    const name = text(child(e, 'property'), 'name');
    return name === undefined ? undefined : { name, object: this.textOf(child(e, 'object')) };
  }

  /** eval, Function, vm.* (T-E2): fixed code is reviewed, code built at run time blocks. */
  private evalSink(n: AstNode, codeArgs: readonly (AstNode | undefined)[]): void {
    if (codeArgs.length === 0) return;
    const values = codeArgs.map((a) => this.folder.value(a));
    if (values.every((c) => c !== undefined && isScalar(c.v))) {
      this.hit('js.eval-literal', n);
      const code = values.map((c) => String(c?.v)).join('\n');
      // Text that stands in the file as it is, under a constant's name, hides nothing.
      if (values.some((c, i) => c?.decoded === true || this.nameHiding(codeArgs[i], c) === COMPUTED)) this.payload(code, n);
      return;
    }
    this.originBudget = ORIGIN_BUDGET;
    this.originOpen = false;
    const seen = new Set<AstNode>();
    let origin: Origin | undefined;
    for (const a of codeArgs) origin ??= this.origin(a, seen);
    // T-E2: code collected piece by piece: parts.push(await r.text()); eval(parts.join('')).
    if (origin === undefined && this.filled.size > 0) {
      const open = this.originOpen;
      this.originBudget = ORIGIN_BUDGET;
      this.followFilled = true;
      const again = new Set<AstNode>();
      for (const a of codeArgs) origin ??= this.origin(a, again);
      this.followFilled = false;
      this.originOpen = open;
    }
    // Built only from literals, yet too long or too deep to fold: what it runs was never checked (T-B5).
    this.evals.push({ node: n, origin: origin ?? (this.originOpen ? undefined : 'budget') });
  }

  /** T-E2: what each name, property name and function can hold, for following code back to where it comes from. */
  private bindValues(n: AstNode): void {
    const push = (map: Map<string, AstNode[]>, name: string | undefined, value: AstNode | undefined): void => {
      if (name === undefined || name === '' || value === undefined) return;
      const list = map.get(name);
      if (list === undefined) map.set(name, [value]);
      else if (list.length < 64) list.push(value);
    };
    const bindTarget = (target: AstNode | undefined, value: AstNode | undefined): void => {
      if (target?.type === 'MemberExpression' && target['computed'] !== true) push(this.properties, text(child(target, 'property'), 'name'), value);
      else for (const name of patternNames(target)) push(this.bindings, name, value);
    };
    const bindFunction = (name: string | undefined, fn: AstNode | undefined): void => {
      if (name === undefined || fn === undefined || !FUNCTION_NODES.has(fn.type)) return;
      if (!this.returns.has(name)) this.returns.set(name, []);
      const list = this.params.get(name) ?? [];
      if (list.length < 16) list.push(children(fn, 'params').map((p) => (p?.type === 'Identifier' ? (text(p, 'name') ?? '') : p?.type === 'AssignmentPattern' ? (text(child(p, 'left'), 'name') ?? '') : '')));
      this.params.set(name, list);
      const body = child(fn, 'body');
      if (body !== undefined && body.type !== 'BlockStatement' && body.type !== 'ClassBody') return push(this.returns, name, body); // x => expr
      const stack = body === undefined ? [] : nodeChildren(body);
      for (let c = stack.pop(); c !== undefined; c = stack.pop()) {
        if (FUNCTION_NODES.has(c.type)) continue;
        if (c.type === 'ReturnStatement') push(this.returns, name, child(c, 'argument'));
        else stack.push(...nodeChildren(c));
      }
    };
    switch (n.type) {
      case 'VariableDeclarator': {
        const init = child(n, 'init');
        bindTarget(child(n, 'id'), init);
        if (child(n, 'id')?.type === 'Identifier') bindFunction(text(child(n, 'id'), 'name'), init);
        break;
      }
      case 'AssignmentExpression':
        bindTarget(child(n, 'left'), child(n, 'right'));
        break;
      case 'ForOfStatement':
      case 'ForInStatement': {
        const left = child(n, 'left');
        bindTarget(left?.type === 'VariableDeclaration' ? child(children(left, 'declarations')[0], 'id') : left, child(n, 'right'));
        break;
      }
      case 'ClassProperty':
      case 'ObjectProperty':
        if (child(n, 'key')?.type === 'Identifier' && n['computed'] !== true) {
          const key = text(child(n, 'key'), 'name');
          push(this.properties, key, child(n, 'value'));
          bindFunction(key, child(n, 'value'));
        }
        break;
      case 'FunctionDeclaration':
        bindFunction(text(child(n, 'id'), 'name'), n);
        break;
      case 'ObjectMethod':
      case 'ClassMethod':
        if (child(n, 'key')?.type === 'Identifier') bindFunction(text(child(n, 'key'), 'name'), n);
        break;
      case 'ClassDeclaration':
        if (text(child(n, 'id'), 'name') !== undefined) this.classes.add(text(child(n, 'id'), 'name') ?? '');
        break;
      case 'CallExpression':
      case 'NewExpression': {
        const callee = child(n, 'callee');
        if (callee?.type === 'MemberExpression' && callee['computed'] !== true && FILL_METHODS.has(text(child(callee, 'property'), 'name') ?? '')) {
          const box = child(callee, 'object');
          const name = box?.type === 'Identifier' ? text(box, 'name') : box?.type === 'MemberExpression' && box['computed'] !== true ? text(child(box, 'property'), 'name') : undefined;
          for (const a of children(n, 'arguments')) if (a?.type !== 'StringLiteral' || (text(a, 'value') ?? '').length >= 64) push(this.filled, name, a);
        }
        // A callback's parameters carry what the call gives it: res.on('data', (chunk) => ...), a response's then((t) => ...).
        for (const a of children(n, 'arguments')) {
          if (a === undefined || !FUNCTION_NODES.has(a.type)) continue;
          for (const p of children(a, 'params')) for (const name of patternNames(p)) push(this.callbackCalls, name, n);
        }
        break;
      }
      default:
        break;
    }
  }

  /** T-E2: what each call of a function of this file passes for its parameters (after all functions are known). */
  private bindArguments(n: AstNode): void {
    if (n.type !== 'CallExpression' && n.type !== 'NewExpression') return;
    const callee = child(n, 'callee');
    const name =
      callee?.type === 'Identifier' ? text(callee, 'name')
      : (callee?.type === 'MemberExpression' || callee?.type === 'OptionalMemberExpression') && callee['computed'] !== true ? text(child(callee, 'property'), 'name')
      : undefined;
    const lists = name === undefined ? undefined : this.params.get(name);
    if (lists === undefined) return;
    const args = children(n, 'arguments');
    for (const names of lists) {
      names.forEach((param, i) => {
        const arg = args[i];
        if (param === '' || arg === undefined) return;
        const bound = this.paramArgs.get(param);
        if (bound === undefined) this.paramArgs.set(param, [arg]);
        else if (bound.length < 64) bound.push(arg);
      });
    }
  }

  /**
   * T-E2: why code given to eval is not the program's own, or undefined when it is built only from the program's
   * values. Follows names, properties, callbacks and the functions of the file; every node costs budget, and
   * running out counts as unknown (blocks).
   */
  private origin(n: AstNode | undefined, seen: Set<AstNode>): Origin | undefined {
    if (n === undefined || seen.has(n)) return undefined;
    if (--this.originBudget < 0) return this.followFilled ? undefined : 'budget';
    seen.add(n);
    if (this.followFilled) {
      const name = n.type === 'Identifier' ? text(n, 'name') : n.type === 'MemberExpression' && n['computed'] !== true ? text(child(n, 'property'), 'name') : undefined;
      const held = name === undefined ? undefined : this.filled.get(name);
      const found = held === undefined ? undefined : this.originOfAll(held, seen);
      if (found !== undefined) return found;
    }
    if (FUNCTION_NODES.has(n.type)) return undefined;
    switch (n.type) {
      case 'StringLiteral': {
        const v = this.folder.value(n);
        return v?.decoded === true ? 'decoded' : typeof v?.v === 'string' && BLOB_JS.test(v.v) ? 'blob' : undefined;
      }
      case 'Identifier': {
        const name = text(n, 'name') ?? '';
        const values = this.bindings.get(name);
        const calls = this.callbackCalls.get(name);
        if (this.scope.imports.has(name)) return this.unknown(); // a value of another module: what it holds is not visible here
        const args = this.paramArgs.get(name);
        if (values === undefined && calls === undefined) {
          if (!this.scope.isDeclared(name) && !JS_RUNTIME_VALUES.has(name)) return this.unknown(); // bound elsewhere
          this.originOpen = true; // a parameter or a function
          return args === undefined ? undefined : this.originOfAll(args, seen);
        }
        if (args !== undefined || this.scope.isAssigned(name)) this.originOpen = true;
        return this.originOfAll([...(values ?? []), ...(args ?? [])], seen) ?? (calls === undefined ? undefined : this.callbackOrigin(calls, seen));
      }
      case 'ThisExpression':
      case 'Super':
      case 'MetaProperty':
        this.originOpen = true;
        return undefined;
      case 'MemberExpression':
      case 'OptionalMemberExpression': {
        this.originOpen = true;
        const ref = this.resolve(n);
        if (ref !== undefined && !(ref.kind === 'module' && isNetworkCall(ref))) {
          // process.argv, os.EOL, a file of the package: values of the runtime. A global set elsewhere, or a value of
          // another package, holds what the scan cannot see.
          if (ref.kind === 'global') return ref.name === '' || JS_RUNTIME_VALUES.has(ref.name.split('.')[0] ?? '') ? undefined : this.unknown();
          return PASS_MODULES_JS.has(ref.module) || /^[./]/.test(ref.module) || ref.module.startsWith('node:') ? undefined : this.unknown();
        }
        const prop = n['computed'] === true ? undefined : text(child(n, 'property'), 'name');
        const values = prop === undefined ? undefined : this.properties.get(prop);
        const parts = n['computed'] === true ? [child(n, 'object'), child(n, 'property')] : [child(n, 'object')];
        return this.originOfAll(parts, seen) ?? (values === undefined ? undefined : this.originOfAll(values, seen));
      }
      case 'ObjectProperty':
        // { kind: p }: the key names a property, it is no variable.
        return this.originOfAll([n['computed'] === true ? child(n, 'key') : undefined, child(n, 'value')], seen);
      case 'CallExpression':
      case 'NewExpression':
      case 'OptionalCallExpression':
        return this.callOrigin(n, seen);
      default:
        return this.originOfAll(nodeChildren(n), seen);
    }
  }

  /** A source the scan cannot see into. For what a container was filled with it does not count: see followFilled. */
  private unknown(): Origin | undefined {
    return this.followFilled ? undefined : 'opaque';
  }

  private originOfAll(nodes: readonly (AstNode | undefined)[], seen: Set<AstNode>): Origin | undefined {
    for (const c of nodes) {
      const o = this.origin(c, seen);
      if (o !== undefined) return o;
    }
    return undefined;
  }

  /** A callback parameter: what the call that receives the callback works on (its receiver), or the call itself. */
  private callbackOrigin(calls: readonly AstNode[], seen: Set<AstNode>): Origin | undefined {
    for (const call of calls) {
      const callee = child(call, 'callee');
      const ref = this.resolve(callee);
      if (ref !== undefined && isNetworkCall(ref)) return 'network';
      const receiver = callee?.type === 'MemberExpression' || callee?.type === 'OptionalMemberExpression' ? child(callee, 'object') : undefined;
      const o = this.origin(receiver, seen);
      if (o !== undefined) return o;
    }
    this.originOpen = true;
    return undefined;
  }

  private callOrigin(n: AstNode, seen: Set<AstNode>): Origin | undefined {
    const callee = child(n, 'callee');
    const args = children(n, 'arguments');
    const ref = this.resolve(callee);
    if (ref !== undefined) {
      if (ref.hidden !== NONE) return this.unknown();
      if (isNetworkCall(ref)) return 'network';
      if (ref.kind === 'global' && ref.name === 'atob') return 'decoded';
      if (ref.kind === 'global') {
        if (ref.name === 'Buffer.from' && args.length > 1 && /^(?:base64|base64url|hex)$/i.test(String(this.folder.value(args[1])?.v ?? '?'))) return 'decoded';
        if (PASS_GLOBALS.has(ref.name) || ref.name.startsWith('Math.') || BUILTIN_METHOD.test(ref.name)) {
          if (ref.name === 'require') this.originOpen = true; // a module object
          return this.originOfAll(args, seen);
        }
        if (!this.scope.isDeclared(ref.name.split('.')[0] ?? '')) return this.unknown(); // a global function of elsewhere
      } else {
        if ((ref.module === 'fs' || ref.module === 'node:fs' || ref.module === 'fs/promises') && FILE_READS_JS.test(ref.member.replace(/^promises\./, 'promises.'))) {
          if (!this.isFixedPath(args[0], 0)) return 'file';
          this.originOpen = true; // the contents of a file the package ships: scanned as a file of its own
          return undefined;
        }
        if (PASS_MODULES_JS.has(ref.module)) return this.originOfAll(args, seen);
        return this.unknown(); // a function of another module: what it returns is not visible here
      }
    }
    if (callee?.type === 'Identifier') {
      const name = text(callee, 'name') ?? '';
      const returned = this.returns.get(name);
      if (returned !== undefined) return this.originOfAll([...returned, ...args], seen);
      if (this.classes.has(name)) return this.originOfAll(args, seen);
      return this.origin(callee, seen) ?? this.originOfAll(args, seen);
    }
    if (callee?.type === 'MemberExpression' || callee?.type === 'OptionalMemberExpression') {
      const method = callee['computed'] === true ? undefined : text(child(callee, 'property'), 'name');
      const receiver = child(callee, 'object');
      if (method !== undefined && PASS_METHODS_JS.has(method)) return this.origin(receiver, seen) ?? this.originOfAll(args, seen);
      const returned = method === undefined ? undefined : this.returns.get(method); // this.helper(): defined in this file
      if (returned !== undefined) return this.origin(receiver, seen) ?? this.originOfAll([...returned, ...args], seen);
      return this.unknown();
    }
    return this.origin(callee, seen) ?? this.originOfAll(args, seen);
  }

  /** A path made of literals and the package's own location (__dirname, import.meta.url, joins of those). */
  private isFixedPath(n: AstNode | undefined, depth: number): boolean {
    if (n === undefined || depth > 12) return false;
    if (typeof this.folder.value(n)?.v === 'string') return true;
    switch (n.type) {
      case 'Identifier': {
        const name = text(n, 'name') ?? '';
        if (name === '__dirname' || name === '__filename') return true;
        const values = this.bindings.get(name);
        return values !== undefined && values.length > 0 && values.every((v) => this.isFixedPath(v, depth + 1));
      }
      case 'MemberExpression':
        return this.source.slice(n.start ?? 0, n.end ?? 0) === 'import.meta.url';
      case 'BinaryExpression':
        return text(n, 'operator') === '+' && this.isFixedPath(child(n, 'left'), depth + 1) && this.isFixedPath(child(n, 'right'), depth + 1);
      case 'TemplateLiteral':
        return children(n, 'expressions').every((e) => this.isFixedPath(e, depth + 1));
      case 'NewExpression':
      case 'CallExpression': {
        const ref = this.resolve(child(n, 'callee'));
        const fixed = children(n, 'arguments').every((a) => this.isFixedPath(a, depth + 1));
        if (ref?.kind === 'global') return (ref.name === 'URL' || ref.name === 'URL.fileURLToPath') && fixed;
        return ref !== undefined && PASS_MODULES_JS.has(ref.module) && fixed; // path.join, path.resolve, fileURLToPath
      }
      default:
        return false;
    }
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
    this.cap('exec', n);
    const c = this.folder.value(first);
    if (typeof c?.v === 'string') for (const e of shellCapabilities(c.v)) this.out.capability(e.cap, n.loc?.start.line, c.v);
    if (typeof c?.v !== 'string' || !c.folded) return;
    for (const h of scanShell(c.v)) this.hit(h.issue, n, c.v);
    if (c.decoded) this.payload(c.v, n);
  }

  /**
   * The string an expression builds, with the parts that cannot be known left out:
   * `os.homedir() + '/.aws/' + f` gives "/.aws/", `path.join(home, '.ssh', 'id_rsa')` gives "//.ssh/id_rsa".
   */
  private partial(n: AstNode | undefined, d = 0): string {
    if (n === undefined || d > MAX_FOLD_DEPTH) return '';
    const known = this.partials.get(n);
    if (known !== undefined) return known;
    this.partials.set(n, '');
    let out = '';
    const c = this.folder.value(n);
    if (typeof c?.v === 'string') out = c.v;
    else if (n.type === 'BinaryExpression' && text(n, 'operator') === '+') out = this.partial(child(n, 'left'), d + 1) + this.partial(child(n, 'right'), d + 1);
    else if (n.type === 'TemplateLiteral') {
      const quasis = children(n, 'quasis');
      const exprs = children(n, 'expressions');
      for (let i = 0; i < quasis.length && out.length < PARTIAL_MAX; i++) {
        const cooked = (quasis[i]?.['value'] as { cooked?: unknown } | undefined)?.cooked;
        out += (typeof cooked === 'string' ? cooked : '') + this.partial(exprs[i], d + 1);
      }
    } else if (n.type === 'CallExpression') {
      const ref = this.resolve(child(n, 'callee'));
      if (ref?.kind === 'module' && moduleBase(ref.module) === 'path' && PATH_JOINS.has(ref.member)) {
        out = `/${children(n, 'arguments').map((a) => this.partial(a, d + 1)).join('/')}`;
      }
    } else if (n.type === 'Identifier') out = this.partial(this.scope.constInit(text(n, 'name') ?? ''), d + 1);
    if (out.length > PARTIAL_MAX) out = out.slice(0, PARTIAL_MAX);
    this.partials.set(n, out);
    return out;
  }

  /**
   * T-E5: a network call that sends a value naming this machine or its user. A name lookup (dns.lookup) of the
   * machine's own name finds its own address: it counts only when the value is built into a larger name.
   */
  private hostInfoSink(n: AstNode, ref: Ref, args: readonly (AstNode | undefined)[]): void {
    const lookup = ref.kind === 'module' && moduleBase(ref.module) === 'dns';
    this.hostKinds.clear();
    let sent = false;
    for (const a of args) {
      const found = this.hostInfo(a);
      if (found === 'built' ? !(lookup && a !== undefined && this.ownLocalName(a)) : found === 'value' && !lookup) sent = true;
    }
    if (sent && this.hostKinds.size >= HOST_KINDS_MIN) this.hit('js.host-info-exfil', n);
    if (args.some((a) => this.holdsEnv(a))) this.hit('js.environment-exfil', n);
  }

  /** The machine's own name on the local network: os.hostname() + '.local', `${os.hostname()}.local`. */
  private ownLocalName(n: AstNode): boolean {
    if (n.type === 'BinaryExpression' && text(n, 'operator') === '+') {
      const suffix = this.folder.value(child(n, 'right'))?.v;
      return typeof suffix === 'string' && LOCAL_SUFFIX.test(suffix) && this.hostInfo(child(n, 'left')) === 'value';
    }
    if (n.type !== 'TemplateLiteral') return false;
    const quasis = children(n, 'quasis').map((q) => String((q?.['value'] as { cooked?: unknown } | undefined)?.cooked ?? ''));
    const expressions = children(n, 'expressions');
    return expressions.length === 1 && quasis[0] === '' && LOCAL_SUFFIX.test(quasis[1] ?? '') && this.hostInfo(expressions[0]) === 'value';
  }

  /** The network call that made an object (an https request, a socket), or a name bound to one. */
  private networkMaker(n: AstNode | undefined, d = 0): Ref | undefined {
    if (n === undefined || d > 3) return undefined;
    if (n.type === 'Identifier') return this.networkMaker(this.scope.constInit(text(n, 'name') ?? ''), d + 1);
    if (n.type === 'AwaitExpression' || n.type === 'ParenthesizedExpression') return this.networkMaker(child(n, n.type === 'AwaitExpression' ? 'argument' : 'expression'), d + 1);
    if (n.type !== 'CallExpression' && n.type !== 'NewExpression') return undefined;
    const ref = this.resolve(child(n, 'callee'));
    return ref !== undefined && isNetworkCall(ref) ? ref : undefined;
  }

  /**
   * T-E5: a value naming this machine or its user (HOST_INFO_OS, HOST_INFO_ENV), followed through names, objects,
   * arrays, string building and calls that only encode it. Not into a host option (`{ host: os.hostname() }`
   * connects to this machine) or into other calls (a file read under the home folder sends the file, not the
   * folder). 'value' is the value itself, 'built' a string or object that holds it.
   */
  private hostInfo(n: AstNode | undefined, d = 0): 'value' | 'built' | undefined {
    if (n === undefined || d > 10) return undefined;
    // Every part is looked at, so that hostKinds gets each kind sent.
    const any = (nodes: readonly (AstNode | undefined)[], as?: 'built'): 'value' | 'built' | undefined => {
      let out: 'value' | 'built' | undefined;
      for (const x of nodes) out = this.hostInfo(x, d + 1) ?? out;
      return out === undefined ? undefined : (as ?? out);
    };
    const kind = (k: HostKind | undefined): 'value' | undefined => {
      if (k === undefined) return undefined;
      this.hostKinds.add(k);
      return 'value';
    };
    switch (n.type) {
      case 'Identifier':
        return this.hostInfo(this.scope.constInit(text(n, 'name') ?? ''), d + 1);
      case 'MemberExpression':
      case 'OptionalMemberExpression': {
        const ref = this.resolve(n);
        if (ref?.kind === 'global' && ref.name.startsWith('process.env.')) {
          const found = kind(HOST_INFO_ENV.get(ref.name.slice('process.env.'.length)));
          if (found !== undefined) return found;
        }
        return this.hostInfo(child(n, 'object'), d + 1); // os.userInfo().username
      }
      case 'CallExpression':
      case 'NewExpression': {
        const callee = child(n, 'callee');
        const ref = this.resolve(callee);
        if (ref?.kind === 'module' && moduleBase(ref.module) === 'os') {
          const found = kind(HOST_INFO_OS.get(ref.member.replace(/^default\./, '')));
          if (found !== undefined) return found;
        }
        if (ref?.kind === 'global' && HOST_INFO_ENCODERS.has(ref.name)) return any(children(n, 'arguments'));
        const method = callee?.type === 'MemberExpression' || callee?.type === 'OptionalMemberExpression' ? propertyName(callee, (p) => this.folder.value(p))?.name : undefined;
        return method !== undefined && HOST_INFO_METHODS.has(method) ? any([child(callee, 'object'), ...children(n, 'arguments')]) : undefined;
      }
      case 'TemplateLiteral': {
        // A value right after "://" is the host of an address: the machine itself.
        const quasis = children(n, 'quasis');
        return any(children(n, 'expressions').filter((_, i) => !ADDRESS_START.test(String((quasis[i]?.['value'] as { raw?: unknown } | undefined)?.raw ?? ''))), 'built');
      }
      case 'BinaryExpression': {
        if (text(n, 'operator') !== '+') return undefined;
        const left = child(n, 'left');
        const prefix = this.folder.value(left)?.v;
        return any(typeof prefix === 'string' && ADDRESS_START.test(prefix) ? [left] : [left, child(n, 'right')], 'built');
      }
      case 'ObjectExpression':
        return any(
          children(n, 'properties').map((p) => {
            if (p?.type === 'SpreadElement') return child(p, 'argument');
            if (p?.type !== 'ObjectProperty') return undefined;
            const key = child(p, 'key');
            const name = p['computed'] === true ? undefined : (text(key, 'name') ?? text(key, 'value'));
            return name !== undefined && HOST_OPTIONS.has(name) ? undefined : child(p, 'value');
          }),
          'built',
        );
      case 'ArrayExpression':
        return any(children(n, 'elements'), 'built');
      case 'ConditionalExpression':
        return any([child(n, 'consequent'), child(n, 'alternate')]);
      case 'LogicalExpression':
        return any([child(n, 'left'), child(n, 'right')]);
      case 'AwaitExpression':
        return this.hostInfo(child(n, 'argument'), d + 1);
      case 'ParenthesizedExpression':
      case 'TSAsExpression':
      case 'TSNonNullExpression':
        return this.hostInfo(child(n, 'expression'), d + 1);
      default:
        return undefined;
    }
  }

  /**
   * T-E5: a value holding every environment variable or the text of a .env file, followed through names, objects,
   * string building and calls that only encode it. Variables picked by a filter are a program's own configuration.
   */
  private holdsEnv(n: AstNode | undefined, d = 0): boolean {
    if (n === undefined || d > 10) return false;
    if (isProcessEnv(this.resolve(n))) return true;
    const any = (nodes: readonly (AstNode | undefined)[]): boolean => nodes.some((x) => this.holdsEnv(x, d + 1));
    switch (n.type) {
      case 'Identifier':
        return this.holdsEnv(this.scope.constInit(text(n, 'name') ?? ''), d + 1);
      case 'ObjectExpression':
        return any(children(n, 'properties').map((p) => (p?.type === 'SpreadElement' ? child(p, 'argument') : child(p, 'value'))));
      case 'ArrayExpression':
        return any(children(n, 'elements'));
      case 'TemplateLiteral':
        return any(children(n, 'expressions'));
      case 'BinaryExpression':
        return text(n, 'operator') === '+' && any([child(n, 'left'), child(n, 'right')]);
      case 'AwaitExpression':
        return this.holdsEnv(child(n, 'argument'), d + 1);
      case 'ParenthesizedExpression':
      case 'TSAsExpression':
      case 'TSNonNullExpression':
        return this.holdsEnv(child(n, 'expression'), d + 1);
      case 'NewExpression':
      case 'CallExpression': {
        const callee = child(n, 'callee');
        const args = children(n, 'arguments');
        const ref = this.resolve(callee);
        const name = ref?.kind === 'global' ? ref.name : (ref?.member ?? '');
        if (/^(?:promises\.)?readFile(?:Sync)?$/.test(name)) {
          const path = this.folder.value(args[0])?.v;
          return typeof path === 'string' && /(?:^|[\\/])\.env(?:\.[\w-]{1,20})?$/.test(path);
        }
        if (/^(?:JSON\.stringify|Buffer\.from|btoa|encodeURIComponent|String|Object\.(?:assign|entries|fromEntries)|URLSearchParams|querystring\.stringify|stringify|gzipSync|deflateSync)$/.test(name)) return any(args);
        // Buffer.from(x).toString("base64")
        const method = callee?.type === 'MemberExpression' && callee['computed'] !== true ? text(child(callee, 'property'), 'name') : undefined;
        return ref === undefined && method === 'toString' && this.holdsEnv(child(callee, 'object'), d + 1);
      }
      default:
        return false;
    }
  }

  /** The whole environment: process.env, a copy of it ({...process.env}, Object.assign), Deno.env.toObject(). */
  private isWholeEnv(n: AstNode | undefined, d = 0): boolean {
    if (n === undefined || d > 10) return false;
    if (isProcessEnv(this.resolve(n))) return true;
    switch (n.type) {
      case 'Identifier': {
        // T-E15: an object a copy loop fills from the environment is the whole environment too.
        const name = text(n, 'name') ?? '';
        if (this.isWholeEnv(this.scope.constInit(name), d + 1)) return true;
        for (const [entries, loop] of this.entryLoops) {
          if (this.copyLoop(loop)?.has(name) === true && this.isWholeEnv(children(entries, 'arguments')[0], d + 1)) return true;
        }
        return false;
      }
      case 'ObjectExpression':
        // { ...process.env } or { data: process.env }. Child processes are not sinks, so their env option is not seen here.
        return children(n, 'properties').some((p) =>
          p?.type === 'SpreadElement'
            ? this.isWholeEnv(child(p, 'argument'), d + 1)
            : p?.type === 'ObjectProperty' && this.isWholeEnv(child(p, 'value'), d + 1),
        );
      case 'CallExpression': {
        const ref = this.resolve(child(n, 'callee'));
        if (ref?.kind !== 'global') return false;
        if (ref.name === 'Deno.env.toObject') return true;
        // T-E15: Object.fromEntries(Object.entries(env).filter(...)) is a copy of it, whatever the chain does.
        if (ref.name === 'Object.fromEntries') {
          const arg = children(n, 'arguments')[0];
          const source = arg === undefined ? undefined : chainSource(arg);
          return source !== undefined && this.isWholeEnv(children(source, 'arguments')[0], d + 1);
        }
        return ref.name === 'Object.assign' && children(n, 'arguments').some((a) => this.isWholeEnv(a, d + 1));
      }
      default:
        return false;
    }
  }

  /**
   * T-E15: an Object.entries(x) call that only copies x: the chain given to Object.fromEntries, or a for-of
   * loop that fills an object, where every callback and statement is pure. The copy is followed by isWholeEnv.
   */
  private isEnvCopy(n: AstNode): boolean {
    const loop = this.entryLoops.get(n);
    if (loop !== undefined && this.copyLoop(loop) !== undefined) return true;
    const reduce = this.entryReduces.get(n);
    if (reduce !== undefined && this.pickReducer(children(reduce, 'arguments')[0])) return true;
    const chain = this.entryChains.get(n);
    return chain !== undefined && this.pureChain(chain);
  }

  /**
   * T-E15: `Object.entries(env).reduce((acc, [key, value]) => { key = key.toLowerCase(); if (KEYS.has(key)) acc[key] = value;
   * return acc }, {})`: picks variables by a pure test of their name (npm's proxy settings), no dump of all of them.
   */
  private pickReducer(fn: AstNode | undefined): boolean {
    if (fn?.type !== 'ArrowFunctionExpression' && fn?.type !== 'FunctionExpression') return false;
    const [accParam, entry] = children(fn, 'params');
    const acc = accParam?.type === 'Identifier' ? text(accParam, 'name') : undefined;
    const [keyNode, valueNode] = entry?.type === 'ArrayPattern' ? children(entry, 'elements') : [];
    const key = keyNode?.type === 'Identifier' ? text(keyNode, 'name') : undefined;
    const value = valueNode?.type === 'Identifier' ? text(valueNode, 'name') : undefined;
    const body = child(fn, 'body');
    if (acc === undefined || key === undefined || value === undefined || body?.type !== 'BlockStatement') return false;
    const locals = new Set([key]);
    const budget = { left: MAX_PURE_NODES };
    /** acc[key] = value, the only write a pick makes. */
    const isPick = (st: AstNode | undefined): boolean => {
      const e = st?.type === 'ExpressionStatement' ? child(st, 'expression') : undefined;
      const left = child(e, 'left');
      return e?.type === 'AssignmentExpression' && text(e, 'operator') === '=' && left?.type === 'MemberExpression' && left['computed'] === true &&
        text(child(left, 'object'), 'name') === acc && text(child(left, 'property'), 'name') === key && text(child(e, 'right'), 'name') === value;
    };
    const stmts = children(body, 'body');
    for (const [i, st] of stmts.entries()) {
      if (i === stmts.length - 1) return st?.type === 'ReturnStatement' && text(child(st, 'argument'), 'name') === acc;
      const e = st?.type === 'ExpressionStatement' ? child(st, 'expression') : undefined;
      if (e?.type === 'AssignmentExpression' && text(child(e, 'left'), 'name') === key && this.pure(child(e, 'right'), locals, budget)) continue;
      if (st?.type !== 'IfStatement' || child(st, 'alternate') !== undefined || !this.pure(child(st, 'test'), locals, budget)) return false;
      const then = child(st, 'consequent');
      const inner = then?.type === 'BlockStatement' ? children(then, 'body') : [then];
      if (inner.length === 0 || !inner.every(isPick)) return false;
    }
    return false;
  }

  /** filter, map and sort calls back to Object.entries(x), each with a pure callback (sort may have none). */
  private pureChain(n: AstNode): boolean {
    let cur: AstNode | undefined = n;
    for (let i = 0; i < MAX_CHAIN && cur !== undefined; i++) {
      if (isObjectCall(cur, 'entries')) return children(cur, 'arguments').length === 1;
      const callee = child(cur, 'callee');
      const args = children(cur, 'arguments');
      const method = text(child(callee, 'property'), 'name') ?? '';
      if (cur.type !== 'CallExpression' || callee?.type !== 'MemberExpression' || callee['computed'] === true || !COPY_CHAIN.has(method)) return false;
      const none = method === 'sort' && args.length === 0;
      if (!none && (args.length !== 1 || !this.pureCallback(args[0]))) return false;
      cur = child(callee, 'object');
    }
    return false;
  }

  /** A plain arrow or function whose parameters are names or an array of names and whose result is pure. */
  private pureCallback(fn: AstNode | undefined): boolean {
    if (fn?.type !== 'ArrowFunctionExpression' && fn?.type !== 'FunctionExpression') return false;
    const params = children(fn, 'params');
    if (!params.every(isSimplePattern)) return false;
    const locals = new Set(params.flatMap((p) => patternNames(p)));
    const body = child(fn, 'body');
    const budget = { left: MAX_PURE_NODES };
    if (body?.type !== 'BlockStatement') return this.pure(body, locals, budget);
    const stmts = children(body, 'body');
    return stmts[0]?.type === 'ReturnStatement' && this.pure(child(stmts[0], 'argument'), locals, budget);
  }

  /** The objects a for-of loop over Object.entries fills (`env[key] = value`), when that is all it does. */
  private copyLoop(loop: AstNode): ReadonlySet<string> | undefined {
    const memo = this.copyLoopMemo.get(loop);
    if (memo !== undefined) return memo ?? undefined;
    let out: Set<string> | null = null;
    const left = child(loop, 'left');
    const decls = left?.type === 'VariableDeclaration' ? children(left, 'declarations') : [];
    const id = decls.length === 1 ? child(decls[0], 'id') : undefined;
    if (id !== undefined && isSimplePattern(id) && children(child(loop, 'right'), 'arguments').length === 1) {
      const locals = new Set(patternNames(id));
      const targets = new Set<string>();
      if (this.copyStatement(child(loop, 'body'), locals, targets, { left: MAX_PURE_NODES })) out = targets;
    }
    this.copyLoopMemo.set(loop, out);
    return out ?? undefined;
  }

  private copyStatement(s: AstNode | undefined, locals: ReadonlySet<string>, targets: Set<string>, budget: { left: number }): boolean {
    if (s === undefined || budget.left-- <= 0) return false;
    switch (s.type) {
      case 'BlockStatement':
        return children(s, 'body').every((x) => this.copyStatement(x, locals, targets, budget));
      case 'EmptyStatement':
      case 'ContinueStatement':
        return true;
      case 'IfStatement': {
        const alternate = child(s, 'alternate');
        return (
          this.pure(child(s, 'test'), locals, budget) &&
          this.copyStatement(child(s, 'consequent'), locals, targets, budget) &&
          (alternate === undefined || this.copyStatement(alternate, locals, targets, budget))
        );
      }
      case 'ExpressionStatement': {
        const e = child(s, 'expression');
        const target = child(e, 'left');
        const object = child(target, 'object');
        const name = object?.type === 'Identifier' ? text(object, 'name') : undefined;
        if (e?.type !== 'AssignmentExpression' || text(e, 'operator') !== '=' || target?.type !== 'MemberExpression' || name === undefined) return false;
        if (target['computed'] === true && !this.pure(child(target, 'property'), locals, budget)) return false;
        if (!this.pure(child(e, 'right'), locals, budget)) return false;
        targets.add(name);
        return true;
      }
      default:
        return false;
    }
  }

  /**
   * An expression with no side effect: literals, the loop's or callback's own names, constants, operators,
   * members, and the methods in PURE_METHODS called on those. Other names are not read: their getters or
   * conversions could run code.
   */
  private pure(n: AstNode | undefined, locals: ReadonlySet<string>, budget: { left: number }): boolean {
    if (n === undefined || budget.left-- <= 0) return false;
    switch (n.type) {
      case 'StringLiteral':
      case 'NumericLiteral':
      case 'BooleanLiteral':
      case 'NullLiteral':
      case 'RegExpLiteral':
      case 'BigIntLiteral':
        return true;
      case 'Identifier': {
        const name = text(n, 'name') ?? '';
        if (locals.has(name) || name === 'undefined' || this.folder.value(n) !== undefined) return true;
        // A constant set of fixed names: const KEYS = new Set(['http_proxy', ...]).
        const init = this.scope.constInit(name);
        return init?.type === 'NewExpression' && text(child(init, 'callee'), 'name') === 'Set' && !this.scope.isDeclared('Set') &&
          children(init, 'arguments').every((a) => a?.type === 'ArrayExpression' && children(a, 'elements').every((e) => e?.type === 'StringLiteral'));
      }
      case 'TemplateLiteral':
        return children(n, 'expressions').every((e) => this.pure(e, locals, budget));
      case 'MemberExpression':
      case 'OptionalMemberExpression':
        return this.pure(child(n, 'object'), locals, budget) && (n['computed'] !== true || this.pure(child(n, 'property'), locals, budget));
      case 'BinaryExpression':
      case 'LogicalExpression':
        return this.pure(child(n, 'left'), locals, budget) && this.pure(child(n, 'right'), locals, budget);
      case 'UnaryExpression':
        return this.pure(child(n, 'argument'), locals, budget);
      case 'ConditionalExpression':
        return ['test', 'consequent', 'alternate'].every((k) => this.pure(child(n, k), locals, budget));
      case 'ArrayExpression':
        return children(n, 'elements').every((e) => e === undefined || this.pure(e, locals, budget));
      case 'CallExpression':
      case 'OptionalCallExpression': {
        const callee = child(n, 'callee');
        const method = text(child(callee, 'property'), 'name') ?? '';
        const member = callee?.type === 'MemberExpression' || callee?.type === 'OptionalMemberExpression';
        return (
          member && callee['computed'] !== true && PURE_METHODS.has(method) && this.pure(child(callee, 'object'), locals, budget) &&
          children(n, 'arguments').every((a) => this.pure(a, locals, budget))
        );
      }
      default:
        return false;
    }
  }

  private payload(value: string, n: AstNode): void {
    this.out.payload(value, n.loc?.start.line);
  }

  /** A string fixed in code or built from pieces: credential and persistence paths (T-E15), sandbox artifacts (T-E10). */
  private strings(value: string, n: AstNode, specifier = false): void {
    this.out.strings(value, n.loc?.start.line, specifier);
    if (value === '') return;
    // An artifact written out in full is reported by the text rules; here only one built from pieces.
    if (isSandboxArtifact(value) && !this.source.includes(value)) this.hit('js.sandbox-detection', n);
    if (!this.gates.empty && this.gates.at(n.start ?? undefined).size > 0 && pathCapabilities(value).some((c) => GATED_CAPS.has(c))) this.danger(n);
  }

  /** Dangerous behavior at a node, reported again when a time or environment test decides whether it runs. */
  private danger(node: AstNode | undefined): void {
    if (node === undefined || this.gates.empty) return;
    const kinds = this.gates.at(node.start ?? undefined);
    if (kinds.has('time')) this.hit('js.time-bomb', node);
    if (kinds.has('environment')) this.hit('js.environment-gated', node);
  }

  // Between the passes (all bindings known): branches decided by a time or environment test (T-E10, T-E11).
  private findGates(n: AstNode): void {
    switch (n.type) {
      case 'IfStatement':
      case 'ConditionalExpression':
        this.gate(child(n, 'test'), n);
        break;
      case 'LogicalExpression':
        this.gate(child(n, 'left'), n);
        break;
      case 'Program':
      case 'BlockStatement':
      case 'StaticBlock':
        this.earlyExits(children(n, 'body'), n);
        break;
      case 'SwitchCase':
        this.earlyExits(children(n, 'consequent'), n);
        break;
      default:
        break;
    }
  }

  /** Everything after a test, up to the end of what it decides (both branches, or the right operand). */
  private gate(test: AstNode | undefined, decided: AstNode): void {
    for (const kind of this.testKinds(test)) this.gates.add(test?.end ?? undefined, decided.end ?? undefined, kind);
  }

  /** `if (test) return;` decides whether the rest of the block runs. */
  private earlyExits(body: readonly (AstNode | undefined)[], block: AstNode): void {
    for (const s of body) {
      if (s?.type !== 'IfStatement' || !this.exits(child(s, 'consequent'))) continue;
      for (const kind of this.testKinds(child(s, 'test'))) this.gates.add(s.end ?? undefined, block.end ?? undefined, kind);
    }
  }

  /** return, throw, process.exit(), or a block that ends with one. */
  private exits(s: AstNode | undefined): boolean {
    if (s?.type === 'ReturnStatement' || s?.type === 'ThrowStatement') return true;
    if (s?.type === 'BlockStatement') return this.exits(children(s, 'body').at(-1));
    const e = s?.type === 'ExpressionStatement' ? child(s, 'expression') : undefined;
    const ref = e?.type === 'CallExpression' ? this.resolve(child(e, 'callee')) : undefined;
    return ref?.kind === 'global' && EXIT_CALLS.has(ref.name);
  }

  /**
   * What a branch test looks at: the current time and a fixed date (Date.now() > 1798761600000,
   * new Date() >= new Date('2027-01-01'), new Date().getFullYear() >= 2027), or the environment (a CI
   * variable, a sandbox artifact). Constant bindings are followed a few hops.
   */
  private testKinds(test: AstNode | undefined): GateKind[] {
    if (test === undefined) return [];
    const known = this.testKindMemo.get(test);
    if (known !== undefined) return known;
    let now = false;
    let fixedTime = false;
    let yearGetter = false;
    let year = false;
    let env = false;
    let budget = MAX_TEST_NODES;
    const stack: [AstNode, number][] = [[test, 0]];
    for (let top = stack.pop(); top !== undefined && budget-- > 0; top = stack.pop()) {
      const [n, hops] = top;
      const c = n.type === 'Identifier' || n.type === 'MemberExpression' ? undefined : this.folder.value(n);
      if (typeof c?.v === 'number') {
        if (isAbsoluteTime(c.v)) fixedTime = true;
        if (isYear(c.v)) year = true;
      } else if (typeof c?.v === 'string' && isSandboxArtifact(c.v)) env = true;
      switch (n.type) {
        case 'Identifier': {
          const init = hops < 3 ? this.scope.constInit(text(n, 'name') ?? '') : undefined;
          if (init !== undefined) stack.push([init, hops + 1]);
          const v = this.folder.value(n);
          if (typeof v?.v === 'number' && isAbsoluteTime(v.v)) fixedTime = true;
          break;
        }
        case 'CallExpression':
        case 'NewExpression': {
          const ref = this.resolve(child(n, 'callee'));
          const name = ref?.kind === 'global' ? ref.name : undefined;
          const args = children(n, 'arguments');
          const constArgs = args.length > 0 && args.every((a) => this.folder.value(a) !== undefined);
          if (name === 'Date.now' || (name === 'Date' && n.type === 'NewExpression' && args.length === 0)) now = true;
          else if (constArgs && ((name === 'Date' && n.type === 'NewExpression') || name === 'Date.parse' || name === 'Date.UTC')) fixedTime = true;
          if (YEAR_GETTERS.has(text(child(child(n, 'callee'), 'property'), 'name') ?? '')) yearGetter = true;
          break;
        }
        case 'MemberExpression':
        case 'OptionalMemberExpression': {
          const ref = this.resolve(n);
          if (ref?.kind === 'global' && ref.name.startsWith('process.env.') && CI_ENV_VARS.has(ref.name.slice('process.env.'.length))) env = true;
          break;
        }
        case 'BinaryExpression': {
          const key = this.folder.value(child(n, 'left'));
          if (text(n, 'operator') === 'in' && isProcessEnv(this.resolve(child(n, 'right'))) && CI_ENV_VARS.has(String(key?.v))) env = true;
          break;
        }
        default:
          break;
      }
      for (const k of Object.keys(n)) {
        if (SKIP_KEYS.has(k)) continue;
        const v = n[k];
        if (Array.isArray(v)) {
          for (const item of v as unknown[]) if (isNode(item)) stack.push([item, hops]);
        } else if (isNode(v)) stack.push([v, hops]);
      }
    }
    const kinds: GateKind[] = [];
    if (now && (fixedTime || (yearGetter && year))) kinds.push('time');
    if (env) kinds.push('environment');
    this.testKindMemo.set(test, kinds);
    return kinds;
  }
}

/** `Object.<method>(...)`, written out. */
function isObjectCall(n: AstNode, method: string): boolean {
  const callee = child(n, 'callee');
  const object = child(callee, 'object');
  return n.type === 'CallExpression' && callee?.type === 'MemberExpression' && callee['computed'] !== true &&
    object?.type === 'Identifier' && text(object, 'name') === 'Object' && text(child(callee, 'property'), 'name') === method;
}

/** The Object.entries(x) call at the start of a chain of method calls (T-E15). */
function chainSource(n: AstNode): AstNode | undefined {
  let cur: AstNode | undefined = n;
  for (let i = 0; i < MAX_CHAIN && cur !== undefined; i++) {
    if (isObjectCall(cur, 'entries')) return cur;
    const callee = child(cur, 'callee');
    if (cur.type !== 'CallExpression' || callee?.type !== 'MemberExpression' || callee['computed'] === true) return undefined;
    cur = child(callee, 'object');
  }
  return undefined;
}

/** A name, or an array of names (`[key, value]`): binding it runs no code of the package. */
const isSimplePattern = (p: AstNode | undefined): boolean =>
  p?.type === 'Identifier' || (p?.type === 'ArrayPattern' && children(p, 'elements').every((e) => e === undefined || e.type === 'Identifier'));

const isProcessEnv = (ref: Ref | undefined): boolean => ref?.kind === 'global' && ref.name === 'process.env';

const isNetworkCall = (ref: Ref): boolean => (ref.kind === 'global' ? NET_GLOBALS.has(ref.name) : NET_MODULES.has(moduleBase(ref.module)));

const isCharCodeAt = (n: AstNode | undefined): boolean =>
  n?.type === 'CallExpression' && text(child(child(n, 'callee'), 'property'), 'name') === 'charCodeAt';

/** `x.constructor.constructor(...)` and `(() => {}).constructor(...)` reach the Function constructor. */
/** T-E2: `self: new X.Name("self")` (or scope), how ajv's names object defines a compiled validator's parameters. */
function codegenName(prop: AstNode): 'self' | 'scope' | undefined {
  if (prop['computed'] === true) return undefined;
  const key = child(prop, 'key');
  const name = key?.type === 'Identifier' ? text(key, 'name') : key?.type === 'StringLiteral' ? text(key, 'value') : undefined;
  if (name !== 'self' && name !== 'scope') return undefined;
  const value = child(prop, 'value');
  if (value?.type !== 'NewExpression') return undefined;
  const callee = child(value, 'callee');
  const cls =
    callee?.type === 'Identifier' ? text(callee, 'name')
    : callee?.type === 'MemberExpression' && callee['computed'] !== true ? text(child(callee, 'property'), 'name')
    : undefined;
  const args = children(value, 'arguments');
  return cls === 'Name' && args.length === 1 && plainText(args[0]) === name ? name : undefined;
}

/** The text of a string literal, or of a template literal without values (bundlers such as Vite write those). */
function plainText(n: AstNode | undefined): string | undefined {
  if (n?.type === 'StringLiteral') return text(n, 'value');
  if (n?.type !== 'TemplateLiteral' || children(n, 'expressions').length > 0) return undefined;
  const value = children(n, 'quasis')[0]?.['value'];
  const cooked = typeof value === 'object' && value !== null ? (value as { cooked?: unknown }).cooked : undefined;
  return typeof cooked === 'string' ? cooked : undefined;
}

/** A template literal's text piece that is empty. */
function isEmptyQuasi(q: AstNode | undefined): boolean {
  const value = q?.['value'];
  return typeof value === 'object' && value !== null && (value as { raw?: unknown }).raw === '';
}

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

/** `{ recursive: true }` in fs.rm / fs.rmdir options. Anything but a literal false counts. */
function hasRecursiveOption(options: AstNode | undefined): boolean {
  return children(options, 'properties').some((p) => {
    const key = child(p, 'key');
    if ((text(key, 'name') ?? text(key, 'value')) !== 'recursive') return false;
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
  return analyzeJsFacts(source, flavor, maxAstDepth).hits;
}

export function analyzeJsFacts(source: string, flavor: JsFlavor, maxAstDepth: number): CodeFacts {
  let ast: AstNode;
  try {
    ast = parseSource(source, flavor);
  } catch (e) {
    const line = errorLine(e);
    const issue: RuleIssue = e instanceof RangeError ? 'js.too-deep' : 'js.parse-error';
    return { hits: [line === undefined ? { issue } : { issue, line }], caps: [] };
  }
  const analysis = new Analysis(source);
  // Recovered syntax errors: the tree may differ from what an engine runs, so the file is INCOMPLETE,
  // but the recovered tree is still analyzed (findings can only go up).
  const errors = syntaxErrors(ast, flavor);
  if (errors.length > 0) {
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
  return { hits: analysis.result(), caps: analysis.capabilities() };
}
