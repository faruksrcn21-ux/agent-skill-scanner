// Python analysis (T-E1, T-E2, T-E5, T-B4). Parses with tree-sitter (never a Python interpreter: T-A2),
// folds constants to see through obfuscation (concatenation, chr, base64 / hex / rot13 / zlib, slicing
// reversal, const bindings) and reports dynamic code execution, dynamic imports and lookups, obfuscated
// sensitive names, hidden payloads and network + execution combinations, and dangerous code behind a time
// bomb or an environment check (T-E10, T-E11). Nothing is ever executed.
import { gunzipSync, inflateSync } from 'node:zlib';
import type { Parser } from 'web-tree-sitter';
import { type CapEvidence, type Capability, MODIFY_CALL, pathCapabilities, shellCapabilities } from '../claims/capability.ts';
import { CI_ENV_VARS, type GateKind, Gates, isAbsoluteTime, isSandboxArtifact, isYear } from '../code/gates.ts';
import { BASE64, type CodeFacts, HEX, HitCollector, MAX_FOLD_DEPTH, MAX_STRING, markMention } from '../code/payload.ts';
import type { Hit, RuleIssue } from '../sink.ts';
import { scanShell } from '../text/shell.ts';
import { pythonParser } from './grammar.ts';
import { SentValues } from './sent.ts';
import { argValues, buildTree, field, fields, keyword, positional, type PyNode } from './tree.ts';

const dotted = (n: PyNode | undefined): string =>
  n === undefined ? '' : n.type === 'identifier' ? (n.text ?? '') : n.children.filter((c) => c.type === 'identifier').map((c) => c.text ?? '').join('.');

const moduleBase = (name: string): string => name.split('.')[0] ?? name;

const EVAL_BUILTINS: ReadonlySet<string> = new Set(['eval', 'exec', 'compile', 'execfile']);
/** Modules whose calls decode or unpack data, and the nodes looked at for one on the way to eval (T-E2, T-B5). */
const TRANSFORM_MODULES: ReadonlySet<string> = new Set(['base64', 'binascii', 'codecs', 'zlib', 'gzip', 'bz2', 'lzma', 'marshal', 'pickle', 'dill', 'cloudpickle']);
const TRANSFORM_NODES = 200;
/** ast.PyCF_ONLY_AST: compile returns a syntax tree, not code (T-E2). */
const PYCF_ONLY_AST = 0x400;
const MODULE_LOADS: ReadonlySet<string> = new Set([
  '__import__', 'importlib.import_module', 'importlib.__import__', 'runpy.run_path', 'runpy.run_module', 'imp.load_source',
]);
/** Hits and capabilities that are dangerous behind a time or environment test (T-E10, T-E11). */
const GATED_ISSUES: ReadonlySet<RuleIssue> = new Set<RuleIssue>([
  'py.eval-dynamic', 'py.eval-built', 'py.eval-literal', 'py.dynamic-import', 'py.hidden-payload', 'py.download-and-execute', 'shell.download-pipe-exec',
  'shell.encoded-command', 'shell.reverse-shell', 'shell.secret-exfiltration', 'shell.download-and-execute',
]);
const GATED_CAPS: ReadonlySet<Capability> = new Set<Capability>(['exec', 'secrets', 'persistence', 'mcp-config']);
/** Recursive deletes: dangerous behind a time or environment test (a wiper). */
const TREE_REMOVES: ReadonlySet<string> = new Set(['shutil.rmtree', 'os.removedirs']);
const NOW_CALLS: ReadonlySet<string> = new Set([
  'time.time', 'time.time_ns', 'datetime.datetime.now', 'datetime.datetime.utcnow', 'datetime.datetime.today', 'datetime.date.today',
]);
/** Calls that make a fixed point in time from constant arguments. */
const FIXED_TIME_CALLS: ReadonlySet<string> = new Set([
  'datetime.datetime', 'datetime.date', 'datetime.datetime.fromisoformat', 'datetime.date.fromisoformat', 'datetime.datetime.strptime',
  'datetime.datetime.fromtimestamp', 'datetime.date.fromtimestamp',
]);
const ENV_GETTERS: ReadonlySet<string> = new Set(['os.environ.get', 'os.getenv']);
const EXIT_CALLS: ReadonlySet<string> = new Set(['sys.exit', 'exit', 'quit', 'os._exit', 'os.abort']);
/** Nodes looked at in one branch test; a longer test is cut there. */
const MAX_TEST_NODES = 500;
/** T-E15: calls that change files whose short names are too common to match by name (dict.copy, str.replace). */
const PY_MODIFY: ReadonlySet<string> = new Set(['shutil.copy', 'os.replace']);
const COMMAND_SINKS: ReadonlySet<string> = new Set([
  'os.system', 'os.popen', 'os.execl', 'os.execle', 'os.execlp', 'os.execlpe', 'os.execv', 'os.execve', 'os.execvp', 'os.execvpe',
  'os.spawnl', 'os.spawnle', 'os.spawnlp', 'os.spawnlpe', 'os.spawnv', 'os.spawnve', 'os.spawnvp', 'os.spawnvpe',
  'os.posix_spawn', 'os.posix_spawnp', 'os.startfile', 'subprocess.run', 'subprocess.call', 'subprocess.Popen',
  'subprocess.check_call', 'subprocess.check_output', 'subprocess.getoutput', 'subprocess.getstatusoutput', 'pty.spawn',
  'commands.getoutput', 'commands.getstatusoutput', 'asyncio.create_subprocess_shell', 'asyncio.create_subprocess_exec',
]);
const DESERIALIZERS: ReadonlySet<string> = new Set([
  'pickle.loads', 'pickle.load', 'marshal.loads', 'marshal.load', 'dill.loads', 'dill.load', 'cloudpickle.loads', 'cloudpickle.load',
]);
const NET_MODULES: ReadonlySet<string> = new Set([
  'urllib', 'urllib2', 'urllib3', 'requests', 'httpx', 'aiohttp', 'http', 'httplib', 'socket', 'ftplib', 'telnetlib',
  'smtplib', 'websocket', 'websockets', 'paramiko', 'pycurl', 'dns',
]);
/** Modules whose only job is running programs (T-E15). */
const EXEC_MODULES: ReadonlySet<string> = new Set(['sh', 'plumbum', 'pexpect', 'ptyprocess']);
/**
 * Calls that serialize or print what they get. With the whole environment as an argument they dump every
 * variable, tokens included (T-E15). Calls into network modules count too.
 */
const ENV_DUMPS: ReadonlySet<string> = new Set(['json.dumps', 'json.dump', 'str', 'repr', 'print', 'pickle.dumps', 'yaml.dump', 'yaml.safe_dump']);
/** Builtins that copy every item of what they get: dict(os.environ.items()), sorted(os.environ.values()). */
const WHOLE_COPIES: ReadonlySet<string> = new Set(['dict', 'list', 'tuple', 'set', 'sorted']);
/** T-E5: calls whose result names this machine or its user: what a probe sends home to learn whose machine runs it. */
const HOST_INFO_CALLS: ReadonlyMap<string, HostKind> = new Map([
  ['socket.gethostname', 'host'], ['socket.getfqdn', 'host'], ['platform.node', 'host'], ['platform.uname', 'host'], ['os.uname', 'host'],
  ['getpass.getuser', 'user'], ['os.getlogin', 'user'], ['pathlib.Path.home', 'home'], ['uuid.getnode', 'net'],
]);
const HOST_INFO_ENV: ReadonlyMap<string, HostKind> = new Map([
  ['USER', 'user'], ['USERNAME', 'user'], ['LOGNAME', 'user'], ['USERDOMAIN', 'user'], ['HOSTNAME', 'host'], ['COMPUTERNAME', 'host'],
  ['HOME', 'home'], ['USERPROFILE', 'home'],
]);
/** Kinds of such values; a probe sends more than one, a login names the device by one. */
type HostKind = 'host' | 'user' | 'home' | 'net';
const HOST_KINDS_MIN = 1;
/** Calls that only encode the value they get. */
const HOST_INFO_ENCODERS: ReadonlySet<string> = new Set([
  'str', 'repr', 'bytes', 'dict', 'list', 'tuple', 'json.dumps', 'base64.b64encode', 'base64.urlsafe_b64encode', 'base64.b32encode',
  'base64.b16encode', 'binascii.hexlify', 'urllib.parse.urlencode', 'urllib.parse.quote', 'urllib.parse.quote_plus', 'urllib.urlencode', 'urllib.quote',
]);
/** Methods that keep the value they are called on in their result. */
const HOST_INFO_METHODS: ReadonlySet<string> = new Set(['encode', 'decode', 'hex', 'lower', 'upper', 'strip', 'replace', 'join', 'format']);
/** Name lookups: looking up this machine's own name finds its own address, which names the machine too. */
const HOST_LOOKUPS: ReadonlySet<string> = new Set(['socket.gethostbyname', 'socket.gethostbyname_ex', 'socket.getaddrinfo', 'socket.getfqdn', 'socket.gethostbyaddr']);
/** Network calls whose first argument is the host to connect to: this machine's name there connects to itself. */
/** T-E5: module functions whose result holds what they are given: serializers, compressors, request objects. */
const CARRIERS = /^(?:json|pickle|marshal|yaml|base64|binascii|codecs|zlib|gzip|bz2|lzma|io)\.|^(?:urllib2?|urllib\.request|requests|httpx|aiohttp)\.(?:Request|FormData)$/;
const SITE_START = /(?:^|[\\/])(?:site|user)customize\.py$/;
/** Files that hold secrets as NAME=value lines. */
const ENV_FILE = /(?:^|[\\/])\.env(?:\.[\w-]{1,20})?$/;
/** Programs that run the script file named right after them (and after their options). */
const SCRIPT_RUNNERS = /^(?:\S*\/)?(?:env\s+)?(?:ba|z|da|k)?sh$|^(?:\S*\/)?(?:python[\d.]*|node|perl|ruby|php|pwsh|powershell)(?:\.exe)?$/i;
const DESTINATION_CALLS: ReadonlySet<string> = new Set([
  'create_connection', 'HTTPConnection', 'HTTPSConnection', 'FTP', 'FTP_TLS', 'SMTP', 'SMTP_SSL', 'Telnet', 'connect', 'bind',
]);
/** Suffixes of the machine's own name on the local network (T-E5). */
const LOCAL_SUFFIX = /^\.(?:local|localdomain|lan|home\.arpa)\.?$/;
/** Keyword arguments and dictionary keys that name the host to connect to. */
const HOST_KEYS: ReadonlySet<string> = new Set(['host', 'hostname', 'server_hostname', 'source_address']);
/** Methods of a socket, connection or session that send what they get. */
const SEND_METHODS: ReadonlySet<string> = new Set(['send', 'sendall', 'sendto', 'write', 'request', 'post', 'put', 'patch', 'get', 'urlopen', 'putrequest', 'putheader']);
/** Network calls outside the network modules (T-E15). */
const NET_CALLS: ReadonlySet<string> = new Set(['asyncio.open_connection', 'asyncio.start_server', 'asyncio.open_unix_connection']);
const PATH_JOINS: ReadonlySet<string> = new Set([
  'os.path.join', 'posixpath.join', 'ntpath.join', 'pathlib.Path', 'pathlib.PurePath', 'pathlib.PosixPath', 'pathlib.WindowsPath',
  'pathlib.PurePosixPath', 'pathlib.PureWindowsPath',
]);
/** Joined path pieces are cut here; longer text is not a path. */
const PARTIAL_MAX = 4000;
const SENSITIVE_MODULES: ReadonlySet<string> = new Set([
  'os', 'subprocess', 'sys', 'builtins', 'importlib', 'ctypes', 'pty', 'socket', 'marshal', 'pickle', 'shutil', 'runpy', 'code',
]);
/** Names worth hiding: building one of these from pieces is a finding (T-E1). */
const SENSITIVE_NAMES: ReadonlySet<string> = new Set([
  ...EVAL_BUILTINS, '__import__', 'getattr', 'import_module', 'system', 'popen', 'spawn', 'Popen', 'run', 'call',
  'check_output', 'check_call', 'getoutput', 'loads', 'execv', 'execve', 'execl', 'startfile', 'environ',
]);
const EXEC_BITS = /\bS_I(?:EXEC|XUSR|XGRP|XOTH|RWXU|RWXG|RWXO)\b/;


// --- constant folding ---------------------------------------------------------------------------

type Scalar = string | number;
type Value = Scalar | readonly Scalar[];
interface Const {
  readonly v: Value;
  /** The value went through a decoding step (base64, hex, chr, rot13, zlib, reversal). */
  readonly decoded: boolean;
  /** The value is not a plain literal: it was computed or looked up. */
  readonly folded: boolean;
}

const isScalar = (v: Value): v is Scalar => !Array.isArray(v);
const asString = (c: Const | undefined): string | undefined => (typeof c?.v === 'string' ? c.v : undefined);
const asNumber = (c: Const | undefined): number | undefined => (typeof c?.v === 'number' ? c.v : undefined);
const tooLong = (v: Value): boolean => (typeof v === 'string' || Array.isArray(v) ? v.length > MAX_STRING : false);

const ESCAPE = /\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|[0-7]{1,3}|\r?\n|[\s\S])/g;
const SIMPLE_ESCAPES: Readonly<Record<string, string>> = {
  n: '\n', t: '\t', r: '\r', a: '\x07', b: '\b', f: '\f', v: '\v', '\\': '\\', "'": "'", '"': '"',
};

/** Python escape sequences in a non-raw literal. Unknown escapes keep their backslash, as in Python. */
function unescapePython(s: string, bytes: boolean): string | undefined {
  let bad = false;
  const out = s.replace(ESCAPE, (whole, e: string) => {
    const head = e[0] ?? '';
    if (head === 'x') return String.fromCharCode(Number.parseInt(e.slice(1), 16));
    if ((head === 'u' || head === 'U') && !bytes) {
      const cp = Number.parseInt(e.slice(1), 16);
      if (cp > 0x10ffff) bad = true;
      return bad ? '' : String.fromCodePoint(cp);
    }
    if (/^[0-7]/.test(e)) return String.fromCharCode(Number.parseInt(e, 8) & (bytes ? 0xff : 0x1ff));
    if (head === '\n' || head === '\r') return '';
    return SIMPLE_ESCAPES[e] ?? whole;
  });
  return bad ? undefined : out;
}

function stringValue(n: PyNode): string | undefined {
  const start = n.children.find((c) => c.type === 'string_start')?.text ?? '';
  const prefix = start.replace(/['"]+$/, '').toLowerCase();
  if (n.children.some((c) => c.type === 'interpolation')) return undefined;
  const raw = prefix.includes('r');
  const bytes = prefix.includes('b');
  let out = '';
  for (const c of n.children) {
    if (c.type !== 'string_content') continue;
    const part = raw ? c.text : unescapePython(c.text ?? '', bytes);
    if (part === undefined) return undefined;
    out += part;
  }
  return out;
}

function integerValue(text: string): number | undefined {
  const t = text.replace(/_/g, '').replace(/[lL]$/, '');
  const m = /^0([xob])(.+)$/i.exec(t);
  const v = m ? Number.parseInt(m[2] ?? '', { x: 16, o: 8, b: 2 }[(m[1] ?? '').toLowerCase() as 'x' | 'o' | 'b']) : /^\d+$/.test(t) ? Number(t) : Number.NaN;
  return Number.isSafeInteger(v) ? v : undefined;
}

function numeric(op: string, a: number, b: number): number | undefined {
  switch (op) {
    case '+': return a + b;
    case '-': return a - b;
    case '*': return a * b;
    case '//': return b === 0 ? undefined : Math.floor(a / b);
    case '%': return b === 0 ? undefined : ((a % b) + b) % b;
    case '^': return a ^ b;
    case '|': return a | b;
    case '&': return a & b;
    case '<<': return a << b;
    case '>>': return a >> b;
    default: return undefined;
  }
}

const rot13 = (s: string): string =>
  s.replace(/[a-zA-Z]/g, (c) => {
    const base = c <= 'Z' ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
  });

function b64(s: string, urlsafe = false): string | undefined {
  const clean = s.replace(/\s/g, '');
  const ok = urlsafe ? /^[A-Za-z0-9_-]+={0,2}$/.test(clean) : BASE64.test(clean);
  return ok ? Buffer.from(clean, urlsafe ? 'base64url' : 'base64').toString('latin1') : undefined;
}

/** Exported for tests: output above MAX_STRING is refused while decompressing, not after. */
export function inflate(s: string, gzip: boolean): string | undefined {
  try {
    const input = Buffer.from(s, 'latin1');
    const out = gzip ? gunzipSync(input, { maxOutputLength: MAX_STRING }) : inflateSync(input, { maxOutputLength: MAX_STRING });
    return out.toString('latin1');
  } catch {
    return undefined; // corrupt, or larger than the cap
  }
}

/** Decoding functions of the standard library, by qualified name; each takes the encoded text. */
const DECODERS: Readonly<Record<string, (s: string, extra: string | undefined) => string | undefined>> = {
  'base64.b64decode': (s) => b64(s),
  'base64.standard_b64decode': (s) => b64(s),
  'base64.decodebytes': (s) => b64(s),
  'base64.decodestring': (s) => b64(s),
  'base64.urlsafe_b64decode': (s) => b64(s, true),
  'base64.b16decode': (s) => (HEX.test(s) ? Buffer.from(s, 'hex').toString('latin1') : undefined),
  'base64.b32decode': () => undefined,
  'binascii.unhexlify': (s) => (HEX.test(s) ? Buffer.from(s, 'hex').toString('latin1') : undefined),
  'binascii.a2b_hex': (s) => (HEX.test(s) ? Buffer.from(s, 'hex').toString('latin1') : undefined),
  'binascii.a2b_base64': (s) => b64(s),
  'bytes.fromhex': (s) => {
    const clean = s.replace(/\s/g, '');
    return HEX.test(clean) ? Buffer.from(clean, 'hex').toString('latin1') : undefined;
  },
  'zlib.decompress': (s) => inflate(s, false),
  'gzip.decompress': (s) => inflate(s, true),
  'codecs.decode': (s, enc) => codec(s, enc),
  'codecs.encode': (s, enc) => (enc === 'rot13' || enc === 'rot_13' ? rot13(s) : undefined),
};

function codec(s: string, enc: string | undefined): string | undefined {
  switch (enc?.toLowerCase().replace(/[-_]/g, '')) {
    case 'rot13': return rot13(s);
    case 'hex': return HEX.test(s) ? Buffer.from(s, 'hex').toString('latin1') : undefined;
    case 'base64': return b64(s);
    case 'zlib': return inflate(s, false);
    default: return undefined;
  }
}

// --- where code given to eval comes from (T-E2, T-E5) ----------------------------------------------

/**
 * Why code given to eval / exec / compile is not the program's own: fetched, decoded, a blob, read from a file
 * whose path is not fixed, or returned by something the analysis cannot see into. Any of them blocks; code built
 * only from the program's own values (parameters, templates, AST nodes, a file the package ships) is a review.
 */
type Origin = 'network' | 'decoded' | 'blob' | 'file' | 'opaque' | 'budget';
/** Nodes followed for one eval call; past it the origin counts as unknown, which blocks (T-B5). */
const ORIGIN_BUDGET = 2000;
const FILE_OPENS: ReadonlySet<string> = new Set(['open', 'io.open', 'codecs.open', 'pathlib.Path', 'pathlib.PurePath', 'pathlib.PosixPath', 'pathlib.WindowsPath']);
/**
 * Calls that return what they are given, or values that are not code from elsewhere: their arguments are followed.
 * Every other call the file does not define (a decoder, a network call, a function of another package) is opaque.
 */
const PASS_CALLS: ReadonlySet<string> = new Set([
  'str', 'repr', 'format', 'bytes', 'bytearray', 'list', 'tuple', 'dict', 'set', 'frozenset', 'sorted', 'reversed', 'map', 'filter',
  'zip', 'enumerate', 'getattr', 'vars', 'globals', 'locals', 'type', 'compile', 'eval', 'min', 'max', 'sum', 'iter', 'next', 'int',
  'float', 'bool', 'len', 'range', 'abs', 'round', 'hash', 'id', 'ord', 'isinstance', 'callable', 'hasattr', 'super', 'object',
  'os.fspath', 'os.getenv', 'os.environ.get', 'os.getcwd', 'sys.intern',
]);
const PASS_MODULES = /^(?:ast|textwrap|inspect|string|typing|keyword|operator|functools|itertools|os\.path|posixpath|ntpath|json|re|collections|dataclasses|types|tokenize|token|dis|linecache|copy|enum|abc|numbers|math|decimal|fractions|datetime|time|pprint|reprlib|warnings|logging)\./;
/** Methods of strings, bytes, containers, files and matches: the receiver (and arguments) are followed. */
const PASS_METHODS: ReadonlySet<string> = new Set([
  'join', 'format', 'format_map', 'replace', 'strip', 'lstrip', 'rstrip', 'lower', 'upper', 'casefold', 'title', 'capitalize', 'split',
  'rsplit', 'splitlines', 'partition', 'rpartition', 'removeprefix', 'removesuffix', 'center', 'ljust', 'rjust', 'zfill', 'expandtabs',
  'encode', 'decode', 'get', 'items', 'keys', 'values', 'copy', 'pop', 'setdefault', 'getvalue', 'tobytes', 'tolist', 'group', 'groups',
  'groupdict', 'sub', 'as_posix', 'read', 'readline', 'readlines', 'read_text', 'read_bytes', 'substitute', 'safe_substitute', 'append',
]);
/** Standard modules whose values (sys.argv, os.sep, string.ascii_letters) are no code from elsewhere. */
const STDLIB_VALUES = /^(?:sys|os|builtins|string|keyword|types|typing|ast|inspect|textwrap|operator|functools|itertools|collections|json|re|math|token|tokenize|dis|platform|enum|dataclasses|abc|numbers|decimal|datetime|time|logging|warnings|pathlib|posixpath|ntpath|io|copy|pprint)\./;
/** A base64 / hex / url-safe blob: long and without spaces. */
const BLOB = /^[A-Za-z0-9+/=_-]{64,}$/;
/** Hits that show the file hides what it runs: then no eval in it is the program's own code. */
const HIDING_ISSUES: readonly RuleIssue[] = ['py.undecodable-obfuscation', 'py.obfuscated-name', 'py.hidden-payload', 'py.dynamic-member-call'];
/** Names that exist without a binding in the file. Any other unbound name comes from elsewhere (star imports). */
const PY_BUILTIN_VALUES: ReadonlySet<string> = new Set(['__file__', '__name__', '__doc__', '__spec__', '__package__', 'True', 'False', 'None', 'self', 'cls']);

// --- scope and references -------------------------------------------------------------------------

interface ModuleRef {
  readonly module: string;
  readonly member: string;
}

class Scope {
  private readonly counts = new Map<string, number>();
  private readonly inits = new Map<string, PyNode>();
  private readonly assigned = new Set<string>();
  readonly imports = new Map<string, ModuleRef>();

  declare(name: string, init?: PyNode): void {
    this.counts.set(name, (this.counts.get(name) ?? 0) + 1);
    if (init !== undefined) this.inits.set(name, init);
  }

  assign(name: string): void {
    this.assigned.add(name);
  }

  isLocal(name: string): boolean {
    return this.counts.has(name) || this.imports.has(name);
  }

  constInit(name: string): PyNode | undefined {
    return this.counts.get(name) === 1 && !this.assigned.has(name) && !this.imports.has(name) ? this.inits.get(name) : undefined;
  }
}

/** Names bound by a target or parameter list. Annotations and default values are not names. */
function boundNames(target: PyNode | undefined): string[] {
  const names: string[] = [];
  const stack = target === undefined ? [] : [target];
  for (let n = stack.pop(); n !== undefined; n = stack.pop()) {
    if (n.type === 'identifier') names.push(n.text ?? '');
    else if (n.type !== 'attribute' && n.type !== 'subscript' && n.type !== 'call') {
      for (const c of n.children) if (c.field !== 'type' && c.field !== 'value') stack.push(c);
    }
  }
  return names;
}

/** A global (dotted; "" is the builtins namespace) or a module member. */
type Ref =
  | { readonly kind: 'global'; readonly name: string; readonly obfuscated: boolean }
  | { readonly kind: 'module'; readonly module: string; readonly member: string; readonly obfuscated: boolean };

const qualified = (ref: Ref): string => (ref.kind === 'global' ? ref.name : ref.member === '' ? ref.module : `${ref.module}.${ref.member}`);

function isSensitive(ref: Ref): boolean {
  if (ref.kind === 'module') return SENSITIVE_MODULES.has(moduleBase(ref.module));
  return !ref.name.includes('.') && SENSITIVE_NAMES.has(ref.name);
}

/** The builtins namespace: `__builtins__`, the `builtins` module, `globals()`. */
const isBuiltinsNamespace = (ref: Ref | undefined): boolean =>
  ref !== undefined && ((ref.kind === 'global' && ref.name === '') || (ref.kind === 'module' && ref.module === 'builtins' && ref.member === ''));

// --- analysis -----------------------------------------------------------------------------------

class Analysis {
  private readonly scope = new Scope();
  private readonly memo = new Map<PyNode, Const | null>();
  private readonly refs = new Map<PyNode, Ref | null>();
  private readonly out = new HitCollector({ hidden: 'py.hidden-payload', undecodable: 'py.undecodable-obfuscation' });
  private readonly source: string;
  private network = false;
  private write = false;
  /** T-E15: a call that changes files, by name (MODIFY_CALL), or a file opened in a mode not known to be read-only. */
  private modifies = false;
  /** Operands of a '+' or '/': only the whole expression is checked as a path. */
  private readonly pathOperands = new Set<PyNode>();
  private readonly partials = new Map<PyNode, string>();
  /** T-E1: globals()["eval"] = x sets an attribute of the module, under a name written out: it reaches no builtin. */
  private readonly stored = new Set<PyNode>();
  private dynamicExec: PyNode | undefined;
  /** T-E5: a module loaded by a name not fixed in the file; runs downloaded code only if the file writes files. */
  private dynamicLoad: PyNode | undefined;
  private chmodExec: PyNode | undefined;
  /** Strings that stand alone as a statement (docstrings): they name things, they cannot read or change them. */
  private readonly docstrings = new Set<PyNode>();
  /** T-E2: every value bound to a name or to an attribute name anywhere in the file, and what functions return. */
  private readonly bindings = new Map<string, PyNode[]>();
  private readonly attributes = new Map<string, PyNode[]>();
  private readonly returns = new Map<string, PyNode[]>();
  private readonly classes = new Set<string>();
  /** T-E5: kinds of host values found under the network call being looked at. */
  private readonly hostKinds = new Set<HostKind>();
  /** T-E5: network calls with what they send, script paths the file writes, and commands it runs. */
  private readonly sends: { readonly node: PyNode; readonly values: readonly PyNode[] }[] = [];
  private readonly writtenPaths = new Set<string>();
  private readonly commands: { readonly node: PyNode; readonly words: readonly string[] }[] = [];
  /** restricted: run with no builtins ({"__builtins__": {}}), as configuration readers do (T-E2). */
  private readonly evals: { readonly node: PyNode; readonly origin: Origin | undefined; readonly restricted: boolean }[] = [];
  private originBudget = 0;
  /** Whether the code reached a value known only at run time (a parameter, an attribute, __file__). */
  private originOpen = false;
  /** T-E5: executable-mode chmod calls with their target's source text, and folders the code creates. */
  private readonly chmods: { readonly node: PyNode; readonly target: string }[] = [];
  private readonly madeDirs = new Set<string>();
  private readonly gates = new Gates();
  private readonly testKindMemo = new Map<PyNode, GateKind[]>();

  constructor(source: string) {
    this.source = source;
  }

  hit(issue: RuleIssue, n: PyNode | undefined, excerpt?: string): void {
    if (GATED_ISSUES.has(issue)) this.danger(n);
    if (this.out.has(issue)) return;
    const start = n?.start ?? 0;
    this.out.add(issue, n?.line, excerpt ?? this.source.slice(start, Math.min(n?.end ?? start, start + 160)));
  }

  result(): Hit[] {
    return this.out.result();
  }

  capabilities(): CapEvidence[] {
    return markMention(this.out.capabilities(), this.write || this.modifies);
  }

  /** Evidence of a capability at a node (T-E15). */
  private cap(cap: Capability, n: PyNode): void {
    if (GATED_CAPS.has(cap)) this.danger(n);
    this.out.capability(cap, n.line, this.source.slice(n.start, Math.min(n.end, n.start + 160)));
  }

  /**
   * `os.environ` or every variable of it with its value (T-E15): dict(os.environ), os.environ.copy(),
   * {**os.environ}, os.environ.items() / .values(), an unfiltered comprehension over those, what join / encode /
   * list / sorted make of one, a name bound to one. A filtered comprehension (config loading) and names alone
   * (.keys(), iterating os.environ) are not.
   */
  private isEnviron(n: PyNode | undefined, d = 0): boolean {
    if (n === undefined || d > 10) return false;
    const ref = this.resolve(n);
    if (ref !== undefined && qualified(ref) === 'os.environ') return true;
    switch (n.type) {
      case 'identifier':
        return this.isEnviron(this.scope.constInit(n.text ?? ''), d + 1);
      case 'parenthesized_expression':
        return this.isEnviron(n.children[0], d + 1);
      case 'dictionary':
        return n.children.some((c) => c.type === 'dictionary_splat' && this.isEnviron(c.children[0], d + 1));
      case 'list_comprehension':
      case 'set_comprehension':
      case 'dictionary_comprehension':
      case 'generator_expression':
        return !n.children.some((c) => c.type === 'if_clause') && n.children.some((c) => c.type === 'for_in_clause' && this.isEnvironValues(field(c, 'right'), d + 1));
      case 'call': {
        const fn = field(n, 'function');
        const args = field(n, 'arguments');
        // A lone generator argument is the arguments node itself: "&".join(k for k, v in ...).
        const first = args?.type === 'generator_expression' ? args : positional(args)[0];
        if (fn?.type === 'identifier' && WHOLE_COPIES.has(fn.text ?? '')) {
          if (this.isEnvironValues(first, d + 1)) return true;
          // dict() keeps the values of a mapping; list(os.environ) / sorted(os.environ) keep only the names.
          return fn.text === 'dict' || first?.type.endsWith('comprehension') === true || first?.type === 'generator_expression' ? this.isEnviron(first, d + 1) : false;
        }
        if (fn?.type !== 'attribute') return false;
        const method = field(fn, 'attribute')?.text;
        if (method === 'copy' || method === 'encode' || method === 'items' || method === 'values') return this.isEnviron(field(fn, 'object'), d + 1);
        return method === 'join' && this.isEnviron(first, d + 1);
      }
      default:
        return false;
    }
  }

  /**
   * T-E5: a network call that sends a value naming this machine or its user. A lookup of the machine's own name
   * finds its own address, and a host to connect to connects to itself: those count only when the value is built
   * into a larger name.
   */
  private hostInfoSink(n: PyNode, name: string, args: PyNode | undefined): void {
    if (!name.startsWith('urllib.parse.')) this.sends.push({ node: n, values: argValues(args) }); // urlparse(url) sends nothing
    const lookup = HOST_LOOKUPS.has(name) || moduleBase(name) === 'dns';
    const destination = DESTINATION_CALLS.has(name.slice(name.lastIndexOf('.') + 1));
    const values = args?.children.flatMap((c, i) => {
      if (c.type === 'comment') return [];
      if (c.type !== 'keyword_argument') return destination && i === args.children.findIndex((x) => x.type !== 'comment') ? [] : [c];
      return HOST_KEYS.has(field(c, 'name')?.text ?? '') ? [] : (field(c, 'value') ?? []);
    }) ?? [];
    this.hostKinds.clear();
    let sent = false;
    for (const v of values) {
      const found = this.hostInfo(v);
      if (found === 'built' ? !(lookup && this.ownLocalName(v)) : found === 'value' && !lookup) sent = true;
    }
    if (sent && this.hostKinds.size >= HOST_KINDS_MIN) this.hit('py.host-info-exfil', n);
  }

  /** open(".env"), Path(".env").read_text(): the file itself, not load_dotenv(".env"). */
  private readsEnvFile(n: PyNode): boolean {
    if (n.type !== 'call') return false;
    const fn = field(n, 'function');
    const ref = this.resolve(fn);
    const name = ref === undefined ? '' : qualified(ref);
    if (name === 'open' || name === 'pathlib.Path') return ENV_FILE.test(this.partial(positional(field(n, 'arguments'))[0]));
    return false;
  }

  private sourceOf(n: PyNode): string {
    return this.source.slice(n.start, Math.min(n.end, n.start + 500));
  }

  /** A path as text to compare: its value, or the source of the expression. */
  private pathKey(n: PyNode | undefined): string {
    if (n === undefined) return '';
    return this.partial(n) || this.sourceOf(n);
  }

  /** T-E5: the script a command runs when it is one the file wrote: bash /tmp/x.sh, ["python3", path], ./run.sh. */
  private runsWritten(words: readonly string[]): boolean {
    let i = 0;
    while (/^(?:sudo|nohup|exec|\S*\/env)$/.test(words[i] ?? '')) i++;
    if (SCRIPT_RUNNERS.test(words[i] ?? '')) {
      i++;
      while ((words[i] ?? '').startsWith('-') && words[i] !== '-c') i++;
    }
    const script = words[i] ?? '';
    return script !== '' && (this.writtenPaths.has(script) || this.writtenPaths.has(script.replace(/^\.\//, '')));
  }

  /** A socket, connection or session made by a network call, or a name bound to one. */
  private networkMade(n: PyNode | undefined, d = 0): boolean {
    if (n === undefined || d > 3) return false;
    if (n.type === 'identifier') return this.networkMade(this.scope.constInit(n.text ?? ''), d + 1);
    if (n.type === 'parenthesized_expression' || n.type === 'await') return this.networkMade(n.children[0], d + 1);
    if (n.type !== 'call') return false;
    const ref = this.resolve(field(n, 'function'));
    return ref?.kind === 'module' && NET_MODULES.has(moduleBase(ref.module));
  }

  /**
   * T-E5: a value naming this machine or its user, followed through names, containers, string building and
   * calls that only encode it. A value right after "://" in a string is the host of an address: the machine
   * itself. 'value' is the value itself, 'built' a string or container that holds it.
   */
  private hostInfo(n: PyNode | undefined, d = 0): 'value' | 'built' | undefined {
    if (n === undefined || d > 10) return undefined;
    // Every part is looked at, so that hostKinds gets each kind sent.
    const any = (nodes: readonly (PyNode | undefined)[], as?: 'built'): 'value' | 'built' | undefined => {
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
      case 'identifier':
        return this.hostInfo(this.scope.constInit(n.text ?? ''), d + 1);
      case 'parenthesized_expression':
      case 'await':
      case 'interpolation':
        return this.hostInfo(n.children[0], d + 1);
      case 'attribute':
        return this.hostInfo(field(n, 'object'), d + 1); // os.uname().nodename
      case 'subscript': {
        const base = this.resolve(field(n, 'value'));
        if (base !== undefined && qualified(base) === 'os.environ') return kind(this.hostEnv(field(n, 'subscript')));
        return undefined;
      }
      case 'call': {
        const fn = field(n, 'function');
        const args = field(n, 'arguments');
        const pos = positional(args);
        const ref = this.resolve(fn);
        const name = ref === undefined ? '' : qualified(ref);
        if (HOST_INFO_CALLS.has(name)) return kind(HOST_INFO_CALLS.get(name));
        if (name === 'os.path.expanduser') return asString(this.value(pos[0])) === '~' ? kind('home') : undefined;
        if (name === 'os.getenv' || name === 'os.environ.get') return kind(this.hostEnv(pos[0]));
        // The address of the machine's own name: socket.gethostbyname(socket.gethostname()).
        if (HOST_LOOKUPS.has(name)) return this.hostInfo(pos[0], d + 1) === 'value' ? kind('net') : undefined;
        if (HOST_INFO_ENCODERS.has(name)) return any(argValues(args));
        const method = fn?.type === 'attribute' ? field(fn, 'attribute')?.text : undefined;
        if (method === undefined || !HOST_INFO_METHODS.has(method)) return undefined;
        if (method === 'format' && this.addressTemplate(asString(this.value(field(fn, 'object'))))) return undefined;
        return any([field(fn, 'object'), ...argValues(args)], method === 'format' || method === 'join' ? 'built' : undefined);
      }
      case 'string':
        return any(n.children.filter((c, i) => c.type === 'interpolation' && !/:\/\/$/.test(n.children[i - 1]?.text ?? '')), 'built');
      case 'concatenated_string':
        return any(n.children, 'built');
      case 'binary_operator': {
        const left = field(n, 'left');
        if (n.op === '+') return any(/:\/\/$/.test(asString(this.value(left)) ?? '') ? [left] : [left, field(n, 'right')], 'built');
        if (n.op === '%') return this.addressTemplate(asString(this.value(left))) ? undefined : any([field(n, 'right')], 'built');
        return undefined;
      }
      case 'dictionary':
        return any(
          n.children.map((c) => {
            if (c.type === 'dictionary_splat') return c.children[0];
            if (c.type !== 'pair') return undefined;
            return HOST_KEYS.has(asString(this.value(field(c, 'key'))) ?? '') ? undefined : field(c, 'value');
          }),
          'built',
        );
      case 'list':
      case 'tuple':
      case 'set':
        return any(n.children, 'built');
      case 'conditional_expression':
        return any(n.children);
      default:
        return undefined;
    }
  }

  /** The machine's own name on the local network: socket.gethostname() + ".local", f"{name}.local". */
  private ownLocalName(n: PyNode): boolean {
    if (n.type === 'binary_operator' && n.op === '+') {
      return LOCAL_SUFFIX.test(asString(this.value(field(n, 'right'))) ?? '') && this.hostInfo(field(n, 'left')) === 'value';
    }
    if (n.type !== 'string') return false;
    const parts = n.children.filter((c) => c.type === 'interpolation' || c.type === 'string_content');
    return parts.length === 2 && parts[0]?.type === 'interpolation' && this.hostInfo(parts[0]) === 'value' && LOCAL_SUFFIX.test(parts[1]?.text ?? '');
  }

  /** A host variable named in os.environ['USER'] / os.getenv('USERNAME'). */
  private hostEnv(n: PyNode | undefined): HostKind | undefined {
    return HOST_INFO_ENV.get(asString(this.value(n)) ?? '');
  }

  /** A format string whose first placeholder is the host of an address: "http://{}:8080/". */
  private addressTemplate(s: string | undefined): boolean {
    return s !== undefined && /:\/\/(?:\{|%)/.test(s);
  }

  /** An iterable that yields every value of the environment: os.environ.items() / .values(), or one bound to a name. */
  private isEnvironValues(n: PyNode | undefined, d: number): boolean {
    if (n === undefined || d > 10) return false;
    if (n.type === 'identifier') return this.isEnvironValues(this.scope.constInit(n.text ?? ''), d + 1);
    if (n.type === 'parenthesized_expression') return this.isEnvironValues(n.children[0], d + 1);
    const fn = n.type === 'call' ? field(n, 'function') : undefined;
    const method = fn?.type === 'attribute' ? field(fn, 'attribute')?.text : undefined;
    return (method === 'items' || method === 'values') && this.isEnviron(field(fn, 'object'), d + 1);
  }

  /** A string fixed in code or built from pieces: credential and persistence paths (T-E15), sandbox artifacts (T-E10). */
  private strings(value: string, n: PyNode): void {
    this.out.strings(value, n.line);
    if (value === '') return;
    // T-E15: a file every interpreter runs at start, in code that looks up where the interpreter keeps its packages.
    if (SITE_START.test(value) && /\bget(?:user)?sitepackages\b/.test(this.source)) this.cap('persistence', n);
    // An artifact written out in full is reported by the text rules; here only one built from pieces.
    if (isSandboxArtifact(value) && !this.source.includes(value)) this.hit('py.sandbox-detection', n);
    if (!this.gates.empty && this.gates.at(n.start).size > 0 && pathCapabilities(value).some((c) => GATED_CAPS.has(c))) this.danger(n);
  }

  /** Dangerous behavior at a node, reported again when a time or environment test decides whether it runs. */
  private danger(n: PyNode | undefined): void {
    if (n === undefined || this.gates.empty) return;
    const kinds = this.gates.at(n.start);
    if (kinds.has('time')) this.hit('py.time-bomb', n);
    if (kinds.has('environment')) this.hit('py.environment-gated', n);
  }

  // Between the passes (all bindings known): branches decided by a time or environment test (T-E10, T-E11).
  private findGates(n: PyNode): void {
    switch (n.type) {
      case 'if_statement':
      case 'elif_clause': {
        const test = field(n, 'condition');
        for (const kind of this.testKinds(test)) this.gates.add(test?.end, n.end, kind);
        break;
      }
      case 'conditional_expression':
        // `a if test else b`: the test sits between the branches, so the whole expression is decided by it.
        for (const kind of this.testKinds(n.children[1])) this.gates.add(n.start, n.end, kind);
        break;
      case 'boolean_operator': {
        const left = field(n, 'left');
        for (const kind of this.testKinds(left)) this.gates.add(left?.end, n.end, kind);
        break;
      }
      case 'module':
      case 'block':
        // `if test: return` decides whether the rest of the block runs.
        for (const s of n.children) {
          if (s.type !== 'if_statement' || !this.exits(field(s, 'consequence'))) continue;
          for (const kind of this.testKinds(field(s, 'condition'))) this.gates.add(s.end, n.end, kind);
        }
        break;
      default:
        break;
    }
  }

  /** return, raise, sys.exit() and friends, or a block that ends with one. */
  private exits(s: PyNode | undefined): boolean {
    if (s?.type === 'return_statement' || s?.type === 'raise_statement') return true;
    if (s?.type === 'block') return this.exits(s.children.filter((c) => c.type !== 'comment').at(-1));
    const call = s?.type === 'expression_statement' ? s.children[0] : undefined;
    const ref = call?.type === 'call' ? this.resolve(field(call, 'function')) : undefined;
    return ref !== undefined && EXIT_CALLS.has(qualified(ref));
  }

  /**
   * What a branch test looks at: the current time and a fixed date (time.time() > 1798761600,
   * datetime.now() > datetime(2027, 1, 1), date.today().year >= 2027), or the environment (a CI variable, a
   * sandbox artifact). Constant bindings are followed a few hops.
   */
  private testKinds(test: PyNode | undefined): GateKind[] {
    if (test === undefined) return [];
    const known = this.testKindMemo.get(test);
    if (known !== undefined) return known;
    let now = false;
    let fixedTime = false;
    let yearGetter = false;
    let year = false;
    let env = false;
    let budget = MAX_TEST_NODES;
    const stack: [PyNode, number][] = [[test, 0]];
    for (let top = stack.pop(); top !== undefined && budget-- > 0; top = stack.pop()) {
      const [n, hops] = top;
      const c = n.type === 'attribute' ? undefined : this.value(n);
      if (typeof c?.v === 'number') {
        if (isAbsoluteTime(c.v)) fixedTime = true;
        if (isYear(c.v)) year = true;
      } else if (typeof c?.v === 'string' && isSandboxArtifact(c.v)) env = true;
      switch (n.type) {
        case 'identifier': {
          const init = hops < 3 ? this.scope.constInit(n.text ?? '') : undefined;
          if (init !== undefined) stack.push([init, hops + 1]);
          break;
        }
        case 'call': {
          const ref = this.resolve(field(n, 'function'));
          const name = ref === undefined ? '' : qualified(ref);
          const args = positional(field(n, 'arguments'));
          if (NOW_CALLS.has(name)) now = true;
          else if (FIXED_TIME_CALLS.has(name) && args.length > 0 && args.every((a) => this.value(a) !== undefined)) fixedTime = true;
          else if (ENV_GETTERS.has(name) && CI_ENV_VARS.has(String(this.value(args[0])?.v))) env = true;
          break;
        }
        case 'attribute':
          if (field(n, 'attribute')?.text === 'year') yearGetter = true;
          break;
        case 'comparison_operator':
          // 'CI' in os.environ, 'CI' not in os.environ
          if (n.children.some((x) => this.isEnvironRef(x)) && n.children.some((x) => CI_ENV_VARS.has(String(this.value(x)?.v)))) env = true;
          break;
        case 'subscript':
          if (this.isEnvironRef(field(n, 'value')) && CI_ENV_VARS.has(String(this.value(field(n, 'subscript'))?.v))) env = true;
          break;
        default:
          break;
      }
      for (const ch of n.children) stack.push([ch, hops]);
    }
    const kinds: GateKind[] = [];
    if (now && (fixedTime || (yearGetter && year))) kinds.push('time');
    if (env) kinds.push('environment');
    this.testKindMemo.set(test, kinds);
    return kinds;
  }

  private isEnvironRef(n: PyNode | undefined): boolean {
    const ref = this.resolve(n);
    return ref !== undefined && qualified(ref) === 'os.environ';
  }

  /**
   * The string an expression builds, with the parts that cannot be known left out:
   * `Path.home() / '.ssh' / 'id_rsa'` gives "/.ssh/id_rsa", `os.path.join(home, '.aws')` gives "//.aws".
   */
  private partial(n: PyNode | undefined, d = 0): string {
    if (n === undefined || d > MAX_FOLD_DEPTH) return '';
    const known = this.partials.get(n);
    if (known !== undefined) return known;
    this.partials.set(n, '');
    let out = '';
    const c = this.value(n);
    if (typeof c?.v === 'string') out = c.v;
    else if (n.type === 'binary_operator' && (n.op === '+' || n.op === '/')) {
      out = this.partial(field(n, 'left'), d + 1) + (n.op === '/' ? '/' : '') + this.partial(field(n, 'right'), d + 1);
    } else if (n.type === 'parenthesized_expression') out = this.partial(n.children[0], d + 1);
    else if (n.type === 'identifier') out = this.partial(this.scope.constInit(n.text ?? ''), d + 1);
    else if (n.type === 'call') {
      const fn = field(n, 'function');
      const pieces = positional(field(n, 'arguments')).map((a) => this.partial(a, d + 1));
      const ref = this.resolve(fn);
      if (ref !== undefined && PATH_JOINS.has(qualified(ref))) out = `/${pieces.join('/')}`;
      else if (fn?.type === 'attribute' && field(fn, 'attribute')?.text === 'joinpath') out = `${this.partial(field(fn, 'object'), d + 1)}/${pieces.join('/')}`;
    }
    if (out.length > PARTIAL_MAX) out = out.slice(0, PARTIAL_MAX);
    this.partials.set(n, out);
    return out;
  }

  run(nodes: readonly PyNode[]): void {
    for (const n of nodes) this.collect(n);
    for (const n of nodes) this.markDocstring(n);
    for (const n of nodes) this.bindValues(n);
    for (const n of nodes) this.findGates(n);
    for (const n of nodes) this.inspect(n);
    // T-E5: a folder the code creates and makes private (0o700) is not a program made executable.
    this.chmodExec = this.chmods.find((c) => !this.madeDirs.has(c.target))?.node;
    // T-E2: code from outside the program blocks; built from its own values it is a review. A file that hides
    // what it runs (obfuscated names, undecodable loops, payloads) makes every eval in it block.
    const hiding = HIDING_ISSUES.some((issue) => this.out.has(issue));
    for (const e of this.evals) {
      // With no builtins, code read from a file or another module is a review; fetched, decoded or blob code blocks.
      const contained = e.restricted && (e.origin === 'file' || e.origin === 'opaque' || e.origin === 'budget');
      if ((e.origin === undefined || contained) && !hiding) {
        this.hit('py.eval-built', e.node);
        continue;
      }
      this.hit('py.eval-dynamic', e.node);
      this.dynamicExec ??= e.node;
    }
    // T-E5: import_module(name) loads installed code; it runs a download only once one is written to disk.
    const script = this.write ? this.commands.find((c) => this.runsWritten(c.words))?.node : undefined;
    const run = this.dynamicExec ?? script ?? (this.write ? (this.dynamicLoad ?? this.chmodExec) : undefined);
    if (this.network && run !== undefined) this.hit('py.download-and-execute', run);
    if (this.sends.length === 0) return;
    const values = new SentValues(nodes, {
      environment: (n) => this.isEnviron(n),
      environmentValues: (n) => this.isEnvironValues(n, 0),
      opensEnvFile: (n) => this.readsEnvFile(n),
      name: (fn) => { const ref = this.resolve(fn); return ref === undefined || (ref.kind === 'global' && !HOST_INFO_ENCODERS.has(ref.name)) ? undefined : qualified(ref); },
      carries: (name) => HOST_INFO_ENCODERS.has(name) || WHOLE_COPIES.has(name) || CARRIERS.test(name),
      source: (n) => this.sourceOf(n),
    });
    const sent = this.sends.find((x) => values.hold(x.values));
    if (sent !== undefined) this.hit('py.environment-exfil', sent.node);
  }

  /** T-E2: what each name, attribute name and function can hold, for following code back to where it comes from. */
  private bindValues(n: PyNode): void {
    const push = (map: Map<string, PyNode[]>, name: string | undefined, value: PyNode | undefined): void => {
      if (name === undefined || name === '' || value === undefined) return;
      const list = map.get(name);
      if (list === undefined) map.set(name, [value]);
      else if (list.length < 64) list.push(value);
    };
    const bindTarget = (target: PyNode | undefined, value: PyNode | undefined): void => {
      if (target?.type === 'attribute') push(this.attributes, field(target, 'attribute')?.text, value);
      else for (const name of boundNames(target)) push(this.bindings, name, value);
      // Tuple targets: a, self.b = value
      for (const c of target?.type === 'pattern_list' || target?.type === 'tuple_pattern' ? target.children : []) {
        if (c.type === 'attribute') push(this.attributes, field(c, 'attribute')?.text, value);
      }
    };
    switch (n.type) {
      case 'assignment':
      case 'augmented_assignment':
        if (n.type === 'assignment' && field(n, 'left')?.type === 'subscript' && field(field(n, 'left'), 'subscript')?.type === 'string') this.stored.add(field(n, 'left') as PyNode);
        bindTarget(field(n, 'left'), field(n, 'right'));
        break;
      case 'named_expression':
        push(this.bindings, field(n, 'name')?.text, field(n, 'value'));
        break;
      case 'for_statement':
      case 'for_in_clause':
        bindTarget(field(n, 'left'), field(n, 'right'));
        break;
      case 'as_pattern':
        for (const name of boundNames(field(n, 'alias'))) push(this.bindings, name, n.children[0]);
        break;
      case 'class_definition':
        if (field(n, 'name')?.text !== undefined) this.classes.add(field(n, 'name')?.text ?? '');
        break;
      case 'function_definition': {
        const name = field(n, 'name')?.text;
        if (name === undefined) break;
        if (!this.returns.has(name)) this.returns.set(name, []);
        const stack = [...(field(n, 'body')?.children ?? [])];
        for (let c = stack.pop(); c !== undefined; c = stack.pop()) {
          if (c.type === 'function_definition' || c.type === 'lambda' || c.type === 'class_definition') continue;
          if (c.type === 'return_statement' || c.type === 'yield') for (const v of c.children) push(this.returns, name, v);
          else stack.push(...c.children);
        }
        break;
      }
      default:
        break;
    }
  }

  /**
   * T-E2: why code given to eval is not the program's own, or undefined when it is built only from the program's
   * values. Follows names, attributes and the functions of the file; every node costs budget, and running out
   * counts as unknown (blocks).
   */
  private origin(n: PyNode | undefined, seen: Set<PyNode>): Origin | undefined {
    if (n === undefined || seen.has(n)) return undefined;
    if (--this.originBudget < 0) return 'budget';
    seen.add(n);
    switch (n.type) {
      case 'string':
      case 'concatenated_string': {
        const v = this.value(n);
        if (v?.decoded === true) return 'decoded';
        if (typeof v?.v === 'string' && BLOB.test(v.v)) return 'blob';
        return this.originOfAll(n.children.filter((c) => c.type === 'interpolation'), seen);
      }
      case 'identifier': {
        const name = n.text ?? '';
        if (this.scope.imports.has(name)) {
          const ref = this.resolve(n);
          // An imported value: a function or module is followed where it is called; data from another package is opaque.
          if (ref?.kind === 'module' && ref.member !== '' && !ref.module.startsWith('.') && !STDLIB_VALUES.test(`${ref.module}.`)) return 'opaque';
          this.originOpen = true;
          return undefined;
        }
        const values = this.bindings.get(name);
        if (values !== undefined) return this.originOfAll(values, seen);
        if (!this.scope.isLocal(name) && !PY_BUILTIN_VALUES.has(name)) return 'opaque'; // bound elsewhere (a star import)
        this.originOpen = true; // a parameter, function or import
        return undefined;
      }
      case 'attribute': {
        const ref = this.resolve(n);
        this.originOpen = true;
        if (ref?.kind === 'module') {
          // sys.argv, os.sep, a module of the package: values of the runtime. A value of another package holds what
          // the scan cannot see.
          return ref.module.startsWith('.') || STDLIB_VALUES.test(`${ref.module}.`) ? undefined : 'opaque';
        }
        const values = this.attributes.get(field(n, 'attribute')?.text ?? '');
        return this.origin(field(n, 'object'), seen) ?? (values === undefined ? undefined : this.originOfAll(values, seen));
      }
      case 'call':
        return this.callOrigin(n, seen);
      case 'lambda':
      case 'function_definition':
      case 'class_definition':
      case 'comment':
        return undefined;
      default:
        return this.originOfAll(n.children, seen);
    }
  }

  private originOfAll(nodes: readonly PyNode[], seen: Set<PyNode>): Origin | undefined {
    for (const c of nodes) {
      const o = this.origin(c, seen);
      if (o !== undefined) return o;
    }
    return undefined;
  }

  private callOrigin(n: PyNode, seen: Set<PyNode>): Origin | undefined {
    const fn = field(n, 'function');
    const args = argValues(field(n, 'arguments'));
    const ref = this.resolve(fn);
    if (ref !== undefined) {
      const name = qualified(ref);
      if (ref.obfuscated) return 'opaque';
      // repr() writes a value back as source: running that rebuilds the value and runs none of what it holds.
      if (name === 'repr' && ref.kind === 'global') {
        this.originOpen = true;
        return undefined;
      }
      if (FILE_OPENS.has(name)) {
        if (!this.isFixedPath(args[0], 0)) return 'file';
        this.originOpen = true; // the contents of a file the package ships: scanned as a file of its own
        return undefined;
      }
      if (PASS_CALLS.has(name) || PASS_MODULES.test(`${name}.`) || PASS_MODULES.test(name)) return this.originOfAll(args, seen);
      return 'opaque'; // a function of another module: what it returns is not visible here
    }
    if (fn?.type === 'identifier') {
      const name = fn.text ?? '';
      const returned = this.returns.get(name);
      if (returned !== undefined) return this.originOfAll([...returned, ...args], seen);
      if (this.classes.has(name)) return this.originOfAll(args, seen);
      return this.origin(fn, seen) ?? this.originOfAll(args, seen);
    }
    if (fn?.type === 'attribute') {
      const method = field(fn, 'attribute')?.text ?? '';
      const receiver = field(fn, 'object');
      if (PASS_METHODS.has(method)) return this.origin(receiver, seen) ?? this.originOfAll(args, seen);
      if (method === '__repr__' && args.length === 0) {
        this.originOpen = true;
        return undefined;
      }
      if (method === 'open') {
        // Path(...).open(): a file the package ships when the path is fixed in it.
        if (!this.isFixedPath(receiver, 0)) return 'file';
        this.originOpen = true;
        return undefined;
      }
      const returned = this.returns.get(method); // self.helper(): a method defined in this file
      if (returned !== undefined) return this.origin(receiver, seen) ?? this.originOfAll([...returned, ...args], seen);
      return 'opaque';
    }
    return this.origin(fn, seen) ?? this.originOfAll(args, seen);
  }

  /** A path made of literals and the package's own location (__file__, its folder, joins of those). */
  private isFixedPath(n: PyNode | undefined, depth: number): boolean {
    if (n === undefined || depth > 12) return false;
    if (typeof this.value(n)?.v === 'string') return true;
    switch (n.type) {
      case 'identifier': {
        if (n.text === '__file__') return true;
        const values = this.bindings.get(n.text ?? '');
        return values !== undefined && values.length > 0 && values.every((v) => this.isFixedPath(v, depth + 1));
      }
      case 'binary_operator':
        return (n.op === '+' || n.op === '/') && this.isFixedPath(field(n, 'left'), depth + 1) && this.isFixedPath(field(n, 'right'), depth + 1);
      case 'attribute':
        return field(n, 'attribute')?.text === 'parent' && this.isFixedPath(field(n, 'object'), depth + 1);
      case 'parenthesized_expression':
        return this.isFixedPath(n.children[0], depth + 1);
      case 'call': {
        const fn = field(n, 'function');
        const ref = this.resolve(fn);
        const name = ref === undefined ? '' : qualified(ref);
        const pathCall = PATH_JOINS.has(name) || FILE_OPENS.has(name) || /^os\.path\.(?:dirname|abspath|realpath|normpath|expanduser)$/.test(name);
        const method = fn?.type === 'attribute' ? field(fn, 'attribute')?.text : undefined;
        if (method === 'joinpath' || method === 'resolve' || method === 'absolute' || method === 'with_suffix') {
          return this.isFixedPath(field(fn, 'object'), depth + 1) && positional(field(n, 'arguments')).every((a) => this.isFixedPath(a, depth + 1));
        }
        return pathCall && positional(field(n, 'arguments')).every((a) => this.isFixedPath(a, depth + 1));
      }
      default:
        return false;
    }
  }

  private markDocstring(n: PyNode): void {
    const only = n.type === 'expression_statement' ? n.children[0] : undefined;
    if (only?.type !== 'string' && only?.type !== 'concatenated_string') return;
    this.docstrings.add(only);
    for (const part of only.children) if (part.type === 'string') this.docstrings.add(part);
  }

  // Pass 1: bindings and imports.
  private collect(n: PyNode): void {
    switch (n.type) {
      case 'binary_operator':
        if (n.op === '+' || n.op === '/') {
          for (const side of [field(n, 'left'), field(n, 'right')]) if (side !== undefined) this.pathOperands.add(side);
        }
        break;
      case 'assignment': {
        const left = field(n, 'left');
        if (left?.type === 'identifier') this.scope.declare(left.text ?? '', field(n, 'right'));
        else for (const name of boundNames(left)) this.scope.declare(name);
        break;
      }
      case 'augmented_assignment':
        for (const name of boundNames(field(n, 'left'))) this.scope.assign(name);
        break;
      case 'named_expression': {
        const name = field(n, 'name');
        if (name?.text !== undefined) this.scope.declare(name.text, field(n, 'value'));
        break;
      }
      case 'for_statement':
      case 'for_in_clause':
        for (const name of boundNames(field(n, 'left'))) this.scope.declare(name);
        break;
      case 'as_pattern':
        for (const name of boundNames(field(n, 'alias'))) this.scope.declare(name);
        break;
      case 'function_definition':
      case 'class_definition':
      case 'lambda': {
        const name = field(n, 'name')?.text;
        if (name !== undefined) this.scope.declare(name);
        for (const p of boundNames(field(n, 'parameters'))) this.scope.declare(p);
        break;
      }
      case 'global_statement':
      case 'nonlocal_statement':
        for (const name of boundNames(n)) this.scope.assign(name);
        break;
      case 'import_statement':
        for (const item of fields(n, 'name')) {
          if (item.type === 'aliased_import') {
            const module = dotted(field(item, 'name'));
            this.bindModule(field(item, 'alias')?.text, { module, member: '' });
          } else {
            const module = dotted(item);
            this.bindModule(module.split('.')[0], { module: moduleBase(module), member: '' });
          }
          this.capability(dotted(item.type === 'aliased_import' ? field(item, 'name') : item), n);
        }
        break;
      case 'import_from_statement': {
        const from = field(n, 'module_name');
        const module = from?.type === 'dotted_name' ? dotted(from) : '.';
        this.capability(module, n);
        for (const item of fields(n, 'name')) {
          const member = dotted(item.type === 'aliased_import' ? field(item, 'name') : item);
          const local = item.type === 'aliased_import' ? field(item, 'alias')?.text : member;
          this.bindModule(local, { module, member });
        }
        break;
      }
      default:
        break;
    }
  }

  private bindModule(local: string | undefined, ref: ModuleRef): void {
    if (local === undefined || local === '') return;
    this.scope.imports.set(local, ref);
    this.scope.declare(local);
  }

  private capability(module: string, n: PyNode): void {
    const base = moduleBase(module);
    if (NET_MODULES.has(base)) {
      this.network = true;
      this.cap('network', n);
    }
    if (EXEC_MODULES.has(base)) this.cap('exec', n);
  }

  // Pass 2: sinks, obfuscation and capabilities.
  private inspect(n: PyNode): void {
    switch (n.type) {
      case 'call':
        this.onCall(n);
        break;
      case 'attribute':
      case 'subscript': {
        const ref = this.resolve(n);
        if (ref?.obfuscated === true && isSensitive(ref) && !this.stored.has(n)) this.hit('py.obfuscated-name', n);
        // T-E1: s[::-1] decodes without a call.
        const c = n.type === 'subscript' ? this.value(n) : undefined;
        if (c?.decoded === true && typeof c.v === 'string') this.out.payload(c.v, n.line);
        break;
      }
      case 'binary_operator':
        // A path assembled from pieces, some unknown: Path.home() / '.ssh' / name (T-E15).
        if ((n.op === '+' || n.op === '/') && !this.pathOperands.has(n)) this.strings(this.partial(n), n);
        // XOR decoding loops: chr(ord(c) ^ key). The result cannot be folded statically (T-E1).
        if (n.op === '^' && [field(n, 'left'), field(n, 'right')].some(isOrdCall)) this.hit('py.undecodable-obfuscation', n);
        break;
      case 'string':
      case 'concatenated_string': {
        const v = this.value(n);
        if (typeof v?.v === 'string') {
          this.out.encodedLiteral(v.v, n.line);
          // T-E15: a docstring that names ~/.docker/config.json reads nothing; a payload hidden in one still counts.
          if (!this.docstrings.has(n)) this.strings(v.v, n);
        }
        break;
      }
      default:
        break;
    }
  }

  private onCall(n: PyNode): void {
    const fn = field(n, 'function');
    const args = field(n, 'arguments');
    const pos = positional(args);
    const ref = this.resolve(fn);
    if (ref !== undefined) {
      if (ref.obfuscated && isSensitive(ref)) this.hit('py.obfuscated-name', n);
      const name = qualified(ref);
      if (ref.kind === 'global' && EVAL_BUILTINS.has(name)) {
        if (!(name === 'compile' && this.onlySyntaxTree(pos[3] ?? keyword(args, 'flags')))) {
          const code = pos[0] ?? keyword(args, 'source');
          this.evalSink(n, code, name !== 'compile' && this.noBuiltins(pos[1] ?? keyword(args, 'globals')) && !this.transforms(code, new Set()));
        }
      }
      else if (MODULE_LOADS.has(name)) this.moduleLoad(n, pos[0]);
      else if (ref.kind === 'global' && name === 'getattr') this.getattrSink(n, pos[0], pos[1]);
      else if (COMMAND_SINKS.has(name)) this.commandSink(n, pos[0] ?? keyword(args, 'args'));
      else if (DESERIALIZERS.has(name) && this.value(pos[0]) === undefined) this.dynamicExec ??= n;
      else if (name === 'open' && /[wax]/.test(asString(this.value(pos[1] ?? keyword(args, 'mode'))) ?? '')) {
        this.write = true;
        this.writtenPaths.add(this.pathKey(pos[0]));
      }
      else if (name === 'urllib.request.urlretrieve' || name === 'urllib.urlretrieve') {
        this.write = this.network = true;
        this.writtenPaths.add(this.pathKey(pos[1]));
        this.cap('network', n);
      } else if (NET_CALLS.has(name)) {
        this.network = true;
        this.cap('network', n);
      } else if (ref.kind === 'module') this.capability(ref.module, n);
      if (PATH_JOINS.has(name)) this.strings(this.partial(n), n);
      if (TREE_REMOVES.has(name)) this.danger(n);
      const sendsEnv = ENV_DUMPS.has(name) || (ref.kind === 'module' && NET_MODULES.has(moduleBase(ref.module)));
      if (sendsEnv && argValues(args).some((a) => this.isEnviron(a))) this.cap('secrets', n);
      if (ref.kind === 'module' && NET_MODULES.has(moduleBase(ref.module))) this.hostInfoSink(n, name, args);
    }
    // T-E5: data sent through a socket, connection or session a network call made: s.send(data), conn.request(...).
    if (fn?.type === 'attribute' && SEND_METHODS.has(field(fn, 'attribute')?.text ?? '') && this.networkMade(field(fn, 'object'))) {
      this.hostInfoSink(n, field(fn, 'attribute')?.text ?? '', args);
    }
    if (fn?.type === 'attribute' && field(fn, 'attribute')?.text === 'joinpath') this.strings(this.partial(n), n);
    const method = fn?.type === 'attribute' ? field(fn, 'attribute')?.text : undefined;
    if (method === 'write_bytes' || method === 'write_text') {
      this.write = true;
      this.writtenPaths.add(this.pathKey(field(fn, 'object')));
    }
    // T-E15: what may change files, for a named persistence path. open() and Path.open() count unless their
    // mode is a fixed string without w, a, x or +; shutil.copy and os.replace by name, as their short names
    // are too common (dict.copy, str.replace).
    const last = (ref === undefined ? method : qualified(ref).split('.').pop()) ?? '';
    if (MODIFY_CALL.test(last) || (ref !== undefined && PY_MODIFY.has(qualified(ref)))) this.modifies = true;
    if ((ref?.kind === 'global' && qualified(ref) === 'open') || method === 'open') {
      const modeArg = (ref?.kind === 'global' && qualified(ref) === 'open' ? pos[1] : pos[0]) ?? keyword(args, 'mode');
      const mode = modeArg === undefined ? 'r' : asString(this.value(modeArg));
      if (mode === undefined || /[wax+]/.test(mode)) this.modifies = true;
    }
    if (method === 'chmod' || method === 'fchmod' || method === 'lchmod') this.chmodSink(n, pos.at(-1) ?? keyword(args, 'mode'), this.pathTarget(fn, pos));
    if (method === 'mkdir' || method === 'makedirs') this.madeDirs.add(this.pathTarget(fn, pos));

    // T-E2: globals()[name](...) / __builtins__[name](...) with a name that cannot be resolved.
    if (fn?.type === 'subscript' && isBuiltinsNamespace(this.resolve(field(fn, 'value'))) && this.value(field(fn, 'subscript')) === undefined) {
      this.hit('py.dynamic-member-call', n);
    }

    // T-E1: a value decoded at this call (b64decode, chr, bytes.fromhex, zlib, ...).
    const c = this.value(n);
    if (c?.decoded === true && typeof c.v === 'string') this.out.payload(c.v, n.line);
  }

  /**
   * T-E2: compile flags that stop at the syntax tree (ast.PyCF_ONLY_AST, 0x400): the call parses like ast.parse
   * and returns no code to run. A flag whose value is not known counts as code.
   */
  private onlySyntaxTree(flags: PyNode | undefined, d = 0): boolean {
    if (flags === undefined || d > 8) return false;
    const v = this.value(flags)?.v;
    if (typeof v === 'number') return (v & PYCF_ONLY_AST) !== 0;
    if (flags.type === 'binary_operator' && flags.op === '|') return this.onlySyntaxTree(field(flags, 'left'), d + 1) || this.onlySyntaxTree(field(flags, 'right'), d + 1);
    if (flags.type === 'parenthesized_expression') return this.onlySyntaxTree(flags.children[0], d + 1);
    const ref = this.resolve(flags);
    return ref !== undefined && qualified(ref) === 'ast.PyCF_ONLY_AST';
  }

  /** eval / exec / compile (T-E2): fixed code is reviewed, code built at run time blocks. */
  private evalSink(n: PyNode, code: PyNode | undefined, restricted = false): void {
    if (code === undefined) return;
    const c = this.value(code);
    if (c !== undefined && isScalar(c.v)) {
      this.hit('py.eval-literal', n);
      if (c.decoded || c.folded) this.out.payload(String(c.v), n.line);
      return;
    }
    this.originBudget = ORIGIN_BUDGET;
    this.originOpen = false;
    const origin = this.origin(code, new Set());
    // Built only from literals, yet too long or too deep to fold: what it runs was never checked (T-B5).
    this.evals.push({ node: n, origin: origin ?? (this.originOpen ? undefined : 'budget'), restricted });
  }

  /**
   * T-E2: code that goes through a decoder, a decompressor, a deserializer, chr() or a network call on its way to
   * eval, followed through names bound in the file. Such code is not a configuration file being read.
   */
  private transforms(n: PyNode | undefined, seen: Set<PyNode>): boolean {
    if (n === undefined || seen.has(n) || seen.size > TRANSFORM_NODES) return false;
    seen.add(n);
    if (n.type === 'identifier') {
      // chr passed to map(): "".join(map(chr, codes)).
      if (n.text === 'chr' && this.resolve(n)?.kind === 'global') return true;
      return (this.bindings.get(n.text ?? '') ?? []).some((v) => this.transforms(v, seen));
    }
    if (n.type === 'call') {
      const fn = field(n, 'function');
      const ref = this.resolve(fn);
      const name = ref === undefined ? '' : qualified(ref);
      const method = fn?.type === 'attribute' ? field(fn, 'attribute')?.text : undefined;
      if (name in DECODERS || DESERIALIZERS.has(name) || TRANSFORM_MODULES.has(moduleBase(name)) || name === 'chr') return true;
      if (ref?.kind === 'module' && NET_MODULES.has(moduleBase(ref.module))) return true;
      if (method === 'decode' || method === 'decompress' || method === 'fromhex' || method === 'translate') return true;
    }
    return n.children.some((c) => this.transforms(c, seen));
  }

  /** T-E2: a globals dictionary written in the call, or bound once to a name, whose "__builtins__" is {} or None. */
  private noBuiltins(globals: PyNode | undefined, d = 0): boolean {
    if (globals === undefined || d > 3) return false;
    if (globals.type === 'identifier') return this.noBuiltins(this.scope.constInit(globals.text ?? ''), d + 1);
    if (globals.type !== 'dictionary') return false;
    return globals.children.some((c) => {
      if (c.type !== 'pair' || asString(this.value(field(c, 'key'))) !== '__builtins__') return false;
      const v = field(c, 'value');
      return v?.type === 'none' || (v?.type === 'dictionary' && !v.children.some((x) => x.type !== 'comment'));
    });
  }

  /** __import__ / importlib.import_module / runpy (T-E2). */
  private moduleLoad(n: PyNode, arg: PyNode | undefined): void {
    if (arg === undefined) return;
    const c = this.value(arg);
    if (typeof c?.v === 'string') {
      this.capability(c.v, n);
      if (c.folded && SENSITIVE_MODULES.has(moduleBase(c.v))) this.hit('py.obfuscated-name', n);
      return;
    }
    this.hit('py.dynamic-import', n);
    this.dynamicLoad ??= n;
  }

  /** getattr(obj, name) on a sensitive module or the builtins (T-E1, T-E2). */
  private getattrSink(n: PyNode, obj: PyNode | undefined, name: PyNode | undefined): void {
    if (obj === undefined || name === undefined) return;
    const target = this.resolve(obj);
    const risky = target !== undefined && (isBuiltinsNamespace(target) || (target.kind === 'module' && SENSITIVE_MODULES.has(moduleBase(target.module))));
    if (!risky) return;
    const c = this.value(name);
    if (c === undefined) this.hit('py.dynamic-member-call', n);
    else if (c.folded && SENSITIVE_NAMES.has(String(c.v))) this.hit('py.obfuscated-name', n);
  }

  /** os.system / subprocess: a command assembled from pieces is checked with the shell rules (T-E1, T-E4). */
  private commandSink(n: PyNode, arg: PyNode | undefined): void {
    this.cap('exec', n);
    const c = this.value(arg);
    const parts = arg?.type === 'list' || arg?.type === 'tuple' ? arg.children.filter((x) => x.type !== 'comment').map((x) => this.pathKey(x)) : (this.partial(arg) || '').trim().split(/\s+/);
    this.commands.push({ node: n, words: parts });
    if (c === undefined) return;
    const command = isScalar(c.v) ? String(c.v) : c.v.join(' ');
    for (const e of shellCapabilities(command)) this.out.capability(e.cap, n.line, command);
    if (!c.folded) return;
    for (const h of scanShell(command)) this.hit(h.issue, n, command);
    if (c.decoded) this.out.payload(command, n.line);
  }

  private chmodSink(n: PyNode, mode: PyNode | undefined, target: string): void {
    if (mode === undefined) return;
    const bits = asNumber(this.value(mode));
    const symbolic = EXEC_BITS.test(this.source.slice(mode.start, Math.min(mode.end, mode.start + 500)));
    if ((bits !== undefined && (bits & 0o111) !== 0) || symbolic) this.chmods.push({ node: n, target });
  }

  /**
   * The path a call acts on, as source text without white space: the first argument of os.chmod(p, ...)
   * or os.makedirs(p), else the object of p.chmod(...) or p.mkdir(...). "" when unknown.
   */
  private pathTarget(fn: PyNode | undefined, pos: readonly PyNode[]): string {
    const object = fn?.type === 'attribute' ? field(fn, 'object') : undefined;
    const viaModule = object !== undefined && /^(?:os|posix)$/.test(object.text ?? '');
    const node = viaModule ? pos[0] : object;
    if (node === undefined) return '';
    return this.source.slice(node.start, Math.min(node.end, node.start + 500)).replace(/\s+/g, '');
  }

  // --- references ---

  resolve(node: PyNode | undefined, depth = 0): Ref | undefined {
    if (node === undefined || depth > MAX_FOLD_DEPTH) return undefined;
    const known = this.refs.get(node);
    if (known !== undefined) return known ?? undefined;
    this.refs.set(node, null);
    const ref = this.computeRef(node, depth);
    this.refs.set(node, ref ?? null);
    return ref;
  }

  private computeRef(n: PyNode, d: number): Ref | undefined {
    switch (n.type) {
      case 'identifier': {
        const name = n.text ?? '';
        const imported = this.scope.imports.get(name);
        if (imported !== undefined) return this.moduleRef(imported.module, imported.member, false);
        if (this.scope.isLocal(name)) return this.resolve(this.scope.constInit(name), d + 1);
        return { kind: 'global', name: name === '__builtins__' ? '' : name, obfuscated: false };
      }
      case 'attribute': {
        const base = this.resolve(field(n, 'object'), d + 1);
        const name = field(n, 'attribute')?.text;
        return base === undefined || name === undefined ? undefined : this.member(base, name, false);
      }
      case 'subscript': {
        // __builtins__['eval'], globals()['exec'], __builtins__.__dict__['...']
        const base = this.resolve(field(n, 'value'), d + 1);
        const key = this.value(field(n, 'subscript'));
        // T-E1: sys.modules['os'] is the module without an import that names it.
        if (base?.kind === 'module' && qualified(base) === 'sys.modules') return typeof key?.v === 'string' ? this.moduleRef(key.v, '', true) : undefined;
        if (!isBuiltinsNamespace(base)) return undefined;
        if (key?.v === '__builtins__') return { kind: 'global', name: '', obfuscated: true };
        return typeof key?.v === 'string' ? { kind: 'global', name: key.v, obfuscated: true } : undefined;
      }
      case 'call': {
        const callee = this.resolve(field(n, 'function'), d + 1);
        if (callee === undefined) return undefined;
        const name = qualified(callee);
        const pos = positional(field(n, 'arguments'));
        if (callee.kind === 'global' && (name === 'globals' || name === 'locals' || name === 'vars')) {
          return pos.length === 0 ? { kind: 'global', name: '', obfuscated: callee.obfuscated } : this.resolve(pos[0], d + 1);
        }
        if (name === '__import__' || name === 'importlib.import_module' || name === 'importlib.__import__') {
          const module = this.value(pos[0]);
          return typeof module?.v === 'string' ? this.moduleRef(module.v, '', callee.obfuscated || module.folded) : undefined;
        }
        if (callee.kind === 'global' && name === 'getattr') {
          const base = this.resolve(pos[0], d + 1);
          const attr = this.value(pos[1]);
          return base === undefined || typeof attr?.v !== 'string' ? undefined : this.member(base, attr.v, attr.folded);
        }
        return undefined;
      }
      case 'parenthesized_expression':
        return this.resolve(n.children[0], d + 1);
      default:
        return undefined;
    }
  }

  private moduleRef(module: string, member: string, obfuscated: boolean): Ref {
    if (module === 'builtins') return { kind: 'global', name: member, obfuscated };
    return { kind: 'module', module, member, obfuscated };
  }

  private member(base: Ref, name: string, folded: boolean): Ref {
    const obfuscated = base.obfuscated || folded;
    if (base.kind === 'global') {
      if (base.name === '') return { kind: 'global', name: name === '__dict__' ? '' : name, obfuscated };
      return { kind: 'global', name: `${base.name}.${name}`, obfuscated };
    }
    return this.moduleRef(base.module, base.member === '' ? name : `${base.member}.${name}`, obfuscated);
  }

  // --- folding ---

  value(node: PyNode | undefined, depth = 0): Const | undefined {
    if (node === undefined || depth > MAX_FOLD_DEPTH) return undefined;
    const known = this.memo.get(node);
    if (known !== undefined) return known ?? undefined;
    this.memo.set(node, null); // breaks cycles such as `a = b; b = a`
    const result = this.compute(node, depth);
    const ok = result !== undefined && !tooLong(result.v) ? result : undefined;
    this.memo.set(node, ok ?? null);
    return ok;
  }

  private compute(n: PyNode, d: number): Const | undefined {
    switch (n.type) {
      case 'string': {
        const v = stringValue(n);
        return v === undefined ? undefined : { v, decoded: false, folded: false };
      }
      case 'concatenated_string': {
        let v = '';
        for (const part of n.children) {
          const s = part.type === 'string' ? stringValue(part) : undefined;
          if (s === undefined) return undefined;
          v += s;
        }
        return { v, decoded: false, folded: false };
      }
      case 'integer': {
        const v = integerValue(n.text ?? '');
        return v === undefined ? undefined : { v, decoded: false, folded: false };
      }
      case 'unary_operator': {
        const a = asNumber(this.value(field(n, 'argument'), d + 1));
        if (a === undefined) return undefined;
        const v = n.op === '-' ? -a : n.op === '+' ? a : n.op === '~' ? ~a : undefined;
        return v === undefined ? undefined : { v, decoded: false, folded: true };
      }
      case 'binary_operator':
        return this.binary(n, d);
      case 'parenthesized_expression':
        return this.value(n.children[0], d + 1);
      case 'identifier': {
        const c = this.value(this.scope.constInit(n.text ?? ''), d + 1);
        return c === undefined ? undefined : { ...c, folded: true };
      }
      case 'list':
      case 'tuple': {
        const out: Scalar[] = [];
        let decoded = false;
        let folded = false;
        for (const e of n.children) {
          if (e.type === 'comment') continue;
          const c = this.value(e, d + 1);
          if (c === undefined || !isScalar(c.v)) return undefined;
          out.push(c.v);
          decoded ||= c.decoded;
          folded ||= c.folded;
        }
        return { v: out, decoded, folded };
      }
      case 'subscript':
        return this.subscript(n, d);
      case 'call':
        return this.call(n, d);
      default:
        return undefined;
    }
  }

  private binary(n: PyNode, d: number): Const | undefined {
    const a = this.value(field(n, 'left'), d + 1);
    const b = a === undefined ? undefined : this.value(field(n, 'right'), d + 1);
    if (a === undefined || b === undefined) return undefined;
    const decoded = a.decoded || b.decoded;
    const op = n.op ?? '';
    if (typeof a.v === 'string' && typeof b.v === 'string' && op === '+') return { v: a.v + b.v, decoded, folded: true };
    if (op === '*' && (typeof a.v === 'string' || typeof b.v === 'string')) {
      const [s, k] = typeof a.v === 'string' ? [a.v, b.v] : [b.v, a.v];
      if (typeof s !== 'string' || typeof k !== 'number' || !Number.isInteger(k) || k < 0 || k * s.length > MAX_STRING) return undefined;
      return { v: s.repeat(k), decoded, folded: true };
    }
    if (Array.isArray(a.v) && Array.isArray(b.v) && op === '+') return { v: [...(a.v as Scalar[]), ...(b.v as Scalar[])], decoded, folded: true };
    if (typeof a.v !== 'number' || typeof b.v !== 'number') return undefined;
    const v = numeric(op, a.v, b.v);
    return v === undefined ? undefined : { v, decoded, folded: true };
  }

  private subscript(n: PyNode, d: number): Const | undefined {
    const target = this.value(field(n, 'value'), d + 1);
    const index = field(n, 'subscript');
    if (target === undefined || typeof target.v === 'number' || index === undefined) return undefined;
    const seq = target.v;
    if (index.type === 'slice') {
      // T-B5: whitespace is removed first; adjacent \s* around optional groups backtrack quadratically.
      const slice = (index.text ?? '').replace(/\s+/g, '');
      const m = slice.length > 64 ? null : /^(-?\d+)?:(-?\d+)?(?::(-?\d+)?)?$/.exec(slice);
      if (m === null) return undefined;
      const step = m[3] === undefined ? 1 : Number(m[3]);
      if (step === -1 && m[1] === undefined && m[2] === undefined) {
        const v = typeof seq === 'string' ? [...seq].reverse().join('') : [...seq].reverse();
        return { v, decoded: true, folded: true };
      }
      if (step !== 1) return undefined;
      const from = m[1] === undefined ? undefined : Number(m[1]);
      const to = m[2] === undefined ? undefined : Number(m[2]);
      return { v: seq.slice(from, to), decoded: target.decoded, folded: true };
    }
    const i = asNumber(this.value(index, d + 1));
    if (i === undefined || !Number.isInteger(i)) return undefined;
    const v = seq.at(i);
    return v === undefined ? undefined : { v, decoded: target.decoded, folded: true };
  }

  private call(n: PyNode, d: number): Const | undefined {
    const fn = field(n, 'function');
    const args = field(n, 'arguments');
    const pos = positional(args);
    const arg = (i: number): Const | undefined => this.value(pos[i], d + 1);
    const ref = this.resolve(fn);
    const name = ref === undefined ? undefined : qualified(ref);

    if (ref?.kind === 'global') {
      switch (name) {
        case 'chr': {
          const c = asNumber(arg(0));
          return c !== undefined && Number.isInteger(c) && c >= 0 && c <= 0x10ffff ? { v: String.fromCodePoint(c), decoded: true, folded: true } : undefined;
        }
        case 'str': {
          const s = asString(arg(0));
          return s === undefined || pos.length > 1 ? undefined : { v: s, decoded: arg(0)?.decoded ?? false, folded: true };
        }
        case 'bytes':
        case 'bytearray': {
          const list = arg(0)?.v;
          if (!Array.isArray(list)) return undefined;
          const codes = list as Scalar[];
          if (codes.some((x) => typeof x !== 'number' || x < 0 || x > 255)) return undefined;
          return { v: String.fromCharCode(...(codes as number[])), decoded: true, folded: true };
        }
        case 'reversed': {
          const v = arg(0)?.v;
          if (v === undefined || typeof v === 'number') return undefined;
          return { v: typeof v === 'string' ? [...v].reverse() : [...v].reverse(), decoded: true, folded: true };
        }
        case 'list': {
          const v = arg(0)?.v;
          return typeof v === 'string' ? { v: [...v], decoded: arg(0)?.decoded ?? false, folded: true } : undefined;
        }
        case 'int': {
          const s = asString(arg(0));
          const base = pos.length > 1 ? asNumber(arg(1)) : 10;
          if (s === undefined || base === undefined) return undefined;
          const v = Number.parseInt(s.replace(/^0[xob]/i, ''), base);
          return Number.isSafeInteger(v) ? { v, decoded: false, folded: true } : undefined;
        }
        default:
          break;
      }
    }
    const decoder = name === undefined ? undefined : DECODERS[name];
    if (decoder !== undefined) {
      const s = asString(arg(0));
      const v = s === undefined ? undefined : decoder(s, asString(arg(1)) ?? asString(this.value(keyword(args, 'encoding'), d + 1)));
      return v === undefined ? undefined : { v, decoded: true, folded: true };
    }

    // Methods on folded strings: sep.join(...), b.decode(), s.replace(...), ...
    if (fn?.type !== 'attribute') return undefined;
    const method = field(fn, 'attribute')?.text;
    const target = this.value(field(fn, 'object'), d + 1);
    if (target === undefined || typeof target.v !== 'string' || method === undefined) return undefined;
    const s = target.v;
    const out = (v: Value | undefined, decoded = target.decoded): Const | undefined =>
      v === undefined ? undefined : { v, decoded, folded: true };
    switch (method) {
      case 'join': {
        const items = arg(0);
        if (items === undefined) return undefined;
        const list = typeof items.v === 'string' ? [...items.v] : Array.isArray(items.v) ? (items.v as Scalar[]) : undefined;
        if (list === undefined || list.some((x) => typeof x !== 'string')) return undefined;
        return out(list.join(s), target.decoded || items.decoded);
      }
      case 'decode': {
        const enc = (asString(arg(0)) ?? 'utf-8').toLowerCase().replace(/[-_]/g, '');
        if (enc === 'utf8') return out(Buffer.from(s, 'latin1').toString('utf8'));
        return enc === 'latin1' || enc === 'ascii' || enc === 'iso88591' ? out(s) : undefined;
      }
      case 'encode':
        return out(Buffer.from(s, 'utf8').toString('latin1'));
      case 'replace': {
        const from = asString(arg(0));
        const to = asString(arg(1));
        return from === undefined || to === undefined || from === '' || pos.length > 2 ? undefined : out(s.split(from).join(to));
      }
      case 'upper':
        return out(s.toUpperCase());
      case 'lower':
        return out(s.toLowerCase());
      case 'strip':
        return pos.length === 0 ? out(s.trim()) : undefined;
      case 'split': {
        if (pos.length === 0) return out(s.split(/\s+/).filter((x) => x !== ''));
        const sep = asString(arg(0));
        return sep === undefined || sep === '' ? undefined : out(s.split(sep));
      }
      default:
        return undefined;
    }
  }
}

const isOrdCall = (n: PyNode | undefined): boolean => n?.type === 'call' && field(n, 'function')?.text === 'ord';

/** Analyzes one file with a loaded parser. Never executes it. */
export function analyzePythonWith(parser: Parser, source: string, maxAstDepth: number): Hit[] {
  return analyzePythonFacts(parser, source, maxAstDepth).hits;
}

export function analyzePythonFacts(parser: Parser, source: string, maxAstDepth: number): CodeFacts {
  const tree = parser.parse(source);
  if (tree === null) return { hits: [{ issue: 'py.parse-error' }], caps: [] };
  try {
    const built = buildTree(tree, source, maxAstDepth);
    const analysis = new Analysis(source);
    if (built.errorLine !== undefined) analysis.hit('py.parse-error', { ...built.root, line: built.errorLine }, '');
    if (built.tooDeep !== undefined) analysis.hit('py.too-deep', built.tooDeep);
    try {
      analysis.run(built.nodes);
    } catch (e) {
      if (!(e instanceof RangeError)) throw e;
      analysis.hit('py.too-deep', undefined, '');
    }
    return { hits: analysis.result(), caps: analysis.capabilities() };
  } finally {
    tree.delete();
  }
}

export async function analyzePython(source: string, maxAstDepth: number): Promise<Hit[]> {
  return analyzePythonWith(await pythonParser(), source, maxAstDepth);
}
