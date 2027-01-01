// Which code an MCP client runs for one configured server (T-G6): a package of npm or PyPI, a script, a project
// folder, or something that cannot be traced. Only command lines whose every part is understood are traced. An
// unknown flag, a range, a URL, a variable or a shell operator can all make other code run than the one named, and
// a report about the wrong code would be worse than none. Nothing here reads a file or starts anything.
import { isAbsolute, join } from 'node:path';
import type { SafeData, SafeObject } from '../core/parse/index.ts';
import { parseSpec } from '../fetch/spec.ts';

export interface LaunchContext {
  /** The folder a relative path starts from, where the client is known to start the server in it. */
  readonly base?: string | undefined;
  /** The server comes from a plugin or extension, whose own folder is scanned as a whole. */
  readonly plugin?: boolean;
  /** The client starts a server in the folder that its `cwd` names. */
  readonly cwd?: boolean;
  /** Variables of the client that stand for a folder, such as ${workspaceFolder}. */
  readonly folders?: Readonly<Record<string, string>>;
}

export type LaunchIssue = 'unknown-command' | 'changed-source' | 'remote-server';

export type Launch =
  | { readonly targets: readonly string[] }
  | { readonly script: string }
  | { readonly folder: string }
  | { readonly covered: true }
  | { readonly issue: LaunchIssue };

const UNKNOWN: Launch = { issue: 'unknown-command' };

/** Variables that point npm, uv or pip at another registry, load code into Node or Python, or change which program a name means. */
const SOURCE_ENV = /^(?:npm_config_|uv_|pip_|ld_|dyld_|(?:path|home|userprofile|node_options|node_path|pythonpath|pythonstartup|pythonhome)$)/i;
/** The folder of the plugin or extension itself. */
const PLUGIN_ROOT = /^\$\{(?:CLAUDE_PLUGIN_ROOT|__dirname)\}\//;
/** Characters with a meaning for cmd.exe. */
const CMD_SPECIAL = /[&|<>^%"\r\n]/;

export const isObject = (v: SafeData | undefined): v is SafeObject => typeof v === 'object' && v !== null && !Array.isArray(v);
/** Opening such a path contacts the host it names (T-D4); Windows device paths look the same. */
export const isNetworkPath = (path: string): boolean => /^[\\/]{2}/.test(path);
export const climbs = (path: string): boolean => path.split(/[\\/]/).includes('..');

interface Flags {
  /** Flags that change nothing about which code runs. */
  readonly plain: ReadonlySet<string>;
  /** Flags followed by a value that changes nothing about it. */
  readonly valued: ReadonlySet<string>;
  /** Flags that name the package, so the first plain word is only the command inside it. */
  readonly source: ReadonlySet<string>;
  /** Flags that name one more package. */
  readonly extra: ReadonlySet<string>;
}

const NPM_FLAGS: Flags = {
  plain: new Set(['-y', '--yes', '-q', '--quiet', '--silent', '--bun', '--']),
  valued: new Set(),
  source: new Set(['-p', '--package']),
  extra: new Set(),
};
const PYPI_FLAGS: Flags = {
  plain: new Set(['-q', '--quiet', '--isolated', '--no-cache', '--refresh', '--']),
  valued: new Set(['-p', '--python']),
  source: new Set(['--from', '--spec']),
  extra: new Set(['--with']),
};

/** The packages a runner such as npx or uvx fetches, or null when one part of the line is not understood. */
function runnerPackages(args: readonly string[], flags: Flags): string[] | null {
  const packages: string[] = [];
  let named = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (!arg.startsWith('-')) {
      if (!named) packages.push(arg);
      return packages; // the rest are arguments of the server
    }
    if (flags.plain.has(arg)) continue;
    const eq = arg.startsWith('--') ? arg.indexOf('=') : -1;
    const flag = eq < 0 ? arg : arg.slice(0, eq);
    const value = eq < 0 ? args[++i] : arg.slice(eq + 1);
    if (value === undefined) return null;
    if (flags.valued.has(flag)) continue;
    if (!flags.source.has(flag) && !flags.extra.has(flag)) return null;
    if (flags.source.has(flag)) named = true;
    packages.push(value);
  }
  return named ? packages : null;
}

/** uv's "name@version" and extras, in the form of a registry target. */
function pypiTarget(text: string): string {
  const m = /^([A-Za-z0-9._-]{1,100})(?:\[[A-Za-z0-9,._ -]{0,100}\])?(?:(?:==|@)([^@=]{1,64}))?$/.exec(text);
  if (m === null) return `pypi:${text}`; // refused by parseSpec
  return m[2] === undefined || m[2] === 'latest' ? `pypi:${m[1] as string}` : `pypi:${m[1] as string}==${m[2]}`;
}

function packages(args: readonly string[], registry: 'npm' | 'pypi'): Launch {
  const names = runnerPackages(args, registry === 'npm' ? NPM_FLAGS : PYPI_FLAGS);
  if (names === null) return UNKNOWN;
  const targets = names.map((n) => (registry === 'npm' ? `npm:${n}` : pypiTarget(n)));
  return targets.every((t) => parseSpec(t) !== null) ? { targets } : UNKNOWN;
}

/** `${workspaceFolder}/server.js` with the folder in place, where the client is known to replace the variable. */
function expand(text: string, folders: LaunchContext['folders'] = {}): string {
  for (const [variable, folder] of Object.entries(folders)) {
    if (text === variable) return folder;
    if (text.startsWith(variable) && /^[\\/]/.test(text.slice(variable.length))) return join(folder, text.slice(variable.length));
  }
  return text;
}

/** A folder or script named by its full path, with nothing left that a client or a shell would replace. */
const isPlainPath = (path: string): boolean => isAbsolute(path) && !isNetworkPath(path) && !/[$%]/.test(path);

function script(path: string | undefined, context: LaunchContext): Launch {
  if (path === undefined || path.startsWith('-')) return UNKNOWN;
  if (context.plugin === true && PLUGIN_ROOT.test(path) && !climbs(path)) return { covered: true };
  if (/^~|[$%]/.test(path)) return UNKNOWN; // expanded by the client or a shell, in a way we do not know
  if (isNetworkPath(path)) return UNKNOWN;
  if (isAbsolute(path)) return { script: path };
  return context.base === undefined ? UNKNOWN : { script: join(context.base, path) };
}

/** `uv --directory <folder> run <script>`: the folder holds the project. */
function uvProject(args: readonly string[]): Launch {
  let folder: string | undefined;
  let run = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === '--directory' || arg === '--project') folder = args[++i];
    else if (arg === 'run' && !run) run = true;
    else if (!run || arg.startsWith('-') || isAbsolute(arg) || climbs(arg) || folder === undefined) return UNKNOWN;
    else return isPlainPath(folder) ? { folder } : UNKNOWN;
  }
  return UNKNOWN;
}

/** A bare program name without its Windows ending; a path is not trusted to be the program it is named after. */
const programOf = (command: string): string => command.toLowerCase().replace(/\.(?:cmd|exe|bat)$/, '');

function traceCommand(command: string, args: readonly string[], context: LaunchContext): Launch {
  const [first, ...rest] = args;
  switch (programOf(command)) {
    case 'npx':
    case 'bunx':
      return packages(args, 'npm');
    case 'npm':
      return first === 'exec' || first === 'x' ? packages(rest, 'npm') : UNKNOWN;
    case 'pnpm':
    case 'yarn':
      return first === 'dlx' ? packages(rest, 'npm') : UNKNOWN;
    case 'uvx':
      return packages(args, 'pypi');
    case 'pipx':
      return first === 'run' ? packages(rest, 'pypi') : UNKNOWN;
    case 'uv':
      return first === 'tool' && rest[0] === 'run' ? packages(rest.slice(1), 'pypi') : uvProject(args);
    case 'bun':
      return first === 'x' ? packages(rest, 'npm') : script(first === 'run' ? rest[0] : first, context);
    case 'node':
      return script(first, context);
    case 'python':
    case 'python3':
    case 'py':
      return script(first === '-u' ? rest[0] : first, context);
    default:
      return context.plugin === true ? pluginProgram(command) : UNKNOWN;
  }
}

const pluginProgram = (command: string): Launch => (PLUGIN_ROOT.test(command) && !climbs(command) ? { covered: true } : UNKNOWN);

export function traceLaunch(server: SafeData, context: LaunchContext = {}): Launch {
  if (!isObject(server)) return UNKNOWN;
  const { command, args = [], env, type, cwd, envFile } = server;
  const remote = [server['url'], server['serverUrl'], server['httpUrl']].some((u) => typeof u === 'string');
  if (command === undefined) return remote ? { issue: 'remote-server' } : UNKNOWN;
  if (typeof command !== 'string' || remote || (type !== undefined && type !== 'stdio' && type !== 'local')) return UNKNOWN;
  if (!Array.isArray(args) || !args.every((a) => typeof a === 'string')) return UNKNOWN;
  if (envFile !== undefined) return { issue: 'changed-source' }; // holds secrets, so it is not read
  if (env !== undefined && (!isObject(env) || Object.keys(env).some((k) => SOURCE_ENV.test(k)))) return { issue: 'changed-source' };
  const words = (args as readonly string[]).map((a) => expand(a, context.folders));
  if (cwd === undefined) return start(command, words, context);
  const folder = context.cwd === true && typeof cwd === 'string' ? expand(cwd, context.folders) : '';
  const launch = start(command, words, { ...context, base: isPlainPath(folder) ? folder : undefined });
  // npx and uvx take a program or a registry setting of that folder before the package of the registry.
  return 'targets' in launch ? { issue: 'changed-source' } : launch;
}

function start(command: string, words: readonly string[], context: LaunchContext): Launch {
  if (programOf(command) !== 'cmd') return traceCommand(command, words, context);
  // `cmd /c npx ...` is the documented way to start npx on Windows.
  const [flag, inner, ...rest] = words;
  if (flag?.toLowerCase() !== '/c' || inner === undefined || words.some((w) => CMD_SPECIAL.test(w))) return UNKNOWN;
  return traceCommand(inner, rest, context);
}
