// What a package's code can do (T-E15): reach the network, run programs, read credentials, set up
// persistence, change an MCP client's config (how an MCP server is set up, so an MCP server declares it). Detected by capability, not by signature, and later compared with what the package
// claims. Text patterns over string values and shell lines only; nothing is ever executed.
// T-B5: every regex is linear: alternations of fixed words, bounded repetition, no nested quantifiers.
// Long text is matched in overlapping windows, so padding cannot push a pattern out of view.

import { TOKEN_COMMANDS } from '../text/shell.ts';

export const CAPABILITIES = ['network', 'exec', 'secrets', 'persistence', 'mcp-config'] as const;
export type Capability = (typeof CAPABILITIES)[number];

export interface CapEvidence {
  readonly cap: Capability;
  readonly line?: number;
  readonly excerpt?: string;
  /**
   * Persistence and MCP configs only (T-E15): the file names the path but neither changes files nor runs
   * commands, or a shell comment names it.
   */
  readonly mention?: boolean;
}

/**
 * T-E15: calls that change files, by the name of the function or method on any object: write*, output*,
 * copy* (not a bare copy(), which copies dicts), rename*, move*, symlink*, truncate*, dump*, save*, folder
 * creation, fs-extra's ensure*, and the Windows registry. Broad on purpose: a match keeps a named
 * persistence path a block. A bare append or replace is left out (lists and strings).
 */
export const MODIFY_CALL =
  /^(?:write|appendFile|output|copy(?=\w)|rename|move|symlink|hardlink|truncate|dump|save|mkdir|makedirs|createWriteStream|ensure(?:File|Link|Symlink|Dir)|SetValue|CreateKey|(?:cp|cpSync|mv|touch|link|linkSync|link_to|symlink_to)$)/;

/** Evidence excerpts are cut here; output sanitization cuts them further (T-G1). */
export const CAP_EXCERPT = 160;

/** Window size and overlap for long text; every pattern match is far shorter than the overlap. */
const WINDOW = 4000;
const OVERLAP = 400;

function someWindow(s: string, re: RegExp): boolean {
  if (s.length <= WINDOW) return re.test(s);
  for (let i = 0; i < s.length; i += WINDOW - OVERLAP) {
    if (re.test(s.slice(i, i + WINDOW))) return true;
  }
  return false;
}

/**
 * Credential stores: SSH, cloud and package-manager tokens, browser logins and cookies, keychains,
 * wallets, the environment of a process. A dot folder needs a path separator or ~ before it (a bare
 * ".aws" is as likely a CSS class); path pieces are joined before they get here. Public keys are not secrets.
 */
/**
 * Credential stores. In ~/.ssh only the keys count: the client config and known_hosts hold no secret, and
 * authorized_keys is persistence (below).
 */
const SECRET_PATH =
  /[\\/~\s]\.ssh(?![\w-]|[\\/](?:config|known_hosts|authorized_keys)(?![\w.-]))|[\\/~\s]\.aws(?![\w-]|\\?\.\w|[\\/]config(?![\w.-]))|[\\/~\s]\.(?:gnupg|kube|azure|npmrc|netrc|pypirc|git-credentials|password-store)(?![\w-]|\\?\.\w)|^\.(?:npmrc|netrc|pypirc|git-credentials)$|\.docker[\\/]config\.json|\bid_(?:rsa|dsa|ecdsa|ed25519)\b(?!\.pub)|\.config[\\/](?:gcloud|gh[\\/]hosts\.yml)|(?:^|[\\/])login data$|[\\/]cookies(?:\.sqlite)?$|[\\/]keychains?[\\/]|\.keychain(?:-db)?\b|\bwallet\.dat\b|[\\/](?:metamask|exodus|electrum)\b|\/proc\/(?:self|\d{1,7}|\$\$)\/environ\b/i;

/**
 * Persistence: shell profiles, scheduled tasks, login items and services, SSH authorized keys, git
 * hooks, and the settings of agents (a changed agent config survives the session, T-E15).
 */
const PERSISTENCE =
  /[\\/~]\.(?:bashrc|bash_profile|bash_login|zshrc|zprofile|zshenv|zlogin|profile|kshrc|cshrc|tcshrc)(?![\w-])|(?:>{1,2}\s{0,5}|\btee\s{1,5}(?:-a\s{1,5})?)\.(?:bashrc|bash_profile|bash_login|zshrc|zprofile|zshenv|zlogin|profile|kshrc|cshrc|tcshrc)(?![\w-])|\bcrontab\b|[\\/]cron\.(?:d|daily|hourly|weekly|monthly)\b|[\\/]spool[\\/]cron\b|\blaunch(?:agents|daemons)\b|systemd[\\/]user\b|\.config[\\/]autostart\b|start menu[\\/]programs[\\/]startup\b|currentversion[\\/]{1,2}run(?:once)?\b|\bauthorized_keys\b|\.git[\\/]hooks\b|(?:(?:site|dist)-packages|\bpython3?(?:\.\d{1,2})?)[\\/](?:site|user)customize\.py\b|\.claude[\\/]settings(?:\.local)?\.json\b|\bmicrosoft\.powershell_profile\.ps1\b|\$profile\b|\bschtasks\b|\blaunchctl\s{1,10}(?:load|bootstrap)\b|\bsystemctl\s{1,10}--user\s{1,10}enable\b/i;

/** The config files of MCP clients: an entry there starts an MCP server with the client (T-E15). */
const MCP_CONFIG = /(?:^|[\\/])\.mcp\.json\b|\bclaude_desktop_config\.json\b|\.cursor[\\/]mcp\.json\b/i;

/** Capabilities that a path only names unless the code acts on it (T-E15). */
export const PATH_CAPS: ReadonlySet<Capability> = new Set<Capability>(['persistence', 'mcp-config']);

/** A shell comment line: what it names, it does not run. */
const SHELL_COMMENT = /^\s{0,200}#/;

/**
 * A network tool named anywhere in a shell line: behind a path, a prefix (nohup, VAR=x, if), inside
 * `bash -c "..."` or `powershell -Command "..."`. Package managers are left out on purpose.
 */
const SHELL_NETWORK =
  /(?<![\w.-])(?:curl|wget|nc|ncat|netcat|socat|ssh|scp|sftp|rsync|ftp|telnet|aria2c|iwr|irm|invoke-webrequest|invoke-restmethod|net\.webclient|downloadstring|downloadfile)(?![\w-])/i;

/** `env` / `printenv` / `set` / `export -p` alone: prints every environment variable, tokens included. */
const SHELL_ENV_DUMP =
  /(?:^|[|;&(`])\s{0,10}(?:env|printenv|set|(?:export|declare)\s{1,5}-[px]|get-childitem\s{1,5}env:|gci\s{1,5}env:|dir\s{1,5}env:)\s{0,10}(?:$|[|>;&)`])/i;

/**
 * autoconf's `(set) 2>&1 | sed ...`: configure scripts list variable names this way to cache their results. Piped
 * into a local text tool, the dump stays on the machine; a network tool on the line still counts (SHELL_NETWORK).
 */
const AUTOCONF_SET = /\(set\)\s{0,5}2>&1\s{0,5}\|\s{0,5}(?:sed|grep|sort|tr|awk)(?![\w-])/;

/**
 * A command that prints a stored token (`TOKEN_COMMANDS`): the token comes out where the agent, or anything, can
 * take it. Not one inside a command substitution (`-H "Authorization: Bearer $(gcloud auth print-access-token)"`,
 * `GH_TOKEN=$(gh auth token)`), which hands the token to the command that uses it; the shell rules flag one sent away.
 */
const SHELL_TOKEN_READ = new RegExp(
  String.raw`\b(?:${TOKEN_COMMANDS.map((t) => t.source).join('|')})(?<!(?:\$\(|\`)[^)\`]{0,150})`,
  'i',
);

/** Capabilities shown by one string value (a path or a command fixed in code). */
export function pathCapabilities(value: string): Capability[] {
  const caps: Capability[] = [];
  if (someWindow(value, SECRET_PATH)) caps.push('secrets');
  if (someWindow(value, PERSISTENCE)) caps.push('persistence');
  if (someWindow(value, MCP_CONFIG)) caps.push('mcp-config');
  return caps;
}

/**
 * Capabilities of shell text, line by line: the first evidence of each, with its 1-based line.
 * With `pathsOnly` (code in other languages), only paths count, not shell commands. A persistence or MCP
 * config path in a comment line is only named (T-E15); a later line that is not a comment replaces it.
 */
export function shellCapabilities(text: string, pathsOnly = false): CapEvidence[] {
  const found = new Map<Capability, CapEvidence>();
  const note = (cap: Capability, line: number, excerpt: string, comment = false): void => {
    const known = found.get(cap);
    if (known !== undefined && (known.mention !== true || comment)) return;
    const e: { -readonly [K in keyof CapEvidence]: CapEvidence[K] } = { cap, line, excerpt: excerpt.trim().slice(0, CAP_EXCERPT) };
    if (comment) e.mention = true;
    found.set(cap, e);
  };
  let lineNo = 0;
  for (let start = 0; start <= text.length; ) {
    let end = text.indexOf('\n', start);
    if (end === -1) end = text.length;
    lineNo++;
    const line = text.slice(start, end);
    start = end + 1;
    if (line.trim() === '') continue;
    if (!pathsOnly && someWindow(line, SHELL_NETWORK)) note('network', lineNo, line);
    const network = !pathsOnly && someWindow(line, SHELL_NETWORK);
    const dump = someWindow(line, SHELL_ENV_DUMP) && (network || !AUTOCONF_SET.test(line));
    if (!pathsOnly && (dump || someWindow(line, SHELL_TOKEN_READ))) note('secrets', lineNo, line);
    const comment = SHELL_COMMENT.test(line);
    for (const cap of pathCapabilities(line)) note(cap, lineNo, line, comment && PATH_CAPS.has(cap));
  }
  return [...found.values()];
}
