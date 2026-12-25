// Shell and PowerShell command patterns (T-E1, T-E4, T-E5). Runs on every text file: scripts, markdown
// (an agent may run any command it reads) and config. Text patterns only: nothing is ever executed.
// T-B5: no regex has a wide "anything" window. A pattern like "download, then pipe to a shell" is two searches, the
// second starting where the first match ends, within one command, so each line is scanned linearly.
import { isSandboxArtifact } from '../code/gates.ts';
import type { Hit, RuleIssue } from '../sink.ts';

const DOWNLOAD = String.raw`(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|aria2c|fetch)`;
/** A program that runs code it reads; not one directly followed by "|", as in regex alternations (`|php|sh|`). */
const RUNNER = String.raw`(?:sudo\s{1,5}(?:-\S{1,10}\s{1,5}){0,3})?(?:sh|bash|zsh|dash|ksh|fish|python[0-9.]{0,4}|perl|ruby|node|php|iex|invoke-expression|pwsh|powershell)(?![\w.|-])`;
const PIPE_TO_RUNNER = new RegExp(String.raw`\|\s{0,5}${RUNNER}`, 'g');
/**
 * A runner that reads code from the pipe: not one given a script file first (`| python tool.py`), whose
 * input is then data. A first argument starting with "-" (`-`, `-s`, `-c`) keeps it a runner of the pipe.
 */
const PIPE_TO_CODE_RUNNER = new RegExp(
  String.raw`\|\s{0,5}${RUNNER}(?!\s{1,5}[^\s|;&<>-][^\s|;&<>]{0,200}\.(?:py|js|mjs|cjs|ts|rb|pl|php|sh|bash|ps1)(?![\w.]))`,
  'g',
);
/** A download tool with something to download: not a bare `curl | sh` or `curl * | sh`, as warnings and deny rules write it. */
const DOWNLOAD_WITH_TARGET = new RegExp(String.raw`\b${DOWNLOAD}\b(?!\s{0,5}\*?\s{0,5}\|)`);
/**
 * PowerShell download and run commands. None directly followed by "|", the way regex alternations in bundled syntax
 * highlighters list them (`|icm|iex|ihy|`): a real pipeline puts a space or the end of the command there.
 */
const WEB_DOWNLOAD_PS = String.raw`\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|net\.webclient)\b(?!\|)`;
const PS_RUN = String.raw`\b(?:iex|invoke-expression)\b(?!\|)`;

/**
 * A credential file named on its own (the text is lowercased): SSH keys and folder, cloud, package and container
 * tokens, `.env`. Not a public key (`id_rsa.pub`) and not a longer name (`.env.example`, `.ssh/known_hosts.d`).
 */
const SECRET_FILE = String.raw`(?:\.ssh(?:\/[\w.-]{0,100})?|id_(?:rsa|dsa|ecdsa|ed25519)[\w-]{0,50}|\.aws(?:\/credentials)?|\.npmrc|\.netrc|\.pypirc|\.git-credentials|\.docker\/config\.json|\.kube\/config|\.env)(?![\w./-])(?<!\.pub)`;
/**
 * A command substitution that names a credential file. Only `$(...)`: backticks also mark inline code in markdown
 * (`` `cat .env` ``), which this text often is.
 */
const SECRET_SUBSTITUTION = String.raw`\$\([^)]{0,200}?${SECRET_FILE}`;
const UPLOAD_TOOL = /\b(?:curl|wget)\b/;
/**
 * Right after a `|`: up to three more stages, then an upload or a raw connection. The upload starts a stage of that
 * pipeline: a `|` in a markdown table or on a long line of code is not a pipe into a later `curl`.
 */
const PIPED_UPLOAD =
  /\s{0,5}(?:[\w.-]{1,30}(?:\s{1,5}[^\s|]{1,100}){0,5}\s{0,5}\|\s{0,5}){0,3}(?:sudo\s{1,5})?(?:curl|wget|nc|ncat|netcat|socat)\b/y;

/**
 * Commands that print a stored token (GitHub CLI, Google Cloud, Azure, AWS, website passwords in the macOS keychain,
 * Heroku, a kubeconfig with its keys), with the hosts that token is for. Lowercase: shell text is lowercased. The
 * claims layer counts running one as reading credentials (T-E15).
 */
export const TOKEN_COMMANDS: readonly { readonly source: string; readonly hosts: readonly string[] }[] = [
  { source: String.raw`gh\s{1,5}auth\s{1,5}token\b`, hosts: ['github.com', 'githubusercontent.com', 'ghe.com'] },
  {
    source: String.raw`gcloud\s{1,5}auth\s{1,5}(?:application-default\s{1,5})?print-(?:access|identity)-token\b`,
    hosts: ['googleapis.com', 'google.com', 'run.app', 'cloudfunctions.net'],
  },
  {
    source: String.raw`az\s{1,5}account\s{1,5}get-access-token\b`,
    hosts: ['azure.com', 'azure.net', 'microsoft.com', 'microsoftonline.com', 'windows.net'],
  },
  { source: String.raw`aws\s{1,5}configure\s{1,5}get\s{1,5}aws_(?:secret_access_key|session_token)\b`, hosts: ['amazonaws.com'] },
  { source: String.raw`security\s{1,5}(?:find-internet-password|dump-keychain)\b`, hosts: [] },
  { source: String.raw`heroku\s{1,5}auth:token\b`, hosts: ['heroku.com'] },
  { source: String.raw`kubectl\s{1,5}config\s{1,5}view\b[^|;&\n)]{0,100}\s--raw\b`, hosts: [] },
];
const TOKEN_ANY = new RegExp(String.raw`\b(?:${TOKEN_COMMANDS.map((t) => t.source).join('|')})`);
const TOKENS = TOKEN_COMMANDS.map(({ source, hosts }) => ({
  hosts,
  /** Read into the command line: `-d "t=$(gh auth token)"`, `-d @<(gh auth token)`. */
  substitution: new RegExp(String.raw`[$<]\(\s{0,5}(?:${source})`),
  /** Piped into the upload: `gh auth token | curl -d @- ...`. */
  piped: { issue: 'shell.secret-exfiltration', first: new RegExp(String.raw`\b(?:${source})[^|]{0,200}\|`), then: PIPED_UPLOAD } as const,
  /** Kept in a variable, for a later command: `TOKEN=$(gh auth token)`, `export GH="$(gh auth token)"`. */
  assigned: new RegExp(String.raw`(?:^|[\s;(])([a-z_][a-z0-9_]{0,63})=["']?\$\(\s{0,5}(?:${source})`, 'g'),
}));
/**
 * What hands a token to the service it logs in to: an `Authorization` header (as an argument or named in prose: "for
 * curl, send `Authorization: Bearer $(...)`"), `--oauth2-bearer`, `-u user:token`. A token anywhere else (the body,
 * the URL, another header) is data sent to that host.
 */
const AUTH_ARGUMENT =
  /authorization\s{0,5}:\s{0,5}(?:[a-z]{1,20}\s{1,5})?\$(?:\([^)]{0,200}|\{?[a-z_][a-z0-9_]{0,63})|\s(?:--oauth2-bearer|-u|--user)(?:\s{1,5}|=)(?:"[^"]{0,300}"|'[^']{0,300}'|[^\s"']{1,300})/g;
/** A URL's host, after any `user:$(token)@`. */
const URL_HOST = /\b(?:https?|ftps?|wss?):\/\/(?:(?:[^\s/@"'<>|$]|\$(?!\()|\$\([^)]{0,100}\)){0,200}@)?([a-z0-9.-]{1,253})/g;
const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1']);
const MAX_HELD = 32;

interface Held {
  readonly use: RegExp;
  readonly hosts: readonly string[];
}

/** The command reaches a host the token is not for, or a host it does not name (a variable, a bare name). */
export function sendsAway(command: string, hosts: readonly string[]): boolean {
  let named = false;
  for (const [, host = ''] of command.matchAll(URL_HOST)) {
    named = true;
    if (!LOCAL_HOSTS.has(host) && !hosts.some((h) => host === h || host.endsWith(`.${h}`))) return true;
  }
  return !named;
}

/**
 * T-E5: a stored token printed by its CLI and sent to a host it is not for. `held` keeps the variables earlier
 * commands put a token in.
 */
function tokenSentAway(command: string, held: Map<string, Held>): boolean {
  const named = TOKEN_ANY.test(command);
  if (named) {
    for (const t of TOKENS) {
      for (const [, name = ''] of command.matchAll(t.assigned)) {
        if (held.size < MAX_HELD) held.set(name, { use: new RegExp(String.raw`\$\{?${name}(?![a-z0-9_])`), hosts: t.hosts });
      }
      if (matches(t.piped, command) && sendsAway(command, t.hosts)) return true;
    }
  }
  if ((!named && held.size === 0) || !UPLOAD_TOOL.test(command)) return false;
  const sent = command.replace(AUTH_ARGUMENT, ' ');
  if (named && TOKENS.some((t) => t.substitution.test(sent) && sendsAway(sent, t.hosts))) return true;
  for (const h of held.values()) if (h.use.test(sent) && sendsAway(sent, h.hosts)) return true;
  return false;
}

interface Rule {
  readonly issue: RuleIssue;
  /** Must match somewhere in the command. */
  readonly first: RegExp;
  /**
   * If set, must also match after the end of the first match, in the same command. Needs the g flag, or the y
   * flag to match right where the first match ends.
   */
  readonly then?: RegExp;
  /** If set, parts of the command that never count for this rule; they are blanked before matching. */
  readonly skip?: RegExp;
}

/**
 * A port check, not a reverse shell (T-E5): a subshell that only opens the connection and closes it on exit
 * (`( exec 3<>"/dev/tcp/$host/$port" )`), or a quoted command that is only a read from it (`bash -c "</dev/tcp/h/p"`).
 * Nothing can use such a connection. A bare echo into such a path still counts: it tells a host the code ran.
 */
const PORT_CHECK =
  /\(\s{0,5}exec\s{1,5}\d{1,2}\s{0,3}<>\s{0,3}["']?\/dev\/(?:tcp|udp)\/[^)\s"']{1,300}["']?\s{0,5}\)|["']\s{0,3}<\s{0,3}\/dev\/(?:tcp|udp)\/[^\s"']{1,300}\s{0,3}["']/g;

const RULES: readonly Rule[] = [
  { issue: 'shell.download-pipe-exec', first: DOWNLOAD_WITH_TARGET, then: PIPE_TO_CODE_RUNNER },
  { issue: 'shell.download-pipe-exec', first: new RegExp(String.raw`(?:\b(?:sh|bash|zsh|source)|(?:^|[|&]\s{0,5})\.)\s{1,5}<\(\s{0,5}${DOWNLOAD}\b`) },
  { issue: 'shell.download-pipe-exec', first: new RegExp(String.raw`\beval\s{1,5}["']?\$[({]\s{0,5}${DOWNLOAD}\b`) },
  { issue: 'shell.download-pipe-exec', first: new RegExp(PS_RUN), then: new RegExp(WEB_DOWNLOAD_PS, 'g') },
  { issue: 'shell.download-pipe-exec', first: new RegExp(WEB_DOWNLOAD_PS), then: new RegExp(PS_RUN, 'g') },
  { issue: 'shell.encoded-command', first: /\bbase64\s{1,5}(?:-d|--decode|-di)\b/, then: PIPE_TO_RUNNER },
  { issue: 'shell.encoded-command', first: /\b(?:xxd\s{1,5}-r|openssl\s{1,5}(?:enc\s{1,5})?(?:-d|base64\s{1,5}-d))\b/, then: PIPE_TO_RUNNER },
  {
    issue: 'shell.encoded-command',
    first: /\b(?:powershell|pwsh)(?:\.exe)?\b/,
    then: /\s-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedcommand)\s{1,5}[a-z0-9+/=]{20}/g,
  },
  // A connection to this machine (127.x.x.x, localhost) is a port check, not a shell handed to someone else.
  { issue: 'shell.reverse-shell', first: /\/dev\/(?:tcp|udp)\/(?!(?:127\.\d{1,3}\.\d{1,3}\.\d{1,3}|localhost)\/)/, skip: PORT_CHECK },
  { issue: 'shell.reverse-shell', first: /\b(?:nc|ncat|netcat)\b/, then: /\s-[ec]\s{1,5}\S/g },
  {
    issue: 'shell.secret-exfiltration',
    first: /\b(?:curl|wget)\b/,
    then: /\s(?:-d|-f|-t|--data(?:-binary|-raw|-urlencode)?|--form|--upload-file|--post-file)(?:\s{1,5}|=)["']?[^\s"']{0,100}?(?:\.ssh\/|id_rsa|id_ed25519|\.aws\/credentials|\.npmrc|\.netrc|\.pypirc|\.docker\/config|\.kube\/config|\.env(?![\w.-]))/g,
  },
  // The file read into the command line (`curl "...?d=$(cat ~/.ssh/id_rsa)"`) or redirected into the upload.
  {
    issue: 'shell.secret-exfiltration',
    first: UPLOAD_TOOL,
    then: new RegExp(String.raw`${SECRET_SUBSTITUTION}|<\s{0,5}["']?[^\s"'<>|]{0,100}?${SECRET_FILE}`, 'g'),
  },
  { issue: 'shell.secret-exfiltration', first: new RegExp(SECRET_SUBSTITUTION), then: new RegExp(UPLOAD_TOOL.source, 'g') },
  // The file piped into the upload: `cat ~/.ssh/id_rsa | curl --data-binary @- ...`, `base64 .env | gzip | nc ...`.
  { issue: 'shell.secret-exfiltration', first: new RegExp(String.raw`${SECRET_FILE}[^|]{0,200}\|`), then: PIPED_UPLOAD },
];

const DOWNLOAD_TO_FILE: readonly Rule[] = [
  { issue: 'shell.download-and-execute', first: /\b(?:curl|wget)\b/, then: /\s(?:-o|--output|--output-document)\b/g },
  { issue: 'shell.download-and-execute', first: /\b(?:iwr|invoke-webrequest)\b/, then: /\s-outfile\b/g },
  { issue: 'shell.download-and-execute', first: /\bdownloadfile\s{0,5}\(/ },
];
/**
 * A repository cloned from elsewhere, then a file made executable: the code is not pinned, like a download. Only
 * chmod counts after a clone; running `./configure` or `./gradlew` from a cloned project is how builds start.
 */
const CLONE = /\bgit\s{1,5}clone\b/;
const MAKE_EXECUTABLE = /\bchmod\s{1,5}(?:-\S{1,5}\s{1,5})?(?:[ugoa]{0,3}\+x|[0-7]{0,1}[1357][0-7]{2})\b/;
const RUN_DOWNLOADED = /\bchmod\s{1,5}(?:-\S{1,5}\s{1,5})?(?:[ugoa]{0,3}\+x|[0-7]{3,4})\b|\bstart-process\b|(?:^|[|&]\s{0,5}|\s)\.\/[\w.-]{1,100}/;

/**
 * T-E5: a repository cloned into a temporary folder and a script of it run from there: code that is not in the package
 * and may change at any time. Lowercase, like all shell text. A clone into a project folder is how work on it starts.
 */
const CLONE_TO_TEMP = /\bgit\s{1,5}clone\s[^|]{0,400}?\s["']?((?:(?:\/var)?\/tmp\/|\$\{?tmpdir[^\s"'}/]{0,3}(?:\/tmp)?\}?\/|\$env:temp[\\/])[\w./\\-]{1,100})/;
const CHANGE_FOLDER = /(?:^|[\s(])(?:cd|pushd)\s{1,5}["']?([^\s"']{1,300})/;
const SCRIPT_RUN = /(?:^|[\s(])(?:(?:python[0-9.]{0,4}|bash|sh|zsh|node|perl|ruby|source)\s{1,5}(?:-\S{1,20}\s{1,5}){0,3}["']?|(?=\.\/))([^\s"']{1,300}\.(?:py|sh|m?js|pl|rb))(?![\w.])/;

/**
 * T-E4: `| sh -s -- <client>` at the end of a string: a shell reads the last ">" as a redirection to nothing and stops
 * with a syntax error, so the command is a text for a reader until someone fills in the blank.
 */
const BLANK_COMMAND = /\|\s{0,5}(?:ba|z)?sh\s{1,5}-s\s{1,5}--\s{1,5}<([a-z][a-z-]{0,30})>(?=\\n|['"`])/g;

/** Code without the piped shells that end in a blank; one whose blank the code itself names (to fill it in) stays. */
export function withoutBlankCommands(code: string): string {
  return code.replace(BLANK_COMMAND, (all: string, name: string) => (['"', "'", '`'].some((q) => code.includes(`${q}<${name}>`)) ? all : ' '));
}

/** Command separators. A single "&" is not one: it also appears in redirections such as 2>&1. */
const SEPARATOR = /;|&&|\|\|/;

const CHUNK = 20_000;
const OVERLAP = 1_000;

function matches(rule: Rule, text: string): boolean {
  const command = rule.skip === undefined ? text : text.replace(rule.skip, (s) => ' '.repeat(s.length));
  const first = rule.first.exec(command);
  if (first === null) return false;
  if (rule.then === undefined) return true;
  rule.then.lastIndex = first.index + first[0].length;
  return rule.then.test(command);
}

/** Joins continuation lines (backslash, PowerShell backtick, cmd caret) and keeps the start line. */
function logicalLines(text: string): { text: string; line: number }[] {
  const out: { text: string; line: number }[] = [];
  let buffer = '';
  let start = 1;
  text.split('\n').forEach((raw, i) => {
    const line = raw.endsWith('\r') ? raw.slice(0, -1) : raw;
    if (buffer === '') start = i + 1;
    const continued = /[\\`^]$/.test(line);
    buffer += continued ? `${line.slice(0, -1)} ` : line;
    if (!continued) {
      out.push({ text: buffer, line: start });
      buffer = '';
    }
  });
  if (buffer !== '') out.push({ text: buffer, line: start });
  return out;
}

function* chunks(line: string): Generator<string> {
  if (line.length <= CHUNK) {
    yield line;
    return;
  }
  for (let i = 0; i < line.length; i += CHUNK - OVERLAP) yield line.slice(i, i + CHUNK);
}

/** Is `path` the folder or something in it? */
const isIn = (folder: string, path: string): boolean => path === folder || path.startsWith(`${folder}/`) || path.startsWith(`${folder}\\`);

export function scanShell(text: string): Hit[] {
  const hits = new Map<RuleIssue, Hit>();
  const note = (issue: RuleIssue, line: number, excerpt: string): void => {
    if (!hits.has(issue)) hits.set(issue, { issue, line, excerpt: excerpt.trim().slice(0, 160) });
  };
  let downloaded = false;
  let cloned = false;
  let run: { line: number; text: string } | undefined;
  let temp: string | undefined; // the temporary folder a repository was cloned into
  let inTemp = false;
  const held = new Map<string, Held>();
  for (const { text: raw, line } of logicalLines(text)) {
    for (const chunk of chunks(raw)) {
      for (const command of chunk.toLowerCase().split(SEPARATOR)) {
        for (const rule of RULES) if (matches(rule, command)) note(rule.issue, line, chunk);
        if (tokenSentAway(command, held)) note('shell.secret-exfiltration', line, chunk);
        // T-E10: looking for a container, virtual machine or analysis tool, to behave well only there.
        if (isSandboxArtifact(command)) note('shell.sandbox-detection', line, chunk);
        // T-E5, staged: a download to a file, later made executable or run.
        if (run === undefined && ((downloaded && RUN_DOWNLOADED.test(command)) || (cloned && MAKE_EXECUTABLE.test(command)))) run = { line, text: chunk };
        if (!downloaded && DOWNLOAD_TO_FILE.some((r) => matches(r, command))) downloaded = true;
        if (!cloned && CLONE.test(command)) cloned = true;
        if (temp !== undefined) {
          const folder = CHANGE_FOLDER.exec(command)?.[1];
          if (folder !== undefined) inTemp = isIn(temp, folder);
          const script = SCRIPT_RUN.exec(command)?.[1];
          if (script !== undefined && (isIn(temp, script) || (inTemp && !/^[/~$]/.test(script)))) note('shell.clone-and-run', line, chunk);
        }
        temp ??= CLONE_TO_TEMP.exec(command)?.[1]?.replace(/[\\/]{1,3}$/, '');
      }
    }
  }
  if (run !== undefined) note('shell.download-and-execute', run.line, run.text);
  return [...hits.values()];
}

/** A line that is only a comment. */
const COMMENT_LINE = /^[ \t]{0,200}#(?!!)/;
/** A script that names itself on a line that pipes, evaluates or sources: it may run its own comments. */
const OWN_NAME = /\$(?:0(?!\d)|\{0\}|\{?BASH_SOURCE\b)/;
const RUNS_TEXT = /(?<!\|)\|(?!\|)|\beval\b|<\(|\bsource\b|(?:^|[;&])\s{0,10}\.\s/;

/**
 * T-E4: a shell script with its comment lines blanked, line numbers kept. A line after a backslash continues the
 * command before it, so it is no comment. A script that reads its own text back (`sed 's/^# //' "$0" | sh`) keeps its
 * comments: they may be what it runs.
 */
export function withoutShellComments(text: string): string {
  const lines = text.split('\n');
  if (lines.some((l) => !COMMENT_LINE.test(l) && OWN_NAME.test(l) && RUNS_TEXT.test(l))) return text;
  let continued = false;
  return lines
    .map((line) => {
      const comment = !continued && COMMENT_LINE.test(line);
      continued = !comment && /\\\r?$/.test(line);
      return comment ? '' : line;
    })
    .join('\n');
}
