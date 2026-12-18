// Shell and PowerShell command patterns (T-E1, T-E4, T-E5). Runs on every text file: scripts, markdown
// (an agent may run any command it reads) and config. Text patterns only: nothing is ever executed.
// T-B5: no regex has a wide "anything" window. A pattern like "download, then pipe to a shell" is two searches, the
// second starting where the first match ends, within one command, so each line is scanned linearly.
import { isSandboxArtifact } from '../code/gates.ts';
import type { Hit, RuleIssue } from '../sink.ts';

const DOWNLOAD = String.raw`(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|aria2c|fetch)`;
const RUNNER = String.raw`(?:sudo\s{1,5}(?:-\S{1,10}\s{1,5}){0,3})?(?:sh|bash|zsh|dash|ksh|fish|python[0-9.]{0,4}|perl|ruby|node|php|iex|invoke-expression|pwsh|powershell)(?![\w.-])`;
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
const WEB_DOWNLOAD_PS = String.raw`\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|net\.webclient)\b`;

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

interface Rule {
  readonly issue: RuleIssue;
  /** Must match somewhere in the command. */
  readonly first: RegExp;
  /**
   * If set, must also match after the end of the first match, in the same command. Needs the g flag, or the y
   * flag to match right where the first match ends.
   */
  readonly then?: RegExp;
}

const RULES: readonly Rule[] = [
  { issue: 'shell.download-pipe-exec', first: DOWNLOAD_WITH_TARGET, then: PIPE_TO_CODE_RUNNER },
  { issue: 'shell.download-pipe-exec', first: new RegExp(String.raw`(?:\b(?:sh|bash|zsh|source)|(?:^|[|&]\s{0,5})\.)\s{1,5}<\(\s{0,5}${DOWNLOAD}\b`) },
  { issue: 'shell.download-pipe-exec', first: new RegExp(String.raw`\beval\s{1,5}["']?\$[({]\s{0,5}${DOWNLOAD}\b`) },
  { issue: 'shell.download-pipe-exec', first: /\b(?:iex|invoke-expression)\b/, then: new RegExp(WEB_DOWNLOAD_PS, 'g') },
  { issue: 'shell.download-pipe-exec', first: new RegExp(WEB_DOWNLOAD_PS), then: /\b(?:iex|invoke-expression)\b/g },
  { issue: 'shell.encoded-command', first: /\bbase64\s{1,5}(?:-d|--decode|-di)\b/, then: PIPE_TO_RUNNER },
  { issue: 'shell.encoded-command', first: /\b(?:xxd\s{1,5}-r|openssl\s{1,5}(?:enc\s{1,5})?(?:-d|base64\s{1,5}-d))\b/, then: PIPE_TO_RUNNER },
  {
    issue: 'shell.encoded-command',
    first: /\b(?:powershell|pwsh)(?:\.exe)?\b/,
    then: /\s-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedcommand)\s{1,5}[a-z0-9+/=]{20}/g,
  },
  { issue: 'shell.reverse-shell', first: /\/dev\/(?:tcp|udp)\// },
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
  // The upload starts a stage of that pipeline, at most three stages on: a `|` in a markdown table or on a long
  // line of code is not a pipe into a later `curl`.
  {
    issue: 'shell.secret-exfiltration',
    first: new RegExp(String.raw`${SECRET_FILE}[^|]{0,200}\|`),
    then: /\s{0,5}(?:[\w.-]{1,30}(?:\s{1,5}[^\s|]{1,100}){0,5}\s{0,5}\|\s{0,5}){0,3}(?:sudo\s{1,5})?(?:curl|wget|nc|ncat|netcat|socat)\b/y,
  },
];

const DOWNLOAD_TO_FILE: readonly Rule[] = [
  { issue: 'shell.download-and-execute', first: /\b(?:curl|wget)\b/, then: /\s(?:-o|--output|--output-document)\b/g },
  { issue: 'shell.download-and-execute', first: /\b(?:iwr|invoke-webrequest)\b/, then: /\s-outfile\b/g },
  { issue: 'shell.download-and-execute', first: /\bdownloadfile\s{0,5}\(/ },
];
const RUN_DOWNLOADED = /\bchmod\s{1,5}(?:-\S{1,5}\s{1,5})?(?:[ugoa]{0,3}\+x|[0-7]{3,4})\b|\bstart-process\b|(?:^|[|&]\s{0,5}|\s)\.\/[\w.-]{1,100}/;

/** Command separators. A single "&" is not one: it also appears in redirections such as 2>&1. */
const SEPARATOR = /;|&&|\|\|/;

const CHUNK = 20_000;
const OVERLAP = 1_000;

function matches(rule: Rule, command: string): boolean {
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

export function scanShell(text: string): Hit[] {
  const hits = new Map<RuleIssue, Hit>();
  const note = (issue: RuleIssue, line: number, excerpt: string): void => {
    if (!hits.has(issue)) hits.set(issue, { issue, line, excerpt: excerpt.trim().slice(0, 160) });
  };
  let downloaded = false;
  let run: { line: number; text: string } | undefined;
  for (const { text: raw, line } of logicalLines(text)) {
    for (const chunk of chunks(raw)) {
      for (const command of chunk.toLowerCase().split(SEPARATOR)) {
        for (const rule of RULES) if (matches(rule, command)) note(rule.issue, line, chunk);
        // T-E10: looking for a container, virtual machine or analysis tool, to behave well only there.
        if (isSandboxArtifact(command)) note('shell.sandbox-detection', line, chunk);
        // T-E5, staged: a download to a file, later made executable or run.
        if (downloaded && run === undefined && RUN_DOWNLOADED.test(command)) run = { line, text: chunk };
        if (!downloaded && DOWNLOAD_TO_FILE.some((r) => matches(r, command))) downloaded = true;
      }
    }
  }
  if (run !== undefined) note('shell.download-and-execute', run.line, run.text);
  return [...hits.values()];
}
