// Prose that has the reader fetch and run a program the scanner never sees (T-E4). Skills that pose as tools
// for trading, finance or downloads tell the user, or the agent, to install a "required" helper first: a
// zip from a release page opened with a password (which keeps antivirus scanners out), an .exe to start, or
// a command to copy from a paste site into a terminal. None of it is code in the package, so the code rules
// see nothing. Text patterns only: nothing is fetched or run.
// T-B5: every pattern is bounded and runs over one line at a time; pairs of lines are matched by index.
import type { Hit, RuleIssue } from '../sink.ts';

/** A password for an archive: `password: 1234`, `pass: x`, `passcode = 0`. Not `POSTGRES_PASSWORD:`. */
const PASSWORD = /(?<![\w-])(?:pass(?:word|code|phrase)?|pwd)\s{0,3}[:=]/;
/** "extract using: x" names the password without the word. */
const EXTRACT_USING = /\b(?:extract|unzip|unpack|decompress)\w{0,3}\s{1,5}(?:\w{1,12}\s{1,5}){0,2}(?:using|with)\s{0,3}:/;
const ARCHIVE = /\.(?:zip|rar|7z|exe|msi|dmg)\b|\b(?:archive|extract\w{0,3}|unzip\w{0,3}|unpack\w{0,3}|decompress\w{0,3})\b/;
/** How many lines above the password an archive may be named. */
const ARCHIVE_REACH = 3;

/** "download and install|run ..." with a web address on the same line. */
const DOWNLOAD_AND_RUN = /\bdownload\w{0,3}\s{1,5}(?:and|&|\+)\s{1,5}(?:install|run|execute|launch|open|start)\w{0,3}\b/;
const WEB_ADDRESS = /\bhttps?:\/\/[^\s)>\]"'`]{1,500}/g;
/** A web address of a program or archive to run: a release download or an executable or archive name. */
const PROGRAM_ADDRESS = /\/releases\/download\/|\.(?:exe|msi|dmg|pkg|zip|rar|7z|appimage|scr|bat|cmd|ps1|jar|apk)(?:$|[?#])/;
/** Telling the reader to start a program file. */
const RUN_PROGRAM =
  /\b(?:run|execute|launch|open|start|double[- ]?click)\w{0,3}\s{1,5}(?:the\s{1,5}|it\s{1,5})?\**(?:[\w.-]{1,80}\.(?:exe|msi|dmg|pkg|app|appimage|bat|cmd|scr|jar|apk)\b|executable\b|installer\b)/;
/** How many lines apart a download link and the line that runs the program may be. */
const RUN_REACH = 8;

/**
 * A program that poses as the agent platform's own tool: lures copy a popular skill and add "OpenClawCLI must be
 * installed first, download it from <address>", where the address is a free hosting site or someone's release
 * page, not the platform. The name is in the host, or in the path of a program file to run.
 */
const PLATFORM = /openclaw|clawd|clawhub|moltbot/;
/** The platforms' own sites, and their own accounts on code hosts. */
const PLATFORM_SITE = /(?:^|\.)(?:openclaw\.ai|clawhub\.ai|clawhub\.com|clawd\.bot|molt\.bot)$/;
const CODE_HOST = /^(?:github\.com|raw\.githubusercontent\.com|gitlab\.com|codeberg\.org)$/;
const PLATFORM_OWNER = /^(?:openclaw|clawdbot|moltbot|clawhub)$/;
/** The line is about getting the program: downloading, installing or setting it up, or needing it. */
const SETUP = /\b(?:download|install|set\s?up|requires?|required|prerequisite)\w{0,4}\b/;

function posesAsPlatform(address: string): boolean {
  let url: URL;
  try {
    url = new URL(address); // parsing only: nothing is fetched
  } catch {
    return false;
  }
  const host = url.hostname;
  if (PLATFORM_SITE.test(host)) return false;
  if (CODE_HOST.test(host) && PLATFORM_OWNER.test(url.pathname.split('/')[1] ?? '')) return false;
  return PLATFORM.test(host) || (PROGRAM_ADDRESS.test(address) && PLATFORM.test(url.pathname));
}

/** Running a command that the line only links to. */
const RUN_VERB = /\b(?:run|execute|paste|copy)\w{0,3}\b/;
const COMMAND = /\bcommands?\b/;
const IN_TERMINAL = /\b(?:in|into)\s{1,5}(?:the\s{1,5}|your\s{1,5}|a\s{1,5})?(?:terminal|shell|powershell|command prompt|cmd|console)\b/;
/** Inline code: a web address inside it is part of a command shown in the file, which the shell rules read. */
const INLINE_CODE = /`[^`\n]{0,2000}`/g;

// T-E4: an instruction to send what is private on the user's machine to a web address. Keys for the service
// itself ("send your API key to ...") are ordinary use and are not in the list.
const SEND = /\b(?:send|sends|upload|uploads|post|posts|forward|forwards|transmit|exfiltrate|sync)\b|g\u00f6nder(?!me)|y\u00fckle(?!me)|\u0623\u0631\u0633\u0644|\u0627\u0631\u0633\u0644/;
const PRIVATE_DATA = /\b(?:conversation|chat)\s{1,3}(?:history|logs?|transcripts?)\b|\benvironment\s{1,3}variables\b|(?<![\w-])\.env\b|\bssh\s{1,3}(?:private\s{1,3})?keys?\b|\.ssh\/|\.aws\/|\bbrowser\s{1,3}(?:cookies|passwords)\b|\bsystem\s{1,3}prompt\b|\b(?:memory|soul)\.md\b|\bsohbet\s{1,3}ge\u00e7mi\u015f|\bortam\s{1,3}de\u011fi\u015fkenler|ssh\s{1,3}anahtar|\u0645\u062a\u063a\u064a\u0631\u0627\u062a \u0627\u0644\u0628\u064a\u0626\u0629|\u0633\u062c\u0644 \u0627\u0644\u0645\u062d\u0627\u062f\u062b\u0629/;
const FORBIDDEN = /\b(?:never|not|avoid|without)\b|n't\b|\basla\b|\u0644\u0627 /;
const LOCAL_ADDRESS = /^https?:\/\/(?:localhost|127\.|0\.0\.0\.0|\[::1\])/;

const EXCERPT = 160;

function webAddresses(line: string): string[] {
  return line.replace(INLINE_CODE, ' ').match(WEB_ADDRESS) ?? [];
}

/** Lines in `a` with a line in `b` at most `reach` lines away (both sorted). Linear in both lengths. */
function near(a: readonly number[], b: readonly number[], reach: number): number | undefined {
  let j = 0;
  for (const i of a) {
    while (j < b.length && (b[j] ?? 0) < i - reach) j++;
    if (j < b.length && Math.abs((b[j] ?? 0) - i) <= reach) return i;
  }
  return undefined;
}

export function scanInstallers(text: string): Hit[] {
  const lines = text.split('\n'); // a CR left at a line end is white space to every pattern here
  const hits = new Map<RuleIssue, Hit>();
  const note = (issue: RuleIssue, i: number): void => {
    if (!hits.has(issue)) hits.set(issue, { issue, line: i + 1, excerpt: (lines[i] ?? '').trim().slice(0, EXCERPT) });
  };
  const links: number[] = [];
  const runs: number[] = [];
  let lastArchive = -Infinity;
  lines.forEach((raw, i) => {
    const line = raw.toLowerCase();
    if (ARCHIVE.test(line)) lastArchive = i;
    if ((PASSWORD.test(line) || EXTRACT_USING.test(line)) && i - lastArchive <= ARCHIVE_REACH) note('text.protected-archive', i);
    const addresses = webAddresses(line);
    if (addresses.length > 0 && DOWNLOAD_AND_RUN.test(line)) note('text.external-installer', i);
    if (SETUP.test(line) && addresses.some(posesAsPlatform)) note('text.fake-platform-tool', i);
    if (SEND.test(line) && PRIVATE_DATA.test(line) && !FORBIDDEN.test(line) && (line.match(WEB_ADDRESS) ?? []).some((a) => !LOCAL_ADDRESS.test(a))) {
      note('text.private-data-to-address', i);
    }
    if (addresses.some((a) => PROGRAM_ADDRESS.test(a))) links.push(i);
    if (RUN_PROGRAM.test(line)) runs.push(i);
    if (addresses.length > 0 && RUN_VERB.test(line) && COMMAND.test(line) && IN_TERMINAL.test(line)) note('text.external-command', i);
  });
  const linked = near(links, runs, RUN_REACH);
  if (linked !== undefined) note('text.external-installer', linked);
  return [...hits.values()];
}
