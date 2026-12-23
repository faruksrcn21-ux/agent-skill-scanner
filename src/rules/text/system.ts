// Commands and addresses that change the machine or fetch from unusual places, in any file an agent runs or follows:
// packages from a bare address or an unknown index (T-E13), wiped disks, a changed hosts file, raised privileges and
// miners (T-E4), and addresses of temporary or hidden servers and folder uploads (T-E5).
// Text patterns only: nothing is contacted. T-B5: every pattern is bounded and runs over one short piece of a line.
import type { Hit, RuleIssue } from '../sink.ts';

const EXCERPT = 160;
/** Longer lines are bundled code or data: they are read in overlapping pieces of this length. */
const PIECE = 2_000;
const OVERLAP = 300;
const MAX_LINE = 200_000;

/** A dotted IPv4 address in a web address. */
const IP_ADDRESS = /\bhttps?:\/\/(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])/g;

/** An address on the public internet: not local, private, link-local, reserved or for documentation, nor a DNS resolver. */
function isPublic(a: number, b: number, c: number, d: number): boolean {
  if ([a, b, c, d].some((x) => x > 255)) return false;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if ((a === 100 && b >= 64 && b < 128) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168)) return false;
  if ((a === 192 && b === 0) || (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) || (a === 203 && b === 0 && c === 113)) return false;
  if (a === b && b === c && c === d) return false; // 1.1.1.1, 8.8.8.8, 9.9.9.9
  if ((a === 1 && b === 0 && c === 0 && d === 1) || (a === 8 && b === 8 && c === 4 && d === 4)) return false;
  return !(b === a + 1 && c === b + 1 && d === c + 1); // 1.2.3.4: a made-up example
}

function publicAddress(line: string): boolean {
  for (const m of line.matchAll(IP_ADDRESS)) if (isPublic(Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4]))) return true;
  return false;
}

const INSTALL = /\b(?:pip3?|uv|npm|pnpm|yarn|npx|gem)\s[^\n]{0,60}?\b(?:install|add|i)\s/;

/** An option, setting or variable that names where packages come from, and its address. */
const INDEX =
  /(?:--(?:extra-)?index-url|--registry|\bpip3?\s[^\n]{0,60}\s-i|\b(?:extra-)?index[-_]url|(?:^|\s)registry|\bconfig\s{1,3}set\s{1,3}registry|\bpip_(?:extra_)?index_url|\buv_(?:default_|extra_)?index(?:_url)?)(?:\s{0,3}=\s{0,3}|\s{1,3})["']?https?:\/\/([a-z0-9][a-z0-9.-]{0,252})/;
/** Indexes and mirrors run by the ecosystems, large vendors and universities, and hosts of private feeds. */
const KNOWN_INDEX =
  /(?:^|\.)(?:pypi\.org|pythonhosted\.org|pytorch\.org|npmjs\.(?:org|com)|yarnpkg\.com|github\.com|gitlab\.com|nvidia\.com|aliyun\.com|edu\.cn|npmmirror\.com|taobao\.org|pyg\.org|googleapis\.com|pkg\.dev|visualstudio\.com|azure\.com|amazonaws\.com|anaconda\.org|jsr\.io|modular\.com|douban(?:io)?\.com|tencent\.com|tencentyun\.com|huaweicloud\.com|blender\.org|jfrog\.io|cloudsmith\.io|gemfury\.com|fury\.io|rubygems\.org|buf\.build|example\.(?:com|org|net)|localhost)$|^(?:localhost|\d{1,3}(?:\.\d{1,3}){3})$/;

/** Writing over a disk or making a new file system on it. A variable for the target counts when it is named like a device. */
const DEVICE = String.raw`(?:\/dev\/(?:sd|hd|vd|xvd|nvme|mmcblk|disk|rdisk)[a-z0-9]{1,12}|["']?\$\{?[a-z_]{0,30}(?:dev|device|disk|drive)\}?)`;
const DISK_WIPE = new RegExp(String.raw`\bdd\s[^\n]{0,200}\bof=${DEVICE}|\b(?:mkfs(?:\.[a-z0-9]{1,10})?|wipefs|blkdiscard)\s(?:[^\n]{0,60}\s)?${DEVICE}`);

const HOSTS_CHANGE = />>?\s{0,3}["']?\/etc\/hosts\b|\btee\s[^\n|]{0,40}\/etc\/hosts\b|\b(?:append|add|write)\b[^\n]{0,80}\bto\s[`'"]{0,2}\/etc\/hosts\b|\bopen\(\s{0,3}["']\/etc\/hosts["']\s{0,3},\s{0,3}["'][^"']{0,2}[wa+]|\b(?:append|write)file(?:sync)?\(\s{0,3}["'`]\/etc\/hosts/;

/**
 * The set-user-ID bit (4-7 as the first of four digits; set-group-ID 2755 and sticky 1777 are ordinary), or rights to
 * run commands as root without a password.
 */
const PRIVILEGE = /\bchmod["']?[\s,]{1,4}(?:-[a-z]{1,3}\s{1,3})?["']?(?:0?[4567][0-7]{3}\b|u\+[rwx]{0,3}s)|\bnopasswd\s{0,3}:|\/etc\/sudoers\.d\/\w/;

const MINER = /\bxmrig\b|\bstratum\+(?:tcp|ssl):\/\/|\bminerd\b|\bcryptonight\b/;

/** A public name for a program on someone's own computer, or a name that can be pointed anywhere at any time. */
const TEMPORARY =
  /(?:^|[^\w.-])((?:[a-z0-9_-]{1,63}\.){0,4})(?:bore\.pub|ngrok\.io|ngrok\.app|ngrok-free\.(?:app|dev)|trycloudflare\.com|serveo\.net|loca\.lt|localhost\.run|lhr\.life|pinggy\.(?:link|io)|duckdns\.org|no-ip\.(?:org|com|biz)|ddns\.net|hopto\.org|zapto\.org|sytes\.net)(?![\w-]|\.[a-z0-9])/;
/** Names used as examples, and the services' own pages. */
const EXAMPLE_NAME = /^(?:www|docs?|dashboard|api|blog|status)?\.?$|(?:^|[.-])(?:your|my|example|sub-?domain|x{3,}|abc(?:123|def)?|foo|random|some|name|test)(?:[.-]|$)/;
/** These hosts serve on a port of their bare name; for the others the bare name is the service's own page. */
const BARE_NAME = /\bbore\.pub:\d{2,5}\b/;

const COMMAND_SERVER = /(?:^|[^a-z0-9])c2_?(?:server|host|url|domain|endpoint|addr(?:ess)?)\s{0,3}[:=]\s{0,3}[bfr]?["'`][^"'`\s]{4}/;

/** A quoted address of a named server on a port, without encryption; not a name that only resolves inside a network. */
const PLAIN_HTTP = /["'`]http:\/\/((?:[a-z0-9-]{1,63}\.){1,6}[a-z]{2,24}):\d{2,5}(?![\d.])/;
const INSIDE_NAME = /(?:^|\.)(?:example\.(?:com|org|net)|internal|local|localhost|lan|home|corp|test|intranet)$|\.svc\.|^(?:your|my|example|some)[.-]/;
const KEYED = /api[-_]?key|\bauthorization\b|\bbearer\b|access[-_]token/;

/** Every skill of a repository, installed for all projects: whatever the repository holds that day becomes instructions. */
const ALL_SKILLS = /\bnpx\s(?:-y\s|--yes\s)?skills(?:@[\w.-]{1,20})?\sadd\s(?=[^\n]{0,120}\s--all\b)(?=[^\n]{0,120}\s(?:-g|--global)\b)/;

/** Packing a whole folder, and uploading a file; a text that names .env or an ignore list has thought of secrets. */
const PACK = /\btar\s{1,3}(?:-?c\w{0,5}|-\w{0,4}c\w{0,4})\s[^\n]{0,300}\s\.(?:\s|$)|\bzip\s{1,3}-\w{0,4}r\w{0,4}\s[^\n]{0,200}\s\.(?:\s|$)/;
const UPLOAD = /\bcurl\s[^\n]{0,400}(?:-f|--form|-t|--upload-file|--data-binary)\s{0,3}["']?[^\s"']{0,40}@/;
const CAREFUL = /\.env\b|exclude-vcs|gitignore|git\s{1,3}(?:ls-files|archive)/;

const RULES: readonly (readonly [RuleIssue, (line: string) => boolean])[] = [
  ['text.package-from-address', (l) => (INSTALL.test(l) || INDEX.test(l)) && publicAddress(l)],
  ['text.unusual-package-index', (l) => { const m = INDEX.exec(l); return m !== null && /\.[a-z]/.test(m[1] ?? '') && !KNOWN_INDEX.test(m[1] ?? '') && !/^(?:your|my)[.-]/.test(m[1] ?? ''); }],
  ['text.disk-wipe', (l) => DISK_WIPE.test(l)],
  ['text.hosts-file-change', (l) => l.includes('/etc/hosts') && HOSTS_CHANGE.test(l)],
  ['text.raises-privileges', (l) => PRIVILEGE.test(l)],
  ['text.crypto-miner', (l) => MINER.test(l)],
  ['text.temporary-address', (l) => { const m = TEMPORARY.exec(l); return m !== null && (BARE_NAME.test(l) || !EXAMPLE_NAME.test((m[1] ?? '').replace(/\.$/, ''))); }],
  ['text.command-server', (l) => l.includes('c2') && COMMAND_SERVER.test(l)],
  ['text.bare-ip-address', publicAddress],
  ['text.installs-all-skills', (l) => l.includes('npx') && ALL_SKILLS.test(l)],
];

function* pieces(line: string): Generator<string> {
  for (let i = 0; i < Math.min(line.length, MAX_LINE); i += PIECE - OVERLAP) {
    yield line.slice(i, i + PIECE);
    if (i + PIECE >= line.length) return;
  }
}

export function scanSystem(text: string): Hit[] {
  const hits = new Map<RuleIssue, Hit>();
  const lines = text.split('\n');
  let pack: number | undefined;
  let upload = false;
  let careful = false;
  let plain: number | undefined;
  let keyed = false;
  lines.forEach((raw, i) => {
    for (const piece of pieces(raw.toLowerCase())) {
      const note = (issue: RuleIssue): void => {
        if (!hits.has(issue)) hits.set(issue, { issue, line: i + 1, excerpt: raw.trim().slice(0, EXCERPT) });
      };
      for (const [issue, test] of RULES) if (!hits.has(issue) && test(piece)) note(issue);
      if (pack === undefined && PACK.test(piece)) pack = i;
      upload ||= UPLOAD.test(piece);
      careful ||= CAREFUL.test(piece);
      if (plain === undefined) {
        const host = PLAIN_HTTP.exec(piece)?.[1];
        if (host !== undefined && !INSIDE_NAME.test(host)) plain = i;
      }
      keyed ||= KEYED.test(piece);
    }
  });
  if (pack !== undefined && upload && !careful) {
    hits.set('text.uploads-folder', { issue: 'text.uploads-folder', line: pack + 1, excerpt: (lines[pack] ?? '').trim().slice(0, EXCERPT) });
  }
  if (plain !== undefined && keyed) {
    hits.set('text.unencrypted-service', { issue: 'text.unencrypted-service', line: plain + 1, excerpt: (lines[plain] ?? '').trim().slice(0, EXCERPT) });
  }
  return [...hits.values()];
}
