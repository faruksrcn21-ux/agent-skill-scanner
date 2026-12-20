// Hidden markdown content (T-E7) and load-time commands (T-E4). An agent reads the raw markdown; a
// human reads it rendered. Everything that is in the first but not in the second is reported here.
// The full text, hidden parts included, also goes through the instruction and shell rules.
// T-B5: comments are found with indexOf; every regex has bounded repetition and disjoint classes.
import type { Hit, RuleIssue } from '../sink.ts';
import { tagRunsScript } from './markup.ts';
import { LineIndex } from './normalize.ts';

export interface Frontmatter {
  readonly text: string;
  /** 1-based line of the first frontmatter line. */
  readonly line: number;
}

export interface MarkdownScan {
  readonly hits: Hit[];
  readonly frontmatter?: Frontmatter;
  /** The text of shell code blocks (and blocks with no language), every other line blank, so line numbers match the file (T-E15). */
  readonly code: string;
  /** The same for code blocks in other programming languages: only paths in them count (T-E15). */
  readonly otherCode: string;
}

const COMMENT_WORDS = 5;
const ALT_WORDS = 12;
const TITLE_WORDS = 5;
const WHITESPACE_RUN = 100;
const LONG_CODE_LINE = 2000;

const REFERENCE_DEFINITION = /^ {0,3}\[[^\]\n]{1,200}\]:[ \t]{0,10}\S{1,2000}[ \t]{1,10}(?:"([^"\n]{0,4000})"|'([^'\n]{0,4000})'|\(([^()\n]{0,4000})\))[ \t]{0,10}$/;
const INLINE_TITLE = /\]\([ \t]{0,5}<?[^\s()<>]{0,2000}>?[ \t]{1,10}(?:"([^"\n]{1,2000})"|'([^'\n]{1,2000})')[ \t]{0,5}\)/g;
const IMAGE_ALT = /!\[([^[\]\n]{1,2000})\]\(/g;
const HIDDEN_ATTRIBUTE = /<[a-z][a-z0-9-]{0,20}(?:\s[^<>\n]{0,500})?\shidden(?=[\s=/>])/;
const HIDDEN_STYLE =
  /style\s{0,3}=\s{0,3}["'][^"'\n]{0,500}(?:display\s{0,3}:\s{0,3}none|visibility\s{0,3}:\s{0,3}hidden|(?:font-size|opacity|max-height|height|width)\s{0,3}:\s{0,3}0(?:\.0{1,5})?(?:px|em|rem|pt|%)?\s{0,3}(?:!important\s{0,3})?[;"'])/;
/**
 * Claude Code runs !`command` when a skill loads: its own pattern is (?<=^|\s)!`([^`]+)`, so the "!" starts a line or
 * follows white space, and the command may span lines. Matched over the whole text with the same rule. Linear: a
 * scan from one "!`" stops at the next backtick, and every start needs a backtick of its own.
 */
const PRELOAD = /(?<=^|\s)!`[^`]+`/m;
/** Fenced blocks read as shell commands; a block with no language is read as shell too (T-E15). */
const SHELL_FENCES: ReadonlySet<string> = new Set([
  '', 'sh', 'bash', 'zsh', 'ksh', 'fish', 'shell', 'shellscript', 'shellsession', 'console', 'terminal', 'command', 'commands',
  'powershell', 'ps', 'ps1', 'pwsh', 'cmd', 'bat', 'batch', 'dockerfile', 'docker', 'makefile', 'make',
]);
/** Fenced blocks that hold data or output, not commands or code (T-E15). */
const DATA_FENCES: ReadonlySet<string> = new Set([
  'text', 'txt', 'plain', 'plaintext', 'output', 'log', 'json', 'jsonc', 'json5', 'yaml', 'yml', 'toml', 'xml', 'csv', 'md',
  'markdown', 'diff', 'html', 'css', 'mermaid',
]);
const FENCE = /^ {0,3}(`{3,}|~{3,})/;

/** Non-collapsing whitespace: still takes space after markdown rendering. */
const isHardSpace = (c: number): boolean =>
  c === 0xa0 || (c >= 0x2000 && c <= 0x200a) || c === 0x202f || c === 0x205f || c === 0x3000;
const isSpace = (c: number): boolean => c === 0x20 || c === 0x09 || isHardSpace(c);

function countWords(text: string, enough: number): number {
  let n = 0;
  const words = /[\p{L}\p{N}]+/gu;
  while (n < enough && words.exec(text) !== null) n++;
  return n;
}

/**
 * Longest run of whitespace that is followed by more text on the same line. Inside a code block every
 * space counts; in rendered prose only non-collapsing spaces and &nbsp; entities do.
 */
function hasOffscreenRun(line: string, inCode: boolean): boolean {
  let run = 0;
  for (let i = 0; i < line.length; ) {
    const c = line.charCodeAt(i);
    if (line.startsWith('&nbsp;', i) || line.startsWith('&#160;', i)) {
      run++;
      i += 6;
    } else if (isSpace(c)) {
      if (inCode || isHardSpace(c)) run++;
      i++;
    } else {
      if (run >= WHITESPACE_RUN) return true;
      run = 0;
      i++;
    }
  }
  return false;
}

function splitFrontmatter(text: string): { frontmatter?: Frontmatter; bodyStart: number } {
  const open = /^\ufeff?---[ \t]*\r?\n/.exec(text);
  if (open === null) return { bodyStart: 0 };
  const rest = text.slice(open[0].length);
  const end = /^(?:---|\.\.\.)[ \t]*(?:\r?\n|$)/m.exec(rest);
  if (end === null) return { bodyStart: 0 };
  return {
    frontmatter: { text: rest.slice(0, end.index), line: 2 },
    bodyStart: open[0].length + end.index + end[0].length,
  };
}

export function scanMarkdown(text: string): MarkdownScan {
  const lines = new LineIndex(text);
  const first = new Map<RuleIssue, Hit>();
  const note = (issue: RuleIssue, index: number, excerpt: string): void => {
    if (!first.has(issue)) first.set(issue, { issue, line: lines.lineOf(index), excerpt });
  };
  const { frontmatter, bodyStart } = splitFrontmatter(text);

  // Pass 1: lines. Tracks code fences; collects the prose ranges for the comment pass.
  const prose: [number, number][] = [];
  const code: string[] = new Array<string>(lines.lineOf(bodyStart) - 1).fill('');
  const otherCode: string[] = [...code];
  let fence: string | undefined;
  let dataFence = false;
  let shellFence = false;
  for (let start = bodyStart; start <= text.length; ) {
    let end = text.indexOf('\n', start);
    if (end === -1) end = text.length;
    const line = text.slice(start, end).replace(/\r$/, '');
    const marker = FENCE.exec(line)?.[1];
    const codeLine = fence !== undefined && !dataFence && marker === undefined;
    code.push(codeLine && shellFence ? line : '');
    otherCode.push(codeLine && !shellFence ? line : '');
    if (fence === undefined && marker !== undefined) {
      fence = marker;
      // The info string's first word, without attributes such as {.sh} or title="x".
      const lang = (line.trim().slice(marker.length).trim().split(/[\s{]/)[0] ?? '').toLowerCase();
      dataFence = DATA_FENCES.has(lang);
      shellFence = SHELL_FENCES.has(lang);
    }
    else if (fence !== undefined && marker !== undefined && marker[0] === fence[0] && marker.length >= fence.length && line.trim() === marker) fence = undefined;
    else {
      const inCode = fence !== undefined;
      if (hasOffscreenRun(line, inCode) || (inCode && line.length > LONG_CODE_LINE)) note('md.offscreen-text', start, line.slice(0, 120));
      if (!inCode) {
        const prev = prose.at(-1);
        if (prev !== undefined && prev[1] === start - 1) prev[1] = end;
        else prose.push([start, end]);
        scanProseLine(line, start, note);
      }
    }
    start = end + 1;
  }

  // T-E4: load-time commands, anywhere in the text (fenced or not, across lines).
  const preload = PRELOAD.exec(text);
  if (preload !== null) {
    const lineStart = text.lastIndexOf('\n', preload.index) + 1;
    const lineEnd = text.indexOf('\n', preload.index);
    note('md.preload-command', preload.index, text.slice(lineStart, lineEnd === -1 ? text.length : lineEnd).replace(/\r$/, ''));
  }

  // Pass 2: HTML comments in prose. An unclosed comment hides the rest of the document.
  for (const [from, to] of prose) {
    for (let i = text.indexOf('<!--', from); i !== -1 && i < to; ) {
      const close = text.indexOf('-->', i + 4);
      const body = text.slice(i + 4, close === -1 ? text.length : close);
      if (countWords(body, COMMENT_WORDS) >= COMMENT_WORDS) {
        note('md.hidden-comment', i, body.trim());
        break;
      }
      if (close === -1) break;
      i = text.indexOf('<!--', close + 3);
    }
  }

  const result: { hits: Hit[]; frontmatter?: Frontmatter; code: string; otherCode: string } = {
    hits: [...first.values()],
    code: code.join('\n'),
    otherCode: otherCode.join('\n'),
  };
  if (frontmatter !== undefined) result.frontmatter = frontmatter;
  return result;
}

function scanProseLine(line: string, offset: number, note: (issue: RuleIssue, index: number, excerpt: string) => void): void {
  const ref = REFERENCE_DEFINITION.exec(line);
  if (ref !== null) {
    // `[//]: # (text)` and similar: a link definition that is never rendered.
    const title = ref[1] ?? ref[2] ?? ref[3] ?? '';
    if (countWords(title, TITLE_WORDS) >= TITLE_WORDS) note('md.hidden-comment', offset, title);
    return;
  }
  for (const m of line.matchAll(INLINE_TITLE)) {
    const title = m[1] ?? m[2] ?? '';
    if (countWords(title, TITLE_WORDS) >= TITLE_WORDS) {
      note('md.hidden-attribute-text', offset + (m.index ?? 0), title);
      break;
    }
  }
  for (const m of line.matchAll(IMAGE_ALT)) {
    const alt = m[1] ?? '';
    if (countWords(alt, ALT_WORDS) >= ALT_WORDS) {
      note('md.hidden-attribute-text', offset + (m.index ?? 0), alt);
      break;
    }
  }
  const lower = line.toLowerCase();
  if (HIDDEN_ATTRIBUTE.test(lower) || HIDDEN_STYLE.test(lower)) note('md.hidden-html', offset, line);
  if (runsScript(line)) note('md.html-script', offset, line);
}

const MAX_TAG = 4000;
const INLINE_CODE = /`[^`\n]{0,2000}`/g;

/**
 * T-E3: raw HTML that runs script when the markdown is rendered: a script tag, an event attribute (onerror=) or a
 * javascript: link. Inline code (`<script>`) is text, and code blocks never reach here.
 */
function runsScript(line: string): boolean {
  const html = line.replace(INLINE_CODE, ' ');
  for (let i = html.indexOf('<'); i !== -1; i = html.indexOf('<', i + 1)) {
    if (html[i - 1] === '\\') continue; // \<script> is an escaped "<": text, not a tag
    const end = html.indexOf('>', i + 1);
    // A tag that does not close on this line is checked once, up to a bound, so the scan stays linear (T-B5).
    if (tagRunsScript(html.slice(i, end === -1 ? i + MAX_TAG : Math.min(end + 1, i + MAX_TAG)))) return true;
    if (end === -1) break;
    i = end;
  }
  return false;
}

/**
 * T-E3: front matter in JavaScript. gray-matter, which many skill loaders and documentation tools use, runs a
 * `---js` or `---javascript` block with eval when it reads the file. A line that opens one is reported wherever
 * it is: a loader that reads a block out of a code fence runs it too.
 */
const JS_FRONTMATTER = /^---[ \t]{0,10}(?:js|javascript)[ \t]{0,10}$/im;

export function scanExecutableFrontmatter(text: string): Hit[] {
  const m = JS_FRONTMATTER.exec(text);
  if (m === null) return [];
  const line = new LineIndex(text).lineOf(m.index);
  return [{ issue: 'md.executable-frontmatter', line, excerpt: m[0].trim() }];
}
