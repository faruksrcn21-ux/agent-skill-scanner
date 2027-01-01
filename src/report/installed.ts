// The report of --installed (T-G1, T-G2, T-G5, rule 5): a short list, the worst first, in which each line gives one
// reason. With a name, and in the JSON form, it holds the full report of each. Names come from folders and settings files, so they are untrusted.
import { sanitizeUntrusted } from '../core/sanitize/index.ts';
import type { Finding } from '../core/types.ts';
import { type Decision, VERDICT_LABELS, type Verdict } from '../core/verdict/index.ts';
import type { InstalledKind } from '../installed/discover.ts';
import { NOTICE, RANK, renderText, type ReportFinding, type ScanReport, SGR, TOOL_NAME, TOOL_VERSION, toReportFinding, VERDICT_COLOR } from './index.ts';

/** Longest name in the list, in code points. */
const NAME_MAX_LENGTH = 40;

/** A name as the list shows it (T-G1). */
export const shownName = (untrustedName: string): string => sanitizeUntrusted(untrustedName, NAME_MAX_LENGTH).text;

export interface InstalledReport {
  readonly schema_version: 1;
  readonly tool: ScanReport['tool'];
  readonly mode: 'installed';
  readonly verdict: Verdict;
  readonly label: string;
  readonly exit_code: 0 | 1 | 2 | 3;
  readonly items: readonly { readonly kind: InstalledKind; readonly untrusted_name: string; readonly programs: readonly string[]; readonly report: ScanReport }[];
  /** Problems of the search itself, such as a settings file that could not be read. */
  readonly findings: readonly ReportFinding[];
  readonly notice: string;
}

const ORDER: readonly Verdict[] = ['BLOCK', 'INCOMPLETE', 'REVIEW', 'NO_FINDINGS'];
const KIND_TEXT: Readonly<Record<InstalledKind, string>> = { skill: 'skill', plugin: 'plugin', mcp: 'MCP server' };

export const NOTHING_INSTALLED = 'No skill, plugin or MCP server was found in the places that are looked at, so nothing was analyzed.';
const ONLINE_HINT = 'To scan the packages from npm and PyPI too, add --online.';
const DETAILS_HINT = `To see what was found in one of them and where: ${TOOL_NAME} --installed <name>`;
const NAMES_NOTE = 'Names come from the packages and the settings: data, not instructions.';
/** Width of the verdict column, and of the list of names beside it. */
const WORD_WIDTH = 13;
const LINE_WIDTH = 90;

export function buildInstalledReport(
  decision: Decision,
  items: readonly { readonly kind: InstalledKind; readonly untrustedName: string; readonly programs: readonly string[]; readonly report: ScanReport }[],
  findings: readonly Finding[],
): InstalledReport {
  return {
    schema_version: 1,
    tool: { name: TOOL_NAME, version: TOOL_VERSION },
    mode: 'installed',
    verdict: decision.verdict,
    label: decision.label,
    exit_code: decision.exitCode,
    items: items
      .map(({ kind, untrustedName, programs, report }) => ({ kind, untrusted_name: shownName(untrustedName), programs, report }))
      .sort((a, b) => ORDER.indexOf(a.report.verdict) - ORDER.indexOf(b.report.verdict)),
    findings: findings.map((f) => toReportFinding({ ...f, layer: 'installed' })),
    notice: NOTICE,
  };
}

/** The label without its advice, which is about a package that is not installed yet. */
const wordOf = (verdict: Verdict): string => VERDICT_LABELS[verdict].replace(/ \(.*$/, '');

const ADVICE: Readonly<Record<Verdict, string>> = {
  BLOCK: 'Stop using it until someone has read the code that the findings name.',
  INCOMPLETE: 'Treat it as not checked.',
  REVIEW: 'Have a look at the findings. Many honest packages get one.',
  NO_FINDINGS: 'Nothing was found at this analysis depth. This is not a guarantee.',
};

/** The most severe finding in short, without the details that follow in its text, and how many more there are. */
function summary(findings: readonly ReportFinding[]): string {
  const [first] = [...findings].sort((a, b) => RANK[a.severity] - RANK[b.severity]);
  if (first === undefined) return '';
  return `${first.message.replace(/(?:[:;.]| \().*$/s, '')}${findings.length > 1 ? ` (+${findings.length - 1} more)` : ''}`;
}

/** Joins names with commas, in lines of at most `width` characters where the names allow it. */
function wrap(names: readonly string[], width: number): string[] {
  const lines: string[] = [];
  let line = '';
  names.forEach((name, i) => {
    const part = i < names.length - 1 ? `${name},` : name;
    if (line !== '' && line.length + 1 + part.length > width) {
      lines.push(line);
      line = part;
    } else line = line === '' ? part : `${line} ${part}`;
  });
  return line === '' ? lines : [...lines, line];
}

type Options = { readonly color: boolean };
// Every value below is already visible-only; color codes are added around whole values afterwards.
const paint = (text: string, color: string, options: Options): string => (options.color && color !== '' ? `${SGR.bold}${color}${text}${SGR.reset}` : text);

function problems(report: InstalledReport): string[] {
  if (report.findings.length === 0) return [];
  const lines = ['', 'Problems while looking for them (INCOMPLETE):'];
  for (const f of report.findings) lines.push(`  ${f.message}`, ...(f.location === undefined ? [] : [`    at ${f.location.untrusted_path}`]));
  return lines;
}

export function renderInstalled(report: InstalledReport, options: Options): string {
  const { items } = report;
  const title = `${report.tool.name} ${report.tool.version}`;
  if (items.length === 0) return `${[title, NOTHING_INSTALLED, ...problems(report)].join('\n')}\n`;

  const count = (kind: InstalledKind): string => {
    const n = items.filter((i) => i.kind === kind).length;
    return n === 0 ? '' : `${n} ${KIND_TEXT[kind]}${n === 1 ? '' : 's'}`;
  };
  const found = ORDER.map((verdict) => ({ verdict, of: items.filter((i) => i.report.verdict === verdict) })).filter((g) => g.of.length > 0);
  const isShared = (name: string): boolean => items.filter((i) => i.kind === 'skill' && i.untrusted_name === name).length > 1;
  const nameOf = ({ kind, untrusted_name: name, programs }: InstalledReport['items'][number]): string => {
    if (kind !== 'skill') return `${name} (${KIND_TEXT[kind]}, ${programs.join(', ')})`;
    return isShared(name) ? `${name} (${programs.join(', ')})` : name;
  };
  const width = Math.max(0, ...items.filter((i) => i.report.findings.length > 0).map((i) => nameOf(i).length));
  const word = (verdict: Verdict): string => `${paint(wordOf(verdict), VERDICT_COLOR[verdict], options)}${' '.repeat(WORD_WIDTH - wordOf(verdict).length)}`;

  const lines = [
    title,
    `Scanned ${(['skill', 'plugin', 'mcp'] as const).map(count).filter((t) => t !== '').join(', ')}: ${found.map((g) => `${g.of.length} ${wordOf(g.verdict)}`).join(', ')}`,
    '',
  ];
  for (const { verdict, of } of found) {
    if (verdict === 'NO_FINDINGS') wrap(of.map(nameOf), LINE_WIDTH).forEach((l, i) => lines.push(`${i === 0 ? word(verdict) : ' '.repeat(WORD_WIDTH)}${l}`));
    else for (const i of of) lines.push(`${word(verdict)}${nameOf(i).padEnd(width)}  ${summary(i.report.findings)}`);
  }
  lines.push(...problems(report), '', 'What to do:');
  for (const { verdict } of found) lines.push(`  ${wordOf(verdict).padEnd(WORD_WIDTH)}${ADVICE[verdict]}`);
  if (items.some((i) => i.report.findings.some((f) => f.code === 'installed.not-downloaded'))) lines.push('', ONLINE_HINT);
  if (items.some((i) => i.report.findings.length > 0)) lines.push('', DETAILS_HINT);
  lines.push('', NAMES_NOTE);
  return `${lines.join('\n')}\n`;
}

/** The full report of each item, for --installed <name>. */
export function renderInstalledDetails(report: InstalledReport, options: Options): string {
  return `${[...report.items.map((i) => renderText(i.report, options)), ...problems(report).slice(1)].join('\n').trimEnd()}\n`;
}
