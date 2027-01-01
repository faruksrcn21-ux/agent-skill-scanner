// The report of --installed: one line per skill, plugin and MCP server, the worst first (T-G1, T-G2, T-G5, rule 5).
// The JSON form holds the full report of each. Names come from folders and settings files, so they are untrusted.
import { sanitizeUntrusted, UNTRUSTED_LABEL } from '../core/sanitize/index.ts';
import type { Finding } from '../core/types.ts';
import { type Decision, VERDICT_LABELS, type Verdict } from '../core/verdict/index.ts';
import type { InstalledKind } from '../installed/discover.ts';
import { NO_FINDINGS_NOTE, NOTICE, RANK, type ReportFinding, type ScanReport, SGR, TOOL_NAME, TOOL_VERSION, toReportFinding, VERDICT_COLOR } from './index.ts';

/** Longest name in the list, in code points. */
const NAME_MAX_LENGTH = 40;

export interface InstalledReport {
  readonly schema_version: 1;
  readonly tool: ScanReport['tool'];
  readonly mode: 'installed';
  readonly verdict: Verdict;
  readonly label: string;
  readonly exit_code: 0 | 1 | 2 | 3;
  readonly items: readonly { readonly kind: InstalledKind; readonly untrusted_name: string; readonly report: ScanReport }[];
  /** Problems of the search itself, such as a settings file that could not be read. */
  readonly findings: readonly ReportFinding[];
  readonly notice: string;
}

const ORDER: readonly Verdict[] = ['BLOCK', 'INCOMPLETE', 'REVIEW', 'NO_FINDINGS'];
const KIND_TEXT: Readonly<Record<InstalledKind, string>> = { skill: 'skill', plugin: 'plugin', mcp: 'MCP server' };

export const NOTHING_INSTALLED = 'No skill, plugin or MCP server of Claude Code was found, so nothing was analyzed.';
const ALL_FINDINGS = 'For every finding of every line add --json, or scan one path or package by itself.';

export function buildInstalledReport(
  decision: Decision,
  items: readonly { readonly kind: InstalledKind; readonly untrustedName: string; readonly report: ScanReport }[],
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
      .map(({ kind, untrustedName, report }) => ({ kind, untrusted_name: sanitizeUntrusted(untrustedName, NAME_MAX_LENGTH).text, report }))
      .sort((a, b) => ORDER.indexOf(a.report.verdict) - ORDER.indexOf(b.report.verdict)),
    findings: findings.map((f) => toReportFinding({ ...f, layer: 'installed' })),
    notice: NOTICE,
  };
}

/** The label without its advice, which is about a package that is not installed yet. */
const wordOf = (verdict: Verdict): string => VERDICT_LABELS[verdict].replace(/ \(.*$/, '');

/** The most severe finding of a package, and how many more there are. */
function summary(findings: readonly ReportFinding[]): string {
  const [first] = [...findings].sort((a, b) => RANK[a.severity] - RANK[b.severity]);
  if (first === undefined) return '';
  return `${first.message}${findings.length > 1 ? ` (+${findings.length - 1} more)` : ''}`;
}

export function renderInstalled(report: InstalledReport, options: { readonly color: boolean }): string {
  // Every value below is already visible-only; color codes are added around whole values afterwards.
  const paint = (text: string, color: string): string => (options.color && color !== '' ? `${SGR.bold}${color}${text}${SGR.reset}` : text);
  const count = (kind: InstalledKind, one: string): string => {
    const n = report.items.filter((i) => i.kind === kind).length;
    return `${n} ${one}${n === 1 ? '' : 's'}`;
  };
  const lines = [
    `${report.tool.name} ${report.tool.version}`,
    `Installed: ${count('skill', 'skill')}, ${count('plugin', 'plugin')}, ${count('mcp', 'MCP server')}`,
    `Verdict:   ${paint(wordOf(report.verdict), VERDICT_COLOR[report.verdict])} (the most severe result of all)`,
    '',
  ];
  const width = Math.max(0, ...report.items.map((i) => i.untrusted_name.length));
  for (const { kind, untrusted_name, report: r } of report.items) {
    lines.push(`${untrusted_name.padEnd(width)}  ${KIND_TEXT[kind].padEnd(10)}  ${paint(wordOf(r.verdict), VERDICT_COLOR[r.verdict])}`);
    if (r.findings.length > 0) lines.push(`    ${summary(r.findings)}`, `    at ${r.target.path}`);
  }
  if (report.findings.length > 0) {
    lines.push('', 'Problems while looking for them:');
    for (const f of report.findings) lines.push(`    ${f.message}`, ...(f.location === undefined ? [] : [`    at ${f.location.untrusted_path}`]));
  }
  if (report.items.length === 0 && report.findings.length === 0) lines.push(NOTHING_INSTALLED);
  else {
    lines.push('');
    if (report.items.some((i) => i.report.findings.length > 0)) lines.push(ALL_FINDINGS);
    if (report.verdict === 'NO_FINDINGS') lines.push(NO_FINDINGS_NOTE);
    lines.push(`Names and paths are ${UNTRUSTED_LABEL}.`);
  }
  return `${lines.join('\n')}\n`;
}
