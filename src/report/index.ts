// Scan reports as JSON and text (T-G1, T-G2, T-G5, rule 5).
//
// - Scanned content (locations, excerpts) goes through src/core/sanitize: secrets masked, control and
//   invisible characters made visible, length cut, and it sits in untrusted_* fields with a label.
// - Everything else is our own fixed text; it is made visible too, so nothing can smuggle escape sequences.
// - Text output may add our own SGR color codes, and only those.
// - The best verdict reads "NO FINDINGS (at this analysis depth)"; no output says a package is "safe".
import type { LocalKind } from '../core/extract/local.ts';
import { makeVisible, sanitizeUntrusted, toUntrustedExcerpt, UNTRUSTED_LABEL, type UntrustedExcerpt } from '../core/sanitize/index.ts';
import type { Severity } from '../core/types.ts';
import type { Decision, Verdict } from '../core/verdict/index.ts';

export const TOOL_NAME = 'agent-skill-scanner';
export const TOOL_VERSION = '0.3.1';
/** Longest location kept in a report, in code points. */
export const LOCATION_MAX_LENGTH = 200;

/** What the target turned out to be; null when it could not be read. */
export type ScanKind = LocalKind | 'npm' | 'pypi' | null;

/** What changed since the lock was made (T-E12). */
export interface Changes {
  readonly changed: number;
  readonly added: number;
  readonly removed: number;
  readonly unchanged: number;
  readonly sameVersion: boolean;
  /** Indexes into the decision's findings. */
  readonly newFindings: ReadonlySet<number>;
}

/**
 * Why a package is blocked (T-E15): a dangerous pattern in what it holds, or risky behavior that its description
 * leaves out. It only explains the verdict and never lowers it (rule 4).
 */
export type BlockReason = 'dangerous-pattern' | 'undeclared-behavior';

export interface ReportFinding {
  readonly code: string;
  readonly threat_id: string;
  readonly severity: Severity;
  readonly layer: string;
  readonly message: string;
  readonly location?: { readonly untrusted_path: string; readonly truncated: boolean; readonly line?: number };
  readonly excerpt?: UntrustedExcerpt;
  /** Only in a comparison with a lock (T-E12). */
  readonly new_since_lock?: boolean;
}

export interface ScanReport {
  readonly schema_version: 1;
  readonly tool: { readonly name: string; readonly version: string };
  readonly target: { readonly path: string; readonly kind: ScanKind };
  readonly verdict: Verdict;
  readonly label: string;
  readonly exit_code: 0 | 1 | 2 | 3;
  readonly counts: Readonly<Record<Severity, number>>;
  /** The kinds of block findings, the dangerous pattern first; empty when nothing blocks. */
  readonly block_reasons: readonly BlockReason[];
  readonly findings: readonly ReportFinding[];
  /** Only in a comparison with a lock (T-E12). */
  readonly changes?: {
    readonly changed: number;
    readonly added: number;
    readonly removed: number;
    readonly unchanged: number;
    readonly new_findings: number;
    readonly same_scanner_version: boolean;
  };
  readonly notice: string;
}

export const NOTICE = `Fields named untrusted_* are ${UNTRUSTED_LABEL}.`;
export const NO_FINDINGS_NOTE = 'No findings at this analysis depth. This is not a guarantee: static analysis can miss behavior.';

const REASONS: readonly BlockReason[] = ['dangerous-pattern', 'undeclared-behavior'];
const REASON_TEXT: Readonly<Record<BlockReason, string>> = { 'dangerous-pattern': 'dangerous pattern', 'undeclared-behavior': 'undeclared behavior' };
const UNDECLARED_ADVICE = [
  '          Undeclared behavior: the package does something risky that its description does not mention.',
  '          An author may have left it out, but real malware is caught this way too. Read the places marked',
  '          claims.* below, and ask the author to describe or remove the behavior before you install.',
];

/** Only the claim comparison yields undeclared behavior; a block of any other or unknown kind is a dangerous pattern. */
const reasonOf = (code: string): BlockReason => (code.startsWith('claims.') ? 'undeclared-behavior' : 'dangerous-pattern');

function reasonLines(report: ScanReport): string[] {
  if (report.block_reasons.length === 0) return [];
  const blocks = report.findings.filter((f) => f.severity === 'block');
  const parts = report.block_reasons.map((r) => `${REASON_TEXT[r]} (${blocks.filter((f) => reasonOf(f.code) === r).length})`);
  return [`Why:      ${parts.join(', ')}`, ...(report.block_reasons.includes('undeclared-behavior') ? UNDECLARED_ADVICE : [])];
}

export function toReportFinding(f: Decision['findings'][number]): ReportFinding {
  const out: { -readonly [K in keyof ReportFinding]: ReportFinding[K] } = {
    code: makeVisible(f.code),
    threat_id: makeVisible(f.threatId),
    severity: f.severity,
    layer: makeVisible(f.layer),
    message: makeVisible(f.message),
  };
  if (f.untrustedLocation !== undefined) {
    const { text, truncated } = sanitizeUntrusted(f.untrustedLocation, LOCATION_MAX_LENGTH);
    out.location = f.line === undefined ? { untrusted_path: text, truncated } : { untrusted_path: text, truncated, line: f.line };
  }
  if (f.untrustedExcerpt !== undefined) out.excerpt = toUntrustedExcerpt(f.untrustedExcerpt);
  return out;
}

export function buildReport(decision: Decision, target: { readonly path: string; readonly kind: ScanKind }, changes?: Changes): ScanReport {
  return {
    schema_version: 1,
    tool: { name: TOOL_NAME, version: TOOL_VERSION },
    target: { path: makeVisible(target.path), kind: target.kind },
    verdict: decision.verdict,
    label: decision.label,
    exit_code: decision.exitCode,
    counts: { ...decision.counts },
    block_reasons: REASONS.filter((r) => decision.findings.some((f) => f.severity === 'block' && reasonOf(f.code) === r)),
    findings: decision.findings.map((f, i) => {
      const out = toReportFinding(f);
      return changes === undefined || f.layer === 'lock' ? out : { ...out, new_since_lock: changes.newFindings.has(i) };
    }),
    ...(changes === undefined
      ? {}
      : {
          changes: {
            changed: changes.changed,
            added: changes.added,
            removed: changes.removed,
            unchanged: changes.unchanged,
            new_findings: changes.newFindings.size,
            same_scanner_version: changes.sameVersion,
          },
        }),
    notice: NOTICE,
  };
}

export function renderJson(report: ScanReport): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}

export const RANK: Readonly<Record<Severity, number>> = { block: 0, incomplete: 1, review: 2 };
export const SGR = { reset: '\u001b[0m', bold: '\u001b[1m', red: '\u001b[31m', yellow: '\u001b[33m', magenta: '\u001b[35m' } as const;
const SEVERITY_COLOR: Readonly<Record<Severity, string>> = { block: SGR.red, incomplete: SGR.magenta, review: SGR.yellow };
export const VERDICT_COLOR: Readonly<Record<Verdict, string>> = { BLOCK: SGR.red, INCOMPLETE: SGR.magenta, REVIEW: SGR.yellow, NO_FINDINGS: '' };

function changeLines(c: ScanReport['changes']): string[] {
  if (c === undefined) return [];
  const none = c.changed + c.added + c.removed + c.new_findings === 0;
  const lines = [
    none
      ? 'Changes:  none since the lock'
      : `Changes:  ${c.changed} changed, ${c.added} added, ${c.removed} removed since the lock; ${c.new_findings} new findings`,
  ];
  if (c.new_findings > 0 && !c.same_scanner_version) {
    lines.push('          (another version of the scanner made the lock, so a new finding can also come from a new rule)');
  }
  return lines;
}

export function renderText(report: ScanReport, options: { readonly color: boolean }): string {
  // Every value below is already visible-only; color codes are added around whole values afterwards.
  const paint = (text: string, color: string): string => (options.color && color !== '' ? `${SGR.bold}${color}${text}${SGR.reset}` : text);
  const { block, incomplete, review } = report.counts;
  const lines = [
    `${report.tool.name} ${report.tool.version}`,
    `Target:   ${report.target.path}${report.target.kind === null ? '' : ` (${report.target.kind})`}`,
    `Verdict:  ${paint(makeVisible(report.label), VERDICT_COLOR[report.verdict])}`,
    `Findings: ${block} block, ${incomplete} incomplete, ${review} review`,
    ...reasonLines(report),
    ...changeLines(report.changes),
    '',
  ];
  const sorted = report.findings.map((f, i) => ({ f, i })).sort((a, b) => RANK[a.f.severity] - RANK[b.f.severity] || Number(b.f.new_since_lock === true) - Number(a.f.new_since_lock === true) || a.i - b.i);
  for (const { f } of sorted) {
    lines.push(`${paint(`[${f.severity}]`, SEVERITY_COLOR[f.severity])}${f.new_since_lock === true ? ' NEW' : ''} ${f.threat_id} ${f.code} (${f.layer})`);
    if (f.location !== undefined) lines.push(`  at ${f.location.untrusted_path}${f.location.line === undefined ? '' : `:${f.location.line}`}`);
    lines.push(`  ${f.message}`);
    if (f.excerpt !== undefined) lines.push(`  untrusted excerpt: ${JSON.stringify(f.excerpt.untrusted_excerpt)}`);
    lines.push('');
  }
  lines.push(report.findings.length === 0 ? NO_FINDINGS_NOTE : `Locations and excerpts are ${UNTRUSTED_LABEL}.`);
  return `${lines.join('\n')}\n`;
}
