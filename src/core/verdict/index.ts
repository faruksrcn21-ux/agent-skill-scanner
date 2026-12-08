// Scoring and verdicts (T-G6, project rules 3, 4 and 5).
//
// - final = max(all layers): there is no input that removes or lowers a finding (rule 4).
// - Fail closed: no layers, an unfinished layer, a malformed finding or an internal error all mean
//   INCOMPLETE, never NO_FINDINGS (rule 3, T-G6).
// - The best verdict is "NO FINDINGS (at this analysis depth)", never "safe" (rule 5).
import type { Finding, Severity, ThreatId } from '../types.ts';

export type Verdict = 'NO_FINDINGS' | 'REVIEW' | 'INCOMPLETE' | 'BLOCK';

/** Ordering for max(): an unanalyzed part outweighs a review item; a high-severity finding outweighs both. */
const RANK: Readonly<Record<Verdict, number>> = Object.freeze({ NO_FINDINGS: 0, REVIEW: 1, INCOMPLETE: 2, BLOCK: 3 });

const VERDICT_OF: Readonly<Record<Severity, Verdict>> = Object.freeze({
  review: 'REVIEW',
  incomplete: 'INCOMPLETE',
  block: 'BLOCK',
});

export const EXIT_CODES: Readonly<Record<Verdict, 0 | 1 | 2 | 3>> = Object.freeze({
  NO_FINDINGS: 0,
  REVIEW: 1,
  BLOCK: 2,
  INCOMPLETE: 3,
});

export const VERDICT_LABELS: Readonly<Record<Verdict, string>> = Object.freeze({
  BLOCK: 'BLOCK (high-severity findings: do not install)',
  REVIEW: 'REVIEW (human review required)',
  INCOMPLETE: 'INCOMPLETE (part of the package could not be analyzed)',
  NO_FINDINGS: 'NO FINDINGS (at this analysis depth)',
});

/** What one analysis layer produced. `extractArchive` results fit this shape directly. */
export interface LayerOutput {
  readonly findings: readonly Finding[];
  /** False when the layer did not analyze everything it was given. */
  readonly complete: boolean;
}

export interface LayerResult extends LayerOutput {
  readonly layer: string;
}

export interface AttributedFinding extends Finding {
  readonly layer: string;
}

export interface Decision {
  readonly verdict: Verdict;
  readonly label: string;
  readonly exitCode: 0 | 1 | 2 | 3;
  /** Every finding of every layer, in layer order. Nothing is deduplicated or dropped. */
  readonly findings: readonly AttributedFinding[];
  readonly counts: Readonly<Record<Severity, number>>;
}

export const OWN_FINDINGS = {
  'nothing-analyzed': 'No analysis layer ran; nothing was analyzed.',
  'layer-incomplete': 'Analysis layer did not finish; part of the package was not analyzed.',
  'invalid-layer': 'Analysis layer returned a malformed result; its output was not used.',
  'invalid-finding': 'Analysis layer returned a malformed finding; it was not used.',
  'layer-error': 'Analysis layer failed with an internal error; analysis is incomplete.',
  'internal-error': 'Verdict computation failed with an internal error; analysis is incomplete.',
} as const;

function own(issue: keyof typeof OWN_FINDINGS): Finding {
  return Object.freeze({
    code: `verdict.${issue}`,
    threatId: 'T-G6' as ThreatId,
    severity: 'incomplete' as Severity,
    message: OWN_FINDINGS[issue],
  });
}

const SEVERITIES: ReadonlySet<unknown> = new Set<Severity>(['block', 'review', 'incomplete']);

function isFinding(value: unknown): value is Finding {
  if (typeof value !== 'object' || value === null) return false;
  const f = value as Record<string, unknown>;
  return (
    typeof f['code'] === 'string' &&
    f['code'].length > 0 &&
    typeof f['threatId'] === 'string' &&
    /^T-[A-Z]\d{1,3}$/.test(f['threatId']) &&
    SEVERITIES.has(f['severity']) &&
    typeof f['message'] === 'string' &&
    (f['untrustedLocation'] === undefined || typeof f['untrustedLocation'] === 'string') &&
    (f['untrustedExcerpt'] === undefined || typeof f['untrustedExcerpt'] === 'string') &&
    (f['line'] === undefined || (Number.isSafeInteger(f['line']) && (f['line'] as number) > 0))
  );
}

/** Copies only the known fields, so nothing unexpected travels into reports. */
function attribute(f: Finding, layer: string): AttributedFinding {
  const out: { -readonly [K in keyof AttributedFinding]: AttributedFinding[K] } = {
    code: f.code,
    threatId: f.threatId,
    severity: f.severity,
    message: f.message,
    layer,
  };
  if (f.untrustedLocation !== undefined) out.untrustedLocation = f.untrustedLocation;
  if (f.line !== undefined) out.line = f.line;
  if (f.untrustedExcerpt !== undefined) out.untrustedExcerpt = f.untrustedExcerpt;
  return Object.freeze(out);
}

function build(findings: readonly AttributedFinding[]): Decision {
  let verdict: Verdict = 'NO_FINDINGS';
  const counts: Record<Severity, number> = { block: 0, review: 0, incomplete: 0 };
  for (const f of findings) {
    counts[f.severity]++;
    const candidate = VERDICT_OF[f.severity];
    if (RANK[candidate] > RANK[verdict]) verdict = candidate;
  }
  return Object.freeze({
    verdict,
    label: VERDICT_LABELS[verdict],
    exitCode: EXIT_CODES[verdict],
    findings: Object.freeze([...findings]),
    counts: Object.freeze(counts),
  });
}

function collect(layers: readonly LayerResult[]): AttributedFinding[] {
  const out: AttributedFinding[] = [];
  if (layers.length === 0) out.push(attribute(own('nothing-analyzed'), 'verdict'));
  for (const result of layers) {
    const candidate = result as unknown;
    const name =
      typeof candidate === 'object' && candidate !== null && typeof result.layer === 'string' ? result.layer : '(unnamed)';
    if (typeof candidate !== 'object' || candidate === null || !Array.isArray(result.findings)) {
      out.push(attribute(own('invalid-layer'), name));
      continue;
    }
    let reportedIncomplete = false;
    for (const f of result.findings as readonly unknown[]) {
      if (isFinding(f)) {
        out.push(attribute(f, name));
        if (f.severity === 'incomplete') reportedIncomplete = true;
      } else {
        out.push(attribute(own('invalid-finding'), name));
        reportedIncomplete = true;
      }
    }
    if (result.complete !== true && !reportedIncomplete) out.push(attribute(own('layer-incomplete'), name));
  }
  return out;
}

/** Combines all layer results into one verdict. Never throws. */
export function decide(layers: readonly LayerResult[]): Decision {
  try {
    if (!Array.isArray(layers)) return build([attribute(own('invalid-layer'), '(unnamed)')]);
    return build(collect(layers));
  } catch {
    return build([attribute(own('internal-error'), 'verdict')]);
  }
}

/**
 * Runs one analysis layer. A throw or rejection becomes an INCOMPLETE result (T-G6). The error text is
 * dropped: it may quote scanned content (T-G1).
 */
export async function runLayer(name: string, fn: () => LayerOutput | Promise<LayerOutput>): Promise<LayerResult> {
  try {
    const output = await fn();
    return Object.freeze({ layer: name, findings: output.findings, complete: output.complete });
  } catch {
    return Object.freeze({ layer: name, findings: Object.freeze([own('layer-error')]), complete: false });
  }
}
