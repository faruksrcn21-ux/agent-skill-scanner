/** Threat identifier from THREAT_MODEL.md, e.g. "T-C1". */
export type ThreatId = `T-${string}`;

/**
 * Severity of one finding. Maps directly onto the verdict scale:
 * block → BLOCK, review → REVIEW, incomplete → INCOMPLETE.
 */
export type Severity = 'block' | 'review' | 'incomplete';

export interface Finding {
  /** Stable machine-readable code, e.g. "extract.path-traversal". */
  readonly code: string;
  readonly threatId: ThreatId;
  readonly severity: Severity;
  /** Fixed text written by us. Never contains scanned content. */
  readonly message: string;
  /**
   * Where the finding was found, e.g. an archive entry name.
   * UNTRUSTED raw scanned content: it must go through src/core/sanitize before any output (T-G1, T-G2).
   */
  readonly untrustedLocation?: string;
  /** 1-based line inside the file named by untrustedLocation. */
  readonly line?: number;
  /**
   * The text that triggered the finding. UNTRUSTED raw scanned content: it must go through
   * toUntrustedExcerpt before any output (T-G1, T-G2, T-G5).
   */
  readonly untrustedExcerpt?: string;
}
