// Shared by the JS and Python analyzers (T-E1): limits on constant folding, decoding of encoded
// literals, and the test for whether decoded text is a payload (commands, code or URLs).
import type { Hit, RuleIssue } from '../sink.ts';
import { scanShell } from '../text/shell.ts';

/** Folded values longer than this are treated as unknown. */
export const MAX_STRING = 100_000;
/** Recursion limit of folding and reference resolution. */
export const MAX_FOLD_DEPTH = 100;
/** Total characters of decoded text checked per file; past it, decoding is reported as undecodable. */
export const PAYLOAD_BUDGET = 5_000_000;
/** String literals at least this long are tried as base64 / hex. */
export const ENCODED_LITERAL_MIN = 32;

const URL_LIKE = /\b(?:https?|wss?|ftp):\/\/[^\s'"]{3,}/i;
const CODE_LIKE =
  /\b(?:require|import|__import__|exec|eval|compile)\s{0,5}\(|child_process|\b(?:execsync|execfile|spawn|spawnsync|popen|system|check_output)\s{0,5}\(|new\s{1,5}function\b|process\.env|os\.environ|\/bin\/(?:ba|z)?sh\b|powershell|cmd\.exe|\bfunction\s{0,5}\(|=>|\bimport\s{1,5}[a-z_][\w.]{0,60}\s{0,5}(?:$|;|\n)/i;

export function looksLikePayload(s: string): boolean {
  return URL_LIKE.test(s) || CODE_LIKE.test(s) || scanShell(s).length > 0;
}

export function isPrintable(s: string): boolean {
  if (s.length === 0) return false;
  let good = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 9 || c === 10 || c === 13 || (c >= 0x20 && c < 0x7f)) good++;
  }
  return good / s.length >= 0.9;
}

export const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;
const BASE64URL = /^[A-Za-z0-9_-]+={0,2}$/;
export const HEX = /^(?:[0-9a-fA-F]{2})+$/;

/** Decodes a literal that is entirely hex or base64; undefined otherwise. */
export function decodeLiteral(s: string): string | undefined {
  if (HEX.test(s)) return Buffer.from(s, 'hex').toString('latin1');
  if (s.length % 4 !== 1 && (BASE64.test(s) || BASE64URL.test(s))) return Buffer.from(s, 'base64').toString('latin1');
  return undefined;
}

export interface PayloadIssues {
  readonly hidden: RuleIssue;
  readonly undecodable: RuleIssue;
}

/** One hit per issue (the first), plus the decoded-payload budget of one file. */
export class HitCollector {
  private readonly hits = new Map<RuleIssue, Hit>();
  private budget = PAYLOAD_BUDGET;
  private readonly issues: PayloadIssues;

  constructor(issues: PayloadIssues) {
    this.issues = issues;
  }

  add(issue: RuleIssue, line?: number, excerpt?: string): void {
    if (this.hits.has(issue)) return;
    const h: { -readonly [K in keyof Hit]: Hit[K] } = { issue };
    if (line !== undefined && line > 0) h.line = line;
    const quote = excerpt?.slice(0, 160);
    if (quote !== undefined && quote !== '') h.excerpt = quote;
    this.hits.set(issue, h);
  }

  has(issue: RuleIssue): boolean {
    return this.hits.has(issue);
  }

  /** Checks decoded text; the decoded text itself is the excerpt. */
  payload(value: string, line?: number): void {
    if (this.budget <= 0) {
      this.add(this.issues.undecodable, line);
      return;
    }
    this.budget -= value.length;
    if (looksLikePayload(value)) this.add(this.issues.hidden, line, value);
  }

  /** Tries a long literal as base64 / hex and checks the result. */
  encodedLiteral(value: string, line?: number): void {
    if (value.length < ENCODED_LITERAL_MIN || value.length > MAX_STRING) return;
    const decoded = decodeLiteral(value);
    if (decoded !== undefined && isPrintable(decoded)) this.payload(decoded, line);
  }

  result(): Hit[] {
    return [...this.hits.values()];
  }
}
