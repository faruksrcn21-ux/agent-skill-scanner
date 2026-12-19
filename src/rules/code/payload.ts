// Shared by the JS and Python analyzers (T-E1): limits on constant folding, decoding of encoded
// literals, and the test for whether decoded text is a payload (commands, code or URLs).
import { CAP_EXCERPT, type CapEvidence, type Capability, PATH_CAPS, pathCapabilities } from '../claims/capability.ts';
import type { Hit, RuleIssue } from '../sink.ts';
import { scanShell } from '../text/shell.ts';

/** Folded values longer than this are treated as unknown. */
export const MAX_STRING = 100_000;
/** Recursion limit of folding and reference resolution. */
export const MAX_FOLD_DEPTH = 100;
/** Total characters of decoded text checked per file; past it, decoding is reported as undecodable. */
export const PAYLOAD_BUDGET = 5_000_000;
/**
 * T-E15: a persistence path in a file that neither changes files nor runs commands is only named there
 * (a constant, a printed or read path): its evidence is marked, and the claim finding is a review.
 */
export function markMention(caps: CapEvidence[], changesFiles: boolean): CapEvidence[] {
  if (changesFiles || caps.some((c) => c.cap === 'exec')) return caps;
  return caps.map((c) => (PATH_CAPS.has(c.cap) ? { ...c, mention: true } : c));
}

/**
 * T-E15: regex syntax. A pattern that matches credential or persistence paths (a scanner's, a linter's) opens none;
 * nor does a host pattern whose escaped dot looks like a Windows path (`bedrock\.api\.aws(?=/|$)`).
 */
const REGEX_SYNTAX = /\(\?(?:[:=!]|<[=!])|\[\^|\\[dDwWsS][+*?{})\]|]|\.[*+]\)|\)\?\$/;
/** A plain word of prose, with the punctuation that may follow it. */
const PROSE_WORD = /^[A-Za-z][a-z]{1,20}[,.;:!?)]?$/;
/** Plain words that make a string prose: a message or help text for a reader, not a path or a command. */
const PROSE_MIN_WORDS = 6;

/**
 * T-E15: a string that names a path for a reader or matches paths, but is no path the code opens: a message or a
 * help text ("add this to ~/.bashrc"), or a regex. Code that writes the path or runs the text still counts in
 * full: the evidence of the call that does it replaces this.
 */
export function namesOnly(value: string): boolean {
  // A bare word ('crontab' as a field name): a command list runs it through the command rules, which count in full.
  if (REGEX_SYNTAX.test(value) || /^[A-Za-z_]{1,40}$/.test(value)) return true;
  let words = 0;
  for (const token of value.slice(0, 4000).split(/\s+/)) if (PROSE_WORD.test(token) && ++words >= PROSE_MIN_WORDS) return true;
  return false;
}

/** Capabilities whose path a string can name without the code using it (T-E15). */
const NAMED_CAPS: ReadonlySet<Capability> = new Set<Capability>(['secrets', 'persistence', 'mcp-config']);

/** Total characters of strings checked for credential and persistence paths per file (T-B5). */
export const STRING_BUDGET = 20_000_000;
/** String literals at least this long are tried as base64 / hex. */
export const ENCODED_LITERAL_MIN = 32;

const URL_LIKE = /\b(?:https?|wss?|ftp):\/\/[^\s'"]{3,}/i;
/** An arrow function needs a parameter and a body around "=>": not a run of ASCII ("<=>?") in a test vector. */
const CODE_LIKE =
  /\b(?:require|import|__import__|exec|eval|compile)\s{0,5}\(|child_process|\b(?:execsync|execfile|spawn|spawnsync|popen|system|check_output)\s{0,5}\(|new\s{1,5}function\b|process\.env|os\.environ|\/bin\/(?:ba|z)?sh\b|powershell|cmd\.exe|\bfunction\s{0,5}\(|[\w$)]\s{0,3}=>\s{0,3}[\w$({[]|\bimport\s{1,5}[a-z_][\w.]{0,60}\s{0,5}(?:$|;|\n)/i;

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

export interface CodeFacts {
  readonly hits: Hit[];
  /** What the code can do, for the claim comparison (T-E15). */
  readonly caps: CapEvidence[];
}

export interface PayloadIssues {
  readonly hidden: RuleIssue;
  readonly undecodable: RuleIssue;
}

/** One hit per issue and one evidence per capability (the first), plus the decoded-payload budget of one file. */
export class HitCollector {
  private readonly hits = new Map<RuleIssue, Hit>();
  private readonly caps = new Map<Capability, CapEvidence>();
  private budget = PAYLOAD_BUDGET;
  private stringBudget = STRING_BUDGET;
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
    this.strings(value, line);
  }

  /**
   * Records what the code can do (T-E15): the first evidence of each capability. Evidence that only names a path
   * (`named`) gives way to the first that acts on one.
   */
  capability(cap: Capability, line?: number, excerpt?: string, named = false): void {
    const known = this.caps.get(cap);
    if (known !== undefined && (known.mention !== true || named)) return;
    const e: { -readonly [K in keyof CapEvidence]: CapEvidence[K] } = { cap };
    if (named) e.mention = true;
    if (line !== undefined && line > 0) e.line = line;
    const quote = excerpt?.slice(0, CAP_EXCERPT);
    if (quote !== undefined && quote !== '') e.excerpt = quote;
    this.caps.set(cap, e);
  }

  /**
   * A string value fixed in code (or decoded from it) that names a credential store or a persistence point. With
   * `named` (a module specifier), or when the text is a message or a regex, it only names the path.
   */
  strings(value: string, line?: number, named = false): void {
    if (value === '' || [...NAMED_CAPS].every((c) => this.caps.has(c) && this.caps.get(c)?.mention !== true)) return;
    if (this.stringBudget <= 0) {
      // Past the budget the rest of the strings are not checked: reported, never silently skipped.
      this.add(this.issues.undecodable, line);
      return;
    }
    this.stringBudget -= value.length;
    const caps = pathCapabilities(value);
    if (caps.length === 0) return;
    const onlyNamed = named || namesOnly(value);
    for (const cap of caps) this.capability(cap, line, value, onlyNamed); // pathCapabilities gives only NAMED_CAPS
  }

  capabilities(): CapEvidence[] {
    return [...this.caps.values()];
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
