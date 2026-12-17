// Runs code analysis (JavaScript / TypeScript, Python) in an isolated worker (T-A5, T-B6) and checks every
// reply on this side: only known issue codes, line numbers and bounded excerpts are accepted; anything else
// is treated as a crash.
import type { Deadline, Limits } from '../../core/limits/index.ts';
import { IsolatedParser, type JsFlavor, type ParseFailure, type SafeData } from '../../core/parse/index.ts';
import { CAP_EXCERPT, CAPABILITIES, type CapEvidence, type Capability } from '../claims/capability.ts';
import { extensionOf } from '../classify.ts';
import { type Hit, RULE_ISSUES, type RuleIssue } from '../sink.ts';

const CODE_WORKER_URL = new URL(import.meta.url.endsWith('.ts') ? './worker.ts' : './worker.js', import.meta.url);
const MAX_HITS = 64;
const MAX_EXCERPT = 200;

export type CodeLanguage = 'js' | 'python';
export type CodeOutcome =
  | { readonly ok: true; readonly hits: readonly Hit[]; readonly caps: readonly CapEvidence[] }
  | { readonly ok: false; readonly reason: ParseFailure };

/** A TypeScript declaration file: `x.d.ts`, `x.d.mts`, `x.d.cts` (T-G6). */
const DECLARATION_FILE = /\.d\.[mc]?ts$/i;

export function jsFlavor(path: string): JsFlavor {
  const ext = extensionOf(path);
  if (ext === 'tsx') return 'tsx';
  if (DECLARATION_FILE.test(path)) return 'dts';
  return ext === 'ts' || ext === 'mts' || ext === 'cts' ? 'ts' : 'js';
}

const isIssue = (v: unknown): v is RuleIssue => typeof v === 'string' && Object.hasOwn(RULE_ISSUES, v);

/** Rebuilds the hits from a worker reply; undefined when the reply is not exactly what we expect. */
export function toHits(value: SafeData): Hit[] | undefined {
  const raw = typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as { hits?: unknown }).hits : undefined;
  if (!Array.isArray(raw) || raw.length > MAX_HITS) return undefined;
  const hits: Hit[] = [];
  for (const item of raw as unknown[]) {
    if (!Array.isArray(item) || item.length !== 3) return undefined;
    const [issue, line, excerpt] = item as unknown[];
    if (!isIssue(issue) || typeof line !== 'number' || !Number.isSafeInteger(line) || line < 0) return undefined;
    if (typeof excerpt !== 'string' || excerpt.length > MAX_EXCERPT) return undefined;
    const hit: { -readonly [K in keyof Hit]: Hit[K] } = { issue };
    if (line > 0) hit.line = line;
    if (excerpt !== '') hit.excerpt = excerpt;
    hits.push(hit);
  }
  return hits;
}

const isCapability = (v: unknown): v is Capability => typeof v === 'string' && (CAPABILITIES as readonly string[]).includes(v);

/** Rebuilds the capability evidence from a worker reply (one per capability); undefined when malformed. */
export function toCaps(value: SafeData): CapEvidence[] | undefined {
  const raw = typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as { caps?: unknown }).caps : undefined;
  if (!Array.isArray(raw) || raw.length > CAPABILITIES.length) return undefined;
  const caps: CapEvidence[] = [];
  for (const item of raw as unknown[]) {
    // A fourth element, when present, must be true: the persistence path is only named (T-E15).
    if (!Array.isArray(item) || (item.length !== 3 && !(item.length === 4 && item[3] === true))) return undefined;
    const [cap, line, excerpt] = item as unknown[];
    if (!isCapability(cap) || caps.some((c) => c.cap === cap)) return undefined;
    if (typeof line !== 'number' || !Number.isSafeInteger(line) || line < 0) return undefined;
    if (typeof excerpt !== 'string' || excerpt.length > CAP_EXCERPT) return undefined;
    const e: { -readonly [K in keyof CapEvidence]: CapEvidence[K] } = { cap };
    if (line > 0) e.line = line;
    if (excerpt !== '') e.excerpt = excerpt;
    if (item.length === 4) e.mention = true;
    caps.push(e);
  }
  return caps;
}

export class CodeAnalyzer {
  private readonly isolated: IsolatedParser;
  private readonly maxAstDepth: number;

  constructor(limits: Limits, deadline?: Deadline) {
    this.isolated = new IsolatedParser({ ...limits, workerHeapMb: limits.codeWorkerHeapMb, parseTimeoutMs: limits.codeTimeoutMs }, deadline, CODE_WORKER_URL);
    this.maxAstDepth = limits.maxAstDepth;
  }

  async analyze(text: string, path: string, language: CodeLanguage): Promise<CodeOutcome> {
    const maxAstDepth = this.maxAstDepth;
    const outcome = await this.isolated.run(
      language === 'js' ? { kind: 'js', text, flavor: jsFlavor(path), maxAstDepth } : { kind: 'python', text, maxAstDepth },
    );
    if (!outcome.ok) return outcome;
    const hits = toHits(outcome.value);
    const caps = toCaps(outcome.value);
    return hits === undefined || caps === undefined ? { ok: false, reason: 'crash' } : { ok: true, hits, caps };
  }

  /** Self-check: environment variables visible inside the code worker (expected: 0). */
  async probeWorkerEnv(): Promise<number> {
    const outcome = await this.isolated.run({ kind: 'probe-env' });
    return outcome.ok && typeof outcome.value === 'number' ? outcome.value : -1;
  }

  close(): Promise<void> {
    return this.isolated.close();
  }
}
