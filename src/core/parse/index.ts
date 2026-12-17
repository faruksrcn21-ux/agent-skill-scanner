// Parsing of scanned files (T-A4, T-A5, T-B4, T-B6). Parsers run in an isolated worker; results are
// frozen, null-prototype data; every failure is a reason that maps to an INCOMPLETE finding.
import { type Deadline, DEFAULT_LIMITS, type Limits } from '../limits/index.ts';
import type { Finding, ThreatId } from '../types.ts';
import { IsolatedParser } from './isolate.ts';
import type { ParseFailure, ParseOutcome } from './safe-data.ts';

export type { ParseFailure, ParseOutcome, SafeData, SafeObject } from './safe-data.ts';
export { IsolatedParser } from './isolate.ts';
export type { JsFlavor, WorkerReply, WorkerTask } from './protocol.ts';

export interface Parser {
  parseJson(text: string): Promise<ParseOutcome>;
  /** One YAML document; more than one is a syntax error. */
  parseYaml(text: string): Promise<ParseOutcome>;
  /** A YAML file of any number of documents, as a list with one entry per document. */
  parseYamlStream(text: string): Promise<ParseOutcome>;
  /** Self-check: number of environment variables visible inside the worker (expected: 0). */
  probeWorkerEnv(): Promise<number>;
  /** Stops the worker. The parser starts a new one if it is used again. */
  close(): Promise<void>;
}

export function createParser(limits: Limits = DEFAULT_LIMITS, deadline?: Deadline): Parser {
  const isolated = new IsolatedParser(limits, deadline);
  const data = { maxDataDepth: limits.maxDataDepth, maxDataNodes: limits.maxDataNodes };
  return Object.freeze({
    parseJson: (text: string) => isolated.run({ kind: 'json', text, limits: data }),
    parseYaml: (text: string) => isolated.run({ kind: 'yaml', text, limits: data }),
    parseYamlStream: (text: string) => isolated.run({ kind: 'yaml-stream', text, limits: data }),
    probeWorkerEnv: async () => {
      const outcome = await isolated.run({ kind: 'probe-env' });
      return outcome.ok && typeof outcome.value === 'number' ? outcome.value : -1;
    },
    close: () => isolated.close(),
  });
}

export const FAILURE_FINDINGS: Readonly<Record<ParseFailure, readonly [ThreatId, string]>> = Object.freeze({
  syntax: ['T-G6', 'File could not be parsed; it was not analyzed.'],
  'forbidden-key': ['T-A4', 'File contains a prototype key (__proto__, constructor, prototype); it was not analyzed.'],
  'duplicate-key': ['T-A4', 'File contains duplicate keys; parsers disagree on which value wins.'],
  'unsupported-key': ['T-A4', 'File uses complex (non-scalar) mapping keys, which are not supported.'],
  'unsupported-tag': ['T-A4', 'File uses YAML tags outside the core schema (other parsers may execute them).'],
  'too-deep': ['T-B4', 'File nesting exceeds the depth limit; it was not analyzed.'],
  'too-many-nodes': ['T-B4', 'File expands to more nodes than the limit (possible alias bomb); it was not analyzed.'],
  'too-large': ['T-B1', 'File exceeds the size limit for parsing; it was not analyzed.'],
  timeout: ['T-B6', 'Parsing exceeded the time budget; the parser was stopped.'],
  'budget-exhausted': ['T-B6', 'The scan time budget ran out before this file was parsed.'],
  crash: ['T-A5', 'The isolated parser crashed or ran out of memory; the file was not analyzed.'],
  integrity: ['T-H1', 'A bundled parser component failed its integrity check; the file was not analyzed.'],
});

/** Every parse failure is INCOMPLETE: the file was not analyzed (T-G6). */
export function parseFailureFinding(reason: ParseFailure, untrustedLocation?: string): Finding {
  const [threatId, message] = FAILURE_FINDINGS[reason];
  const base = { code: `parse.${reason}`, threatId, severity: 'incomplete' as const, message };
  return Object.freeze(untrustedLocation === undefined ? base : { ...base, untrustedLocation });
}
