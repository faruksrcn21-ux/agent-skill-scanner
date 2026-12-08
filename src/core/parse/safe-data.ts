// T-A4 / T-B4: parsed data is rebuilt as frozen, null-prototype objects with bounded depth and size.
// Keys that could reach an object prototype are rejected outright.
import type { Limits } from '../limits/index.ts';

export type SafeData = null | boolean | number | string | readonly SafeData[] | SafeObject;
export interface SafeObject {
  readonly [key: string]: SafeData;
}

export type ParseFailure =
  | 'syntax'
  | 'forbidden-key'
  | 'duplicate-key'
  | 'unsupported-key'
  | 'unsupported-tag'
  | 'too-deep'
  | 'too-many-nodes'
  | 'too-large'
  | 'timeout'
  | 'budget-exhausted'
  | 'crash'
  | 'integrity';

export type ParseOutcome = { readonly ok: true; readonly value: SafeData } | { readonly ok: false; readonly reason: ParseFailure };

export type DataLimits = Pick<Limits, 'maxDataDepth' | 'maxDataNodes'>;

const FORBIDDEN_KEYS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype']);

/** Thrown inside a conversion and turned into a failed outcome at its boundary. */
export class ParseFail extends Error {
  readonly reason: ParseFailure;
  constructor(reason: ParseFailure) {
    super(reason);
    this.reason = reason;
  }
}

/** Counts nodes and checks depth while data is being built. */
export class DataBudget {
  private nodes = 0;
  private readonly limits: DataLimits;

  constructor(limits: DataLimits) {
    this.limits = limits;
  }

  /** Call once per node; `containerDepth` is the depth of the container being opened (root = 1). */
  node(containerDepth = 0): void {
    if (++this.nodes > this.limits.maxDataNodes) throw new ParseFail('too-many-nodes');
    if (containerDepth > this.limits.maxDataDepth) throw new ParseFail('too-deep');
  }
}

/** Adds one key to a null-prototype object, enforcing the key rules (T-A4). */
export function setKey(target: Record<string, SafeData>, key: string, value: SafeData): void {
  if (FORBIDDEN_KEYS.has(key)) throw new ParseFail('forbidden-key');
  if (Object.hasOwn(target, key)) throw new ParseFail('duplicate-key');
  target[key] = value;
}

export const newObject = (): Record<string, SafeData> => Object.create(null) as Record<string, SafeData>;

/**
 * Rebuilds plain parsed data (JSON.parse output, or data received from a worker) as SafeData.
 * Recursion is bounded by maxDataDepth, which keeps it far from the stack limit.
 */
export function toSafeData(input: unknown, limits: DataLimits): SafeData {
  const budget = new DataBudget(limits);
  const walk = (value: unknown, depth: number): SafeData => {
    if (value === null || typeof value === 'boolean' || typeof value === 'number' || typeof value === 'string') {
      budget.node();
      return value;
    }
    if (Array.isArray(value)) {
      budget.node(depth + 1);
      return Object.freeze(value.map((item: unknown) => walk(item, depth + 1)));
    }
    if (typeof value === 'object') {
      budget.node(depth + 1);
      const out = newObject();
      for (const key of Object.keys(value)) {
        setKey(out, key, walk((value as Record<string, unknown>)[key], depth + 1));
      }
      return Object.freeze(out);
    }
    throw new ParseFail('crash'); // undefined, function, bigint …: never produced by our parsers
  };
  return walk(input, 0);
}

/** Runs a conversion and turns a ParseFail (or stack exhaustion) into a failed outcome. */
export function outcomeOf(run: () => SafeData): ParseOutcome {
  try {
    return Object.freeze({ ok: true as const, value: run() });
  } catch (err) {
    if (err instanceof ParseFail) return Object.freeze({ ok: false as const, reason: err.reason });
    if (err instanceof RangeError) return Object.freeze({ ok: false as const, reason: 'too-deep' as const });
    return Object.freeze({ ok: false as const, reason: 'syntax' as const });
  }
}
