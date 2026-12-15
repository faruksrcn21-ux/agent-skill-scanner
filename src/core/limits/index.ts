// Resource limits (T-B1, T-B2, T-B3). Time and depth budgets (T-B4, T-B6) are added with src/core/parse.

export interface Limits {
  /** T-B1: maximum size of one extracted file. */
  readonly maxFileBytes: number;
  /** T-B1: maximum size of the input archive itself. */
  readonly maxInputBytes: number;
  /** T-B2: maximum number of entries in one package. */
  readonly maxFileCount: number;
  /** T-B3: maximum total uncompressed bytes of one package. */
  readonly maxTotalBytes: number;
  /** T-B3: maximum uncompressed / compressed ratio. */
  readonly maxCompressionRatio: number;
  /**
   * T-B3: the ratio is enforced only once the output passes this many bytes,
   * so small, highly repetitive files do not trip it.
   */
  readonly ratioFloorBytes: number;
  /**
   * T-E3 / T-B3: how many archive levels are opened, the outer one included (1 = archives inside the package
   * are not opened). Every level shares the outer budgets: entry count, total size and compression ratio.
   */
  readonly maxArchiveDepth: number;
  /** T-B1: maximum size of one tar metadata record (pax header, GNU long name). */
  readonly maxMetadataBytes: number;
  /** T-B4: maximum nesting depth of parsed data (YAML / JSON). */
  readonly maxDataDepth: number;
  /** T-B4: maximum number of nodes in parsed data, alias expansions included (billion laughs). */
  readonly maxDataNodes: number;
  /** T-B4: maximum nesting depth of a JavaScript / TypeScript syntax tree. */
  readonly maxAstDepth: number;
  /** T-B6: time budget for parsing one file; the worker is killed when it runs out. */
  readonly parseTimeoutMs: number;
  /**
   * T-B6: time budget for analyzing one code file (JavaScript, Python). Parsing and walking the syntax tree of a
   * file at maxFileBytes takes several seconds, so this is longer than parseTimeoutMs.
   */
  readonly codeTimeoutMs: number;
  /** T-B6: time budget for the whole scan. */
  readonly totalTimeoutMs: number;
  /** T-A5: heap limit of a parser worker. */
  readonly workerHeapMb: number;
  /**
   * T-A5: heap limit of the code analysis worker (JavaScript, Python). Babel syntax trees take about 80 bytes per
   * byte of source, so a file at maxFileBytes needs several hundred MB.
   */
  readonly codeWorkerHeapMb: number;
  /** T-A5 / T-B4: stack limit of a parser worker. */
  readonly workerStackMb: number;
}

const MiB = 1024 * 1024;

export const DEFAULT_LIMITS: Limits = Object.freeze({
  maxFileBytes: 5 * MiB,
  maxInputBytes: 100 * MiB,
  maxFileCount: 5000,
  maxTotalBytes: 200 * MiB,
  maxCompressionRatio: 100,
  ratioFloorBytes: 1 * MiB,
  maxArchiveDepth: 3,
  maxMetadataBytes: 64 * 1024,
  maxDataDepth: 64,
  maxDataNodes: 100_000,
  maxAstDepth: 1_000,
  parseTimeoutMs: 5_000,
  codeTimeoutMs: 30_000,
  totalTimeoutMs: 300_000,
  workerHeapMb: 256,
  codeWorkerHeapMb: 1024,
  workerStackMb: 4,
});

/**
 * T-B6: a time budget shared by every step of one scan. Steps ask how much time is left and treat
 * an exhausted budget as INCOMPLETE.
 */
export class Deadline {
  private readonly end: number;
  private readonly now: () => number;

  constructor(budgetMs: number, now: () => number = () => performance.now()) {
    this.now = now;
    this.end = now() + budgetMs;
  }

  remainingMs(): number {
    return Math.max(0, this.end - this.now());
  }

  get expired(): boolean {
    return this.remainingMs() === 0;
  }
}

/** Invalid limit configuration. This comes from the user's own settings, never from scanned content. */
export class LimitsConfigError extends Error {
  override readonly name = 'LimitsConfigError';
}

const KEYS = Object.keys(DEFAULT_LIMITS) as (keyof Limits)[];

export function resolveLimits(overrides: Partial<Limits> = {}): Limits {
  for (const key of Object.keys(overrides)) {
    if (!(KEYS as string[]).includes(key)) {
      throw new LimitsConfigError(`Unknown limit "${key}".`);
    }
  }
  const resolved: Record<string, number> = Object.create(null) as Record<string, number>;
  for (const key of KEYS) {
    const value = Object.hasOwn(overrides, key) ? overrides[key] : DEFAULT_LIMITS[key];
    if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 1) {
      throw new LimitsConfigError(`Invalid limit "${key}": expected a positive whole number.`);
    }
    resolved[key] = value;
  }
  return Object.freeze({ ...resolved }) as unknown as Limits;
}
