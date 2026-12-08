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
  /** T-B1: maximum size of one tar metadata record (pax header, GNU long name). */
  readonly maxMetadataBytes: number;
}

const MiB = 1024 * 1024;

export const DEFAULT_LIMITS: Limits = Object.freeze({
  maxFileBytes: 5 * MiB,
  maxInputBytes: 100 * MiB,
  maxFileCount: 5000,
  maxTotalBytes: 200 * MiB,
  maxCompressionRatio: 100,
  ratioFloorBytes: 1 * MiB,
  maxMetadataBytes: 64 * 1024,
});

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
      throw new LimitsConfigError(`Invalid limit "${key}": expected a positive safe integer.`);
    }
    resolved[key] = value;
  }
  return Object.freeze({ ...resolved }) as unknown as Limits;
}
