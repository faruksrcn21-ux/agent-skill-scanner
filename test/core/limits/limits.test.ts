import { describe, expect, it } from 'vitest';
import { DEFAULT_LIMITS, LimitsConfigError, resolveLimits } from '../../../src/core/limits/index.ts';

describe('limits', () => {
  it('defaults match THREAT_MODEL.md (T-B1, T-B2, T-B3)', () => {
    expect(DEFAULT_LIMITS.maxFileBytes).toBe(5 * 1024 * 1024);
    expect(DEFAULT_LIMITS.maxFileCount).toBe(5000);
    expect(DEFAULT_LIMITS.maxCompressionRatio).toBe(100);
    expect(Object.isFrozen(DEFAULT_LIMITS)).toBe(true);
  });

  it('applies valid overrides and freezes the result', () => {
    const limits = resolveLimits({ maxFileCount: 10 });
    expect(limits.maxFileCount).toBe(10);
    expect(limits.maxFileBytes).toBe(DEFAULT_LIMITS.maxFileBytes);
    expect(Object.isFrozen(limits)).toBe(true);
  });

  it('returns the defaults when nothing is overridden', () => {
    expect(resolveLimits()).toEqual(DEFAULT_LIMITS);
  });

  it.each([0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 60])('rejects invalid value %s', (value) => {
    expect(() => resolveLimits({ maxFileBytes: value })).toThrow(LimitsConfigError);
  });

  it('rejects unknown keys, including __proto__ (T-A4)', () => {
    expect(() => resolveLimits({ maxFileBytez: 1 } as never)).toThrow(LimitsConfigError);
    const polluted = JSON.parse('{"__proto__": {"maxFileBytes": 1}}') as never;
    expect(() => resolveLimits(polluted)).toThrow(LimitsConfigError);
  });
});
