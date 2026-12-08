import { describe, expect, it } from 'vitest';
import { Deadline, DEFAULT_LIMITS, LimitsConfigError, resolveLimits } from '../../../src/core/limits/index.ts';

describe('Deadline (T-B6)', () => {
  it('counts down and expires', () => {
    let t = 1000;
    const d = new Deadline(500, () => t);
    expect(d.remainingMs()).toBe(500);
    t = 1400;
    expect(d.remainingMs()).toBe(100);
    expect(d.expired).toBe(false);
    t = 1600;
    expect(d.remainingMs()).toBe(0);
    expect(d.expired).toBe(true);
  });

  it('a zero budget is expired immediately', () => {
    expect(new Deadline(0).expired).toBe(true);
  });
});

describe('limits', () => {
  it('defaults match THREAT_MODEL.md (T-B1, T-B2, T-B3)', () => {
    expect(DEFAULT_LIMITS.maxFileBytes).toBe(5 * 1024 * 1024);
    expect(DEFAULT_LIMITS.maxFileCount).toBe(5000);
    expect(DEFAULT_LIMITS.maxCompressionRatio).toBe(100);
    expect(DEFAULT_LIMITS.maxDataDepth).toBeGreaterThan(0);
    expect(DEFAULT_LIMITS.maxAstDepth).toBeGreaterThan(0);
    expect(resolveLimits({ maxAstDepth: 50 }).maxAstDepth).toBe(50);
    expect(() => resolveLimits({ maxAstDepth: 0 })).toThrow();
    expect(DEFAULT_LIMITS.parseTimeoutMs).toBeLessThan(DEFAULT_LIMITS.totalTimeoutMs);
    expect(DEFAULT_LIMITS.codeTimeoutMs).toBeLessThan(DEFAULT_LIMITS.totalTimeoutMs);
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
