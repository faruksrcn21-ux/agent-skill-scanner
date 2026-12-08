// T-A5 / T-B6: JS analysis runs in an isolated worker; its replies are checked, failures are INCOMPLETE.
import { afterEach, describe, expect, it } from 'vitest';
import { resolveLimits, type Limits } from '../../src/core/limits/index.ts';
import { JsAnalyzer, jsFlavor, toHits } from '../../src/rules/js/index.ts';

const open: JsAnalyzer[] = [];
const analyzer = (overrides: Partial<Limits> = {}): JsAnalyzer => {
  const a = new JsAnalyzer(resolveLimits(overrides));
  open.push(a);
  return a;
};
afterEach(async () => {
  await Promise.all(open.splice(0).map((a) => a.close()));
});

describe('JsAnalyzer', () => {
  it('runs with an empty environment', async () => {
    expect(await analyzer().probeWorkerEnv()).toBe(0);
  }, 30_000);

  it('returns hits from the worker', async () => {
    expect(await analyzer().analyze('const a = 1;\neval(x)', 'a.js')).toEqual({
      ok: true,
      hits: [{ issue: 'js.eval-dynamic', line: 2, excerpt: 'eval(x)' }],
    });
  }, 30_000);

  it('picks the syntax flavor from the extension', async () => {
    expect(await analyzer().analyze('const f = <T,>(a: T): T => a;', 'a.ts')).toEqual({ ok: true, hits: [] });
    expect(jsFlavor('a/b.tsx')).toBe('tsx');
    expect(jsFlavor('a.MTS')).toBe('ts');
    expect(jsFlavor('bin/tool')).toBe('js');
  });

  it('reports a deep tree that overflows the worker stack as too deep (T-B4)', async () => {
    const out = await analyzer({ workerStackMb: 1 }).analyze(`${'('.repeat(50_000)}1${')'.repeat(50_000)}`, 'a.js');
    expect(out.ok ? out.hits.map((h) => h.issue) : out.reason).toEqual(['js.too-deep']);
  }, 30_000);

  it('stops at the time limit (T-B6)', async () => {
    const big = 'const a = [1, 2, 3].map((x) => x * 2);\n'.repeat(60_000);
    expect(await analyzer({ parseTimeoutMs: 1 }).analyze(big, 'a.js')).toEqual({ ok: false, reason: 'timeout' });
  }, 30_000);

  it('refuses files above the size limit (T-B1)', async () => {
    expect(await analyzer({ maxFileBytes: 10 }).analyze('const a = 1; // long enough', 'a.js')).toEqual({ ok: false, reason: 'too-large' });
  });
});

describe('toHits: replies are checked', () => {
  it('accepts well-formed hits', () => {
    expect(toHits({ hits: [['js.eval-dynamic', 3, 'eval(x)'], ['js.parse-error', 0, '']] })).toEqual([
      { issue: 'js.eval-dynamic', line: 3, excerpt: 'eval(x)' },
      { issue: 'js.parse-error' },
    ]);
  });

  it.each([
    ['unknown issue', { hits: [['js.made-up', 1, '']] }],
    ['inherited key', { hits: [['toString', 1, '']] }],
    ['negative line', { hits: [['js.eval-dynamic', -1, '']] }],
    ['fractional line', { hits: [['js.eval-dynamic', 1.5, '']] }],
    ['long excerpt', { hits: [['js.eval-dynamic', 1, 'x'.repeat(201)]] }],
    ['wrong arity', { hits: [['js.eval-dynamic', 1]] }],
    ['not a list', { hits: 'js.eval-dynamic' }],
    ['too many hits', { hits: Array.from({ length: 65 }, () => ['js.eval-dynamic', 1, '']) }],
    ['no hits key', {}],
    ['array', []],
    ['null', null],
  ])('rejects %s', (_, value) => {
    expect(toHits(value as never)).toBeUndefined();
  });
});
