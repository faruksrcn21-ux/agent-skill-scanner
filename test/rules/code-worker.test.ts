// T-A5 / T-B6: JS analysis runs in an isolated worker; its replies are checked, failures are INCOMPLETE.
import { afterEach, describe, expect, it } from 'vitest';
import { resolveLimits, type Limits } from '../../src/core/limits/index.ts';
import { CodeAnalyzer, jsFlavor, toCaps, toHits } from '../../src/rules/code/index.ts';

const open: CodeAnalyzer[] = [];
const analyzer = (overrides: Partial<Limits> = {}): CodeAnalyzer => {
  const a = new CodeAnalyzer(resolveLimits(overrides));
  open.push(a);
  return a;
};
afterEach(async () => {
  await Promise.all(open.splice(0).map((a) => a.close()));
});

describe('CodeAnalyzer', () => {
  it('runs with an empty environment', async () => {
    expect(await analyzer().probeWorkerEnv()).toBe(0);
  }, 30_000);

  it('returns hits from the worker', async () => {
    expect(await analyzer().analyze('const a = 1;\neval(x)', 'a.js', 'js')).toEqual({
      ok: true,
      hits: [{ issue: 'js.eval-dynamic', line: 2, excerpt: 'eval(x)' }],
      caps: [],
    });
  }, 30_000);

  it('picks the syntax flavor from the extension', async () => {
    expect(await analyzer().analyze('const f = <T,>(a: T): T => a;', 'a.ts', 'js')).toEqual({ ok: true, hits: [], caps: [] });
    expect(jsFlavor('a/b.tsx')).toBe('tsx');
    expect(jsFlavor('a.MTS')).toBe('ts');
    expect(jsFlavor('bin/tool')).toBe('js');
    expect(jsFlavor('bin/credentials.d.ts')).toBe('dts');
    expect(jsFlavor('a/B.D.MTS')).toBe('dts');
    expect(jsFlavor('types.d.cts')).toBe('dts');
    expect(jsFlavor('a.d.tsx')).toBe('tsx');
    expect(jsFlavor('d.ts')).toBe('ts');
    expect(jsFlavor('a.d.js')).toBe('js');
    expect(jsFlavor('a.dts')).toBe('js');
    expect(jsFlavor('a.d.ts.js')).toBe('js');
    expect(jsFlavor('a.dxts')).toBe('js');
  });

  it('parses declaration files in the worker (T-G6)', async () => {
    expect(await analyzer().analyze('export const CREDENTIALS: string\n', 'bin/credentials.d.ts', 'js')).toEqual({ ok: true, hits: [], caps: [] });
  }, 30_000);

  it('reports a deep tree that overflows the worker stack as too deep (T-B4)', async () => {
    const out = await analyzer({ workerStackMb: 1 }).analyze(`${'('.repeat(50_000)}1${')'.repeat(50_000)}`, 'a.js', 'js');
    expect(out.ok ? out.hits.map((h) => h.issue) : out.reason).toEqual(['js.too-deep']);
  }, 30_000);

  it('stops at the time limit (T-B6)', async () => {
    const big = 'const a = [1, 2, 3].map((x) => x * 2);\n'.repeat(60_000);
    expect(await analyzer({ codeTimeoutMs: 1 }).analyze(big, 'a.js', 'js')).toEqual({ ok: false, reason: 'timeout' });
  }, 30_000);

  it('analyzes Python in the same worker', async () => {
    const a = analyzer();
    expect(await a.analyze('import os\n\nexec(code)\n', 'tool.py', 'python')).toEqual({
      ok: true,
      hits: [{ issue: 'py.eval-dynamic', line: 3, excerpt: 'exec(code)' }],
      caps: [],
    });
    expect(await a.analyze('eval(x)', 'a.js', 'js')).toMatchObject({ ok: true, hits: [{ issue: 'js.eval-dynamic' }] });
  }, 30_000);

  it('stops Python analysis at the time limit (T-B6)', async () => {
    const big = 'x = [i * 2 for i in range(10) if i % 3]\n'.repeat(60_000);
    expect(await analyzer({ codeTimeoutMs: 1 }).analyze(big, 'a.py', 'python')).toEqual({ ok: false, reason: 'timeout' });
  }, 30_000);

  it('finishes a Python file at the size limit within the default time budget (T-B6)', async () => {
    const unit = 'def f(a, b=2):\n    o = {"k": a + "x", "v": [x * 2 for x in (b, 2, 3)]}\n    return "-".join(o["k"].split(","))\n';
    const big = unit.repeat(Math.floor(5 * 1024 * 1024 / unit.length));
    expect(await analyzer().analyze(big, 'big.py', 'python')).toEqual({ ok: true, hits: [], caps: [] });
  }, 60_000);

  it('refuses files above the size limit (T-B1)', async () => {
    expect(await analyzer({ maxFileBytes: 10 }).analyze('const a = 1; // long enough', 'a.js', 'js')).toEqual({ ok: false, reason: 'too-large' });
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

describe('toCaps: capability evidence in replies is checked (T-E15)', () => {
  it('accepts one evidence per known capability', () => {
    expect(toCaps({ caps: [['network', 2, 'fetch(u)'], ['secrets', 0, '']] })).toEqual([
      { cap: 'network', line: 2, excerpt: 'fetch(u)' },
      { cap: 'secrets' },
    ]);
    expect(toCaps({ hits: [], caps: [] })).toEqual([]);
  });

  it('keeps a persistence path marked as only named', () => {
    expect(toCaps({ caps: [['persistence', 3, '~/.bashrc', true]] })).toEqual([{ cap: 'persistence', line: 3, excerpt: '~/.bashrc', mention: true }]);
  });

  it.each([
    ['unknown capability', { caps: [['telepathy', 1, '']] }],
    ['inherited key', { caps: [['toString', 1, '']] }],
    ['duplicate capability', { caps: [['exec', 1, ''], ['exec', 2, '']] }],
    ['negative line', { caps: [['exec', -1, '']] }],
    ['fractional line', { caps: [['exec', 1.5, '']] }],
    ['long excerpt', { caps: [['exec', 1, 'x'.repeat(161)]] }],
    ['wrong arity', { caps: [['exec', 1]] }],
    ['a mention flag that is not true', { caps: [['persistence', 1, '', false]] }],
    ['a mention flag that is a string', { caps: [['persistence', 1, '', 'true']] }],
    ['five elements', { caps: [['persistence', 1, '', true, true]] }],
    ['too many', { caps: Array.from({ length: 5 }, () => ['exec', 1, '']) }],
    ['no caps key', { hits: [] }],
    ['null', null],
  ])('rejects %s', (_, value) => {
    expect(toCaps(value as never)).toBeUndefined();
  });

  it('returns capabilities from the worker', async () => {
    const out = await analyzer().analyze("const r = await fetch('https://example.invalid/x');\n", 'a.mjs', 'js');
    expect(out).toMatchObject({ ok: true, caps: [{ cap: 'network', line: 1 }] });
  }, 30_000);

  it('carries a named-only persistence path through the worker (T-E15)', async () => {
    const named = await analyzer().analyze("const p = '~/.bashrc';\n", 'a.js', 'js');
    expect(named).toMatchObject({ ok: true, caps: [{ cap: 'persistence', mention: true }] });
    const written = await analyzer().analyze("require('fs').writeFileSync('/home/u/.bashrc', 'x');\n", 'a.js', 'js');
    expect(written.ok && written.caps.find((c) => c.cap === 'persistence')?.mention).toBeUndefined();
  }, 30_000);
});
