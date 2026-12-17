// T-A5 / T-B6: parsers run in a worker with memory and time limits; any failure is INCOMPLETE.
import { afterEach, describe, expect, it } from 'vitest';
import { Deadline, resolveLimits, type Limits } from '../../../src/core/limits/index.ts';
import { createParser, IsolatedParser, parseFailureFinding, type Parser } from '../../../src/core/parse/index.ts';

const open: Parser[] = [];
const parser = (overrides: Partial<Limits> = {}, deadline?: Deadline): Parser => {
  const p = createParser(resolveLimits(overrides), deadline);
  open.push(p);
  return p;
};
afterEach(async () => {
  await Promise.all(open.splice(0).map((p) => p.close()));
});

/** A big but valid YAML document: slow enough to hit a 1 ms budget. */
const bigYaml = Array.from({ length: 30_000 }, (_, i) => `key${i}: value ${i}`).join('\n');

describe('isolated parsing', () => {
  it('parses JSON and YAML in the worker and rebuilds null-prototype data', async () => {
    const p = parser();
    const j = await p.parseJson('{"a":{"b":[1,2]}}');
    const y = await p.parseYaml('name: demo\ntools: [Read]');
    expect(j.ok && JSON.parse(JSON.stringify(j.value))).toEqual({ a: { b: [1, 2] } });
    expect(y.ok && JSON.parse(JSON.stringify(y.value))).toEqual({ name: 'demo', tools: ['Read'] });
    if (!j.ok || j.value === null || typeof j.value !== 'object') throw new Error('unexpected');
    expect(Object.getPrototypeOf(j.value)).toBeNull();
  });

  it('parses multi-document YAML as a stream in the worker, and not as one document', async () => {
    const p = parser();
    const s = await p.parseYamlStream('kind: A\n---\nkind: B\n');
    expect(s.ok && JSON.parse(JSON.stringify(s.value))).toEqual([{ kind: 'A' }, { kind: 'B' }]);
    if (!s.ok || !Array.isArray(s.value)) throw new Error('unexpected');
    expect(Object.getPrototypeOf(s.value[0])).toBeNull();
    expect(await p.parseYaml('kind: A\n---\nkind: B\n')).toEqual({ ok: false, reason: 'syntax' });
    expect(await p.parseYamlStream('a: 1\n---\nx: !custom y\n')).toEqual({ ok: false, reason: 'unsupported-tag' });
  });

  it('passes hostile-input failures through from the worker', async () => {
    const p = parser();
    expect(await p.parseJson('{"__proto__":{"x":1}}')).toEqual({ ok: false, reason: 'forbidden-key' });
    expect(await p.parseYaml('x: !!python/object/apply:os.system ["echo"]')).toEqual({ ok: false, reason: 'unsupported-tag' });
  });

  it('T-B6 kills a worker that runs past the per-file budget, then recovers', async () => {
    const p = parser({ parseTimeoutMs: 1 });
    expect(await p.parseYaml(bigYaml)).toEqual({ ok: false, reason: 'timeout' });
    const relaxed = parser();
    expect((await relaxed.parseYaml('a: 1')).ok).toBe(true);
  });

  it('T-A5 reports a worker that runs out of memory as a crash, then recovers', async () => {
    const p = parser({ workerHeapMb: 16, maxDataNodes: 10_000_000, maxFileBytes: 64 * 1024 * 1024, parseTimeoutMs: 30_000 });
    const huge = `[${Array.from({ length: 400_000 }, (_, i) => `{"k":"${'v'.repeat(20)}${i}"}`).join(',')}]`;
    expect(await p.parseJson(huge)).toEqual({ ok: false, reason: 'crash' });
    expect((await p.parseJson('{"a":1}')).ok).toBe(true);
  }, 60_000);

  it('T-B6 refuses to start when the scan budget is exhausted', async () => {
    const p = parser({}, new Deadline(0));
    expect(await p.parseJson('{}')).toEqual({ ok: false, reason: 'budget-exhausted' });
  });

  it('T-B1 refuses oversized input without sending it to the worker', async () => {
    const p = parser({ maxFileBytes: 10 });
    expect(await p.parseJson('{"a":"0123456789"}')).toEqual({ ok: false, reason: 'too-large' });
  });

  it('queues concurrent calls and answers each one', async () => {
    const p = parser();
    const results = await Promise.all(Array.from({ length: 20 }, (_, i) => p.parseJson(`{"i":${i}}`)));
    expect(results.map((r) => r.ok && (r.value as { i: number }).i)).toEqual(Array.from({ length: 20 }, (_, i) => i));
  });

  it('the worker sees no environment variables (V2)', async () => {
    const p = parser();
    expect(await p.probeWorkerEnv()).toBe(0);
  });

  it('close() is idempotent and a closed parser restarts on demand', async () => {
    const p = parser();
    await p.close();
    await p.close();
    expect((await p.parseJson('[]')).ok).toBe(true);
  });
});

describe('parseFailureFinding', () => {
  it.each([
    ['forbidden-key', 'T-A4'],
    ['too-deep', 'T-B4'],
    ['too-many-nodes', 'T-B4'],
    ['timeout', 'T-B6'],
    ['budget-exhausted', 'T-B6'],
    ['crash', 'T-A5'],
    ['integrity', 'T-H1'],
    ['too-large', 'T-B1'],
    ['syntax', 'T-G6'],
  ] as const)('%s → INCOMPLETE finding with %s', (reason, threatId) => {
    expect(parseFailureFinding(reason, 'package.json')).toMatchObject({
      code: `parse.${reason}`,
      threatId,
      severity: 'incomplete',
      untrustedLocation: 'package.json',
    });
  });
});

describe('IsolatedParser worker source (T-A3)', () => {
  it('only starts workers from local files, never data: or remote URLs', () => {
    const limits = resolveLimits();
    expect(() => new IsolatedParser(limits, undefined, new URL('data:text/javascript,1'))).toThrow(TypeError);
    expect(() => new IsolatedParser(limits, undefined, new URL('https://example.invalid/w.js'))).toThrow(TypeError);
  });
});
