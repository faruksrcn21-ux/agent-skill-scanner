// T-B4 / T-B5 / T-B6: Python built to make constant folding or decoding explode in time or memory. Each must
// finish quickly with a bounded result; folding gives up (the value stays unknown) instead of growing.
import { deflateSync, gzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { MAX_STRING } from '../../src/rules/code/payload.ts';
import { analyzePython, inflate } from '../../src/rules/python/analyze.ts';
import { pythonParser } from '../../src/rules/python/grammar.ts';

const BUDGET_MS = 3000;
const timed = async (src: string): Promise<{ issues: string[]; ms: number }> => {
  await pythonParser(); // load the grammar outside the timed part
  const start = performance.now();
  const issues = (await analyzePython(src, 1000)).map((h) => h.issue).sort();
  return { issues, ms: performance.now() - start };
};

describe('Python folding bombs (T-B5)', () => {
  it('long doubling chains stop at the fold depth', async () => {
    const lines = ["a0 = 'ab'"];
    for (let i = 1; i <= 5000; i++) lines.push(`a${i} = a${i - 1} + a${i - 1}`);
    lines.push('exec(a5000)');
    const { issues, ms } = await timed(lines.join('\n'));
    expect(ms).toBeLessThan(BUDGET_MS);
    expect(issues).toEqual(['py.eval-dynamic']); // not folded: treated as unknown, which blocks
  });

  it('short doubling chains stop at the length cap', async () => {
    const lines = ["a0 = 'ab'"];
    for (let i = 1; i <= 30; i++) lines.push(`a${i} = a${i - 1} + a${i - 1}`);
    lines.push('exec(a30)'); // 2^31 characters if unbounded
    const { issues, ms } = await timed(lines.join('\n'));
    expect(ms).toBeLessThan(BUDGET_MS);
    expect(issues).toEqual(['py.eval-dynamic']);
  });

  it('huge repeat counts are not evaluated', async () => {
    const { issues, ms } = await timed("s = 'x' * 1000000000\nexec(s)\nt = ['y'] * 1000000000\nexec(''.join(t))");
    expect(ms).toBeLessThan(BUDGET_MS);
    expect(issues).toEqual(['py.eval-dynamic']);
  });

  it('decompression refuses output above the cap while inflating', () => {
    const text = (n: number): string => 'a'.repeat(n);
    for (const pack of [deflateSync, gzipSync]) {
      const gzip = pack === gzipSync;
      expect(inflate(pack(text(MAX_STRING)).toString('latin1'), gzip)).toHaveLength(MAX_STRING);
      expect(inflate(pack(text(MAX_STRING + 1)).toString('latin1'), gzip)).toBeUndefined();
    }
  });

  it('long chains of aliases fold within the depth bound', async () => {
    const lines = ["v0 = 'ev' + 'al'"];
    for (let i = 1; i <= 20_000; i++) lines.push(`v${i} = v${i - 1}`);
    lines.push('globals()[v20000](code)');
    const { ms } = await timed(lines.join('\n'));
    expect(ms).toBeLessThan(BUDGET_MS);
  });

  it('many encoded literals stay within the payload budget', async () => {
    // 2000 literals that decode to 3000 characters each: 6M decoded characters, more than the 5M budget.
    const literal = Buffer.from('a harmless sentence of plain text. '.repeat(86).slice(0, 3000)).toString('base64');
    const { issues, ms } = await timed(`items = [${`"${literal}",`.repeat(2000)}]`);
    expect(ms).toBeLessThan(BUDGET_MS);
    expect(issues).toEqual(['py.undecodable-obfuscation']); // budget spent: reported, not silently skipped
  });

  it('a decompression bomb is cut at the output cap', async () => {
    const bomb = deflateSync(Buffer.alloc(64 * 1024 * 1024)).toString('base64');
    const { issues, ms } = await timed(`import zlib, base64\nexec(zlib.decompress(base64.b64decode('${bomb}')))`);
    expect(ms).toBeLessThan(BUDGET_MS);
    expect(issues).toContain('py.eval-dynamic');
  });

  it('cyclic bindings do not loop', async () => {
    const { issues, ms } = await timed("a = b + 'x'\nb = a + 'x'\nexec(a)");
    expect(ms).toBeLessThan(BUDGET_MS);
    expect(issues).toEqual(['py.eval-dynamic']);
  });

  it('long method chains are cut by the depth limits', async () => {
    const { issues, ms } = await timed(`s = 'abc'${".upper().lower()".repeat(3000)}`);
    expect(ms).toBeLessThan(BUDGET_MS);
    expect(issues).toContain('py.too-deep');
  });

  it('long lines do not slow the regular expressions down (T-B5)', async () => {
    const { ms } = await timed(
      [
        `import os\nos.system('curl -d @${'a'.repeat(500_000)}')`,
        `os.chmod(p, ${'1'.repeat(200_000)})`,
        `x = '${'\\x41'.repeat(100_000)}'`,
      ].join('\n'),
    );
    expect(ms).toBeLessThan(BUDGET_MS);
  });
});
