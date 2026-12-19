// T-B4 / T-B5 / T-B6: inputs built to make constant folding explode in time or memory. Each must finish
// quickly with a bounded result; folding gives up (the value stays unknown) instead of growing.
import { describe, expect, it } from 'vitest';
import { analyzeJs } from '../../src/rules/js/analyze.ts';

const BUDGET_MS = 3000;
/**
 * CPU time of the analysis, not wall time: vitest runs each test file in its own process, so this counts only
 * the work done here. Wall time also counted the other test files running in parallel, and failed now and then
 * on a loaded machine although the analysis itself takes about half the budget.
 */
const timed = (src: string): { issues: string[]; ms: number } => {
  const start = process.cpuUsage();
  const issues = analyzeJs(src, 'js', 1000).map((h) => h.issue);
  const used = process.cpuUsage(start);
  return { issues, ms: (used.user + used.system) / 1000 };
};

describe('folding bombs (T-B5)', () => {
  it('doubling string chains stop at the length cap', () => {
    const lines = ["const a0 = 'ab';"];
    for (let i = 1; i <= 5000; i++) lines.push(`const a${i} = a${i - 1} + a${i - 1};`);
    lines.push('eval(a5000);');
    const { issues, ms } = timed(lines.join('\n'));
    expect(ms).toBeLessThan(BUDGET_MS);
    expect(issues).toEqual(['js.eval-dynamic']); // too long to fold: treated as unknown, which blocks
  });

  it('huge repeat counts are not evaluated', () => {
    const { issues, ms } = timed("const s = 'x'.repeat(1e9); eval(s)");
    expect(ms).toBeLessThan(BUDGET_MS);
    expect(issues).toEqual(['js.eval-dynamic']);
  });

  it('long chains of aliases fold within the depth bound', () => {
    const lines = ["const v0 = 'ev' + 'al';"];
    for (let i = 1; i <= 20_000; i++) lines.push(`const v${i} = v${i - 1};`);
    lines.push('globalThis[v20000](code);');
    const { ms } = timed(lines.join('\n'));
    expect(ms).toBeLessThan(BUDGET_MS);
  });

  it('many encoded literals stay within the payload budget', () => {
    const literal = Buffer.from('a harmless sentence of plain text').toString('base64');
    const { issues, ms } = timed(`const list = [${`"${literal}",`.repeat(200_000)}];`);
    expect(ms).toBeLessThan(BUDGET_MS);
    expect(issues).toEqual(['js.undecodable-obfuscation']); // budget spent: reported, not silently skipped
  });

  it('cyclic bindings do not loop', () => {
    const { issues, ms } = timed('var a = b + 1; var b = a + 1; eval(a)');
    expect(ms).toBeLessThan(BUDGET_MS);
    expect(issues).toEqual(['js.eval-dynamic']);
  });

  it('long method chains are cut by the depth limits', () => {
    const src = `const s = 'abc'${".split('').reverse().join('')".repeat(3000)};`;
    const { issues, ms } = timed(src);
    expect(ms).toBeLessThan(BUDGET_MS);
    expect(issues).toContain('js.too-deep');
  });
});
