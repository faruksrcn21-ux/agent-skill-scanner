// T-B5: the regexes outside the text rules (payload tests, classification, notebook magics, Python literal
// and slice parsing, archive entry paths) run in linear time on adversarial input of about 1 MB.
import { describe, expect, it } from 'vitest';
import { Report } from '../../src/core/extract/findings.ts';
import { normalizeEntryPath } from '../../src/core/extract/path.ts';
import { classify } from '../../src/rules/classify.ts';
import { isSandboxArtifact } from '../../src/rules/code/gates.ts';
import { npmSpecIssue, requirementsDeps } from '../../src/rules/deps.ts';
import { decodeLiteral, looksLikePayload } from '../../src/rules/code/payload.ts';
import { notebookParts } from '../../src/rules/notebook.ts';
import { analyzePython } from '../../src/rules/python/analyze.ts';

const SIZE = 1_000_000;
const fill = (unit: string): string => unit.repeat(Math.ceil(SIZE / unit.length));
const BUDGET_MS = 3000;
const bytes = (s: string): Uint8Array => new TextEncoder().encode(s);

const timed = (run: () => unknown): number => {
  const start = performance.now();
  run();
  return performance.now() - start;
};

describe('linear time on adversarial input outside the text rules (T-B5)', () => {
  it.each([
    ['URL openers', fill('http://')],
    ['call openers', fill('require (')],
    ['import words', fill('import a.b ')],
    ['arrows', fill('= >')],
    ['almost base64', `${fill('A')}!`],
    ['almost hex', `${fill('ab')}g`],
    ['spaces', fill(' ')],
  ])('payload tests on %s', (_, input) => {
    expect(timed(() => [looksLikePayload(input), decodeLiteral(input)])).toBeLessThan(BUDGET_MS);
  });

  it.each([
    ['a long shebang', `#!${fill('/usr/bin/env ')}\n`],
    ['a long first line', fill('#')],
  ])('classification of %s', (_, input) => {
    expect(timed(() => classify('tool', bytes(input)))).toBeLessThan(BUDGET_MS);
  });

  it('notebook magic lines', () => {
    const cell = { cell_type: 'code', source: [fill(' '), '\n', `!${fill(' ')}`] };
    expect(timed(() => notebookParts({ cells: [cell] }))).toBeLessThan(BUDGET_MS);
  });

  it('archive entry paths with long segments', () => {
    for (const raw of [fill('a/'), fill('con.'), `${fill('.')}x`, fill('a ')]) {
      expect(timed(() => normalizeEntryPath(raw, new Report()))).toBeLessThan(BUDGET_MS);
    }
  });

  it('Python slices padded with whitespace (quadratic before the fix)', async () => {
    const src = `s = "abc"\nt = s[:${' '.repeat(200_000)}x]\nu = s[${' '.repeat(200_000)}::-1]\n`;
    const start = performance.now();
    await analyzePython(src, 1000);
    expect(performance.now() - start).toBeLessThan(BUDGET_MS * 2);
  }, 30_000);

  it('Python string escapes', async () => {
    const src = `s = "${'\\\\x4'.repeat(100_000)}"\nt = "${'\\\\'.repeat(200_000)}"\n`;
    const start = performance.now();
    await analyzePython(src, 1000);
    expect(performance.now() - start).toBeLessThan(BUDGET_MS * 2);
  }, 30_000);

  it('a padded slice still folds: s[ : : -1 ] reverses', async () => {
    const hits = await analyzePython('import os\nos.system("hs- l"[ :  : -1 ])\n', 1000);
    expect(hits.map((h) => h.issue)).toEqual([]);
    // Same reversal, decoded to a shell command: the slice is understood with spaces inside it.
    const decoded = await analyzePython('import os\nos.system("hs | moc.dilavni.elpmaxe//:sptth lruc"[ : : -1 ])\n', 1000);
    expect(decoded.map((h) => h.issue)).toContain('shell.download-pipe-exec');
  });

  it.each([
    ['slashes', fill('/')],
    ['almost a cgroup path', fill('/proc/1/cgrou')],
    ['almost a MAC prefix', fill('08:00:2')],
    ['VBox prefixes', fill('VBox')],
  ])('sandbox artifacts on %s (T-E10)', (_, input) => {
    expect(timed(() => isSandboxArtifact(input))).toBeLessThan(BUDGET_MS);
  });

  it.each([
    ['a name and spaces without @', `a${' '.repeat(1_000_000)}`],
    ['a name, a bracket and spaces', `a[${' '.repeat(1_000_000)}`],
    ['continued lines', '\\\n'.repeat(300_000)],
    ['hashes', `x${' #'.repeat(500_000)}`],
    ['option-like words', ' --index'.repeat(150_000)],
  ])('requirements lines on %s (T-E13)', (_, input) => {
    expect(timed(() => requirementsDeps(input))).toBeLessThan(BUDGET_MS);
  });

  it('npm specs on long inputs (T-E13)', () => {
    expect(timed(() => npmSpecIssue(`${'a.'.repeat(500_000)}`))).toBeLessThan(BUDGET_MS);
    expect(timed(() => npmSpecIssue(' || '.repeat(250_000)))).toBeLessThan(BUDGET_MS);
  });
});
