// T-A3: two independent guards keep execution primitives out of src/core.
// 1. ESLint rules (checked here so a config change cannot silently disable them).
// 2. A plain text scan that still fails if ESLint is turned off.
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ESLint } from 'eslint';
import { describe, expect, it } from 'vitest';

const ROOT = fileURLToPath(new URL('../..', import.meta.url));
const CORE = join(ROOT, 'src', 'core');

const FORBIDDEN: readonly { name: string; re: RegExp }[] = [
  { name: 'child_process', re: /child_process/ },
  { name: 'vm module', re: /['"](?:node:)?vm['"]/ },
  { name: 'eval', re: /\beval\s*\(/ },
  { name: 'Function constructor', re: /\bFunction\s*\(/ },
  { name: 'dynamic import', re: /\bimport\s*\(/ },
  { name: 'require', re: /\brequire\s*\(/ },
  { name: 'createRequire', re: /createRequire/ },
  { name: 'process.binding / dlopen', re: /process\s*\.\s*(?:binding|_linkedBinding|dlopen)\b/ },
  { name: 'Worker eval option', re: /\beval\s*:/ },
  { name: 'data: URL', re: /['"`]\s*data:/i },
];

function findForbidden(source: string): string[] {
  return FORBIDDEN.filter(({ re }) => re.test(source)).map(({ name }) => name);
}

function coreFiles(): string[] {
  return readdirSync(CORE, { recursive: true, encoding: 'utf8' })
    .filter((f) => f.endsWith('.ts'))
    .map((f) => join(CORE, f));
}

describe('T-A3 text guard', () => {
  it('detects each forbidden API (positive)', () => {
    const samples = [
      "import { exec } from 'node:child_process';",
      "import vm from 'vm';",
      'eval(code);',
      'new Function("return 1");',
      'await import(name);',
      'require(name);',
      "import { createRequire } from 'node:module';",
      'process.binding("fs");',
      "new Worker(code, { eval: true });",
      "new Worker(new URL('data:text/javascript,1'));",
    ];
    for (const s of samples) expect(findForbidden(s), s).not.toEqual([]);
  });

  it('does not flag ordinary code (negative)', () => {
    expect(findForbidden("import { inflateRawSync } from 'node:zlib';\nconst evaluate = 1;")).toEqual([]);
  });

  it('src/core contains no forbidden API', () => {
    const files = coreFiles();
    expect(files.length).toBeGreaterThan(0);
    for (const file of files) {
      expect(findForbidden(readFileSync(file, 'utf8')), file).toEqual([]);
    }
  });
});

describe('T-A3 ESLint guard', () => {
  const eslint = new ESLint({ cwd: ROOT });
  const lintCore = async (code: string) => {
    const [result] = await eslint.lintText(code, { filePath: join(CORE, '__guard_probe__.ts') });
    return result?.messages.map((m) => m.ruleId) ?? [];
  };

  it.each([
    ["import { exec } from 'node:child_process';\nexport const x = exec;", 'no-restricted-imports'],
    ["import vm from 'vm';\nexport const x = vm;", 'no-restricted-imports'],
    ["import { createRequire } from 'node:module';\nexport const x = createRequire;", 'no-restricted-imports'],
    ['export const x = (s: string) => eval(s);', 'no-eval'],
    ["export const x = new Function('return 1');", 'no-new-func'],
    ['export const x = (s: string) => import(s);', 'no-restricted-syntax'],
    ['declare const require: (s: string) => unknown;\nexport const x = (s: string) => require(s);', 'no-restricted-syntax'],
    [
      "import { Worker } from 'node:worker_threads';\nexport const x = (s: string) => new Worker(s, { eval: true });",
      'no-restricted-syntax',
    ],
    [
      "import { Worker } from 'node:worker_threads';\nexport const x = new Worker(new URL('data:text/javascript,1'));",
      'no-restricted-syntax',
    ],
  ])('rejects %s', async (code, rule) => {
    expect(await lintCore(code)).toContain(rule);
  }, 30_000);

  it('accepts ordinary core code (negative)', async () => {
    expect(await lintCore("import { inflateRawSync } from 'node:zlib';\nexport const x = inflateRawSync;")).toEqual([]);
    expect(
      await lintCore(
        "import { Worker } from 'node:worker_threads';\nexport const x = new Worker(new URL('./worker.js', import.meta.url), { env: {} });",
      ),
    ).toEqual([]);
  }, 30_000);

  it.each(['rules', 'lock'])('applies the same restrictions to src/%s', async (dir) => {
    const lintRules = async (code: string) => {
      const [result] = await eslint.lintText(code, { filePath: join(ROOT, 'src', dir, '__guard_probe__.ts') });
      return result?.messages.map((m) => m.ruleId) ?? [];
    };
    expect(await lintRules("import { exec } from 'node:child_process';\nexport const x = exec;")).toContain('no-restricted-imports');
    expect(await lintRules('export const x = (s: string) => import(s);')).toContain('no-restricted-syntax');
    expect(await lintRules("export const x = /\\bcurl\\b/.test('curl');")).toEqual([]);
  }, 30_000);
});
