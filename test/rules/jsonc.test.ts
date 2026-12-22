// T-A4: JSON files that their tools read with comments and trailing commas (tsconfig.json and the like).
// Only those files get a second, strict parse after comments and trailing commas are removed; every other
// JSON file stays strict, and anything that still does not parse stays INCOMPLETE (T-G6).
import { afterAll, describe, expect, it } from 'vitest';
import type { ExtractedFile } from '../../src/core/extract/index.ts';
import { DEFAULT_LIMITS } from '../../src/core/limits/index.ts';
import { createParser } from '../../src/core/parse/index.ts';
import { analyzeFiles } from '../../src/rules/index.ts';
import { isJsoncFile, stripJsonc } from '../../src/rules/jsonc.ts';

const parser = createParser(DEFAULT_LIMITS);
afterAll(() => parser.close());
const file = (path: string, content: string): ExtractedFile => ({ path, data: new TextEncoder().encode(content) });
const codes = async (path: string, content: string): Promise<string[]> => (await analyzeFiles([file(path, content)], parser)).findings.map((f) => f.code);

describe('isJsoncFile', () => {
  it.each([
    'tsconfig.json', 'a/tsconfig.json', 'TSConfig.JSON', 'tsconfig.base.json', 'tsconfig.build-esm.json', 'jsconfig.json',
    '.vscode/settings.json', 'x/.vscode/launch.json', 'devcontainer.json', '.devcontainer.json', '.devcontainer/devcontainer.json', '.devcontainer/base.json',
    'deno.json', 'biome.json', '.eslintrc.json', 'tslint.json',
    // T-G6: API Extractor writes tsdoc-metadata.json with a comment on top, and reads its configs with comments.
    'dist/tsdoc-metadata.json', 'tsdoc.json', 'api-extractor.json', 'config/api-extractor.base.json',
  ])('%s is read with comments', (p) => {
    expect(isJsoncFile(p)).toBe(true);
  });

  it.each([
    'package.json', 'config.json', 'notatsconfig.json', 'tsconfig.json.bak', 'tsconfig.yaml', 'a/vscode/settings.json',
    '.vscode/settings.json/x.txt', 'mytsconfig.json', 'server.json', '.claude/settings.json', 'tsconfig..json', '.vscode/sub/settings.json',
    'my-tsdoc-metadata.json', 'tsdoc-metadata.json.bak', 'api-extractor.yaml',
  ])('%s stays strict', (p) => {
    expect(isJsoncFile(p)).toBe(false);
  });
});

describe('stripJsonc', () => {
  it('removes line and block comments and trailing commas outside strings', () => {
    const src = '{\n  // comment\n  "a": 1, /* block\n comment */ "b": [1, 2,],\n  "c": {"d": 3,\n},\n}\n';
    expect(JSON.parse(stripJsonc(src) ?? '')).toEqual({ a: 1, b: [1, 2], c: { d: 3 } });
  });

  it('keeps comment and comma lookalikes inside strings', () => {
    const src = '{"url": "https://example.invalid/a", "glob": "src/**/*.ts", "q": "say \\"hi\\" // no", "t": ",}", "u": ",]",}';
    expect(JSON.parse(stripJsonc(src) ?? '')).toEqual({ url: 'https://example.invalid/a', glob: 'src/**/*.ts', q: 'say "hi" // no', t: ',}', u: ',]' });
  });

  it('skips escaped quotes inside strings', () => {
    expect(stripJsonc('{"q": "a \\" // b"}')).toBe('{"q": "a \\" // b"}');
  });

  it('removes a trailing comma before whitespace and a closing bracket only', () => {
    expect(stripJsonc('[1 ,\n\t ]')).toBe('[1  \n\t ]');
    expect(stripJsonc('[1, 2]')).toBe('[1, 2]');
    expect(stripJsonc('{"a": 1,// c\n}')).toBe('{"a": 1  \n}');
    expect(stripJsonc('[1,/* c */]')).toBe('[1  ]');
  });

  it('ends a line comment at the line break and keeps the break', () => {
    expect(stripJsonc('{"a": 1 // x\r\n}')).toBe('{"a": 1  \r\n}');
    expect(stripJsonc('// only')).toBe(' ');
  });

  it('refuses an unterminated block comment or string', () => {
    expect(stripJsonc('{"a": 1 /* never closed')).toBeUndefined();
    expect(stripJsonc('{"a": "never closed')).toBeUndefined();
    expect(stripJsonc('{"a": "x\\')).toBeUndefined();
  });

  it('keeps a lone slash', () => {
    expect(stripJsonc('{"a": 1 / 2}')).toBe('{"a": 1 / 2}');
  });
});

describe('JSONC files in a scan', () => {
  it('reads tsconfig.json with comments and trailing commas without a finding', async () => {
    expect(await codes('tsconfig.json', '{\n  /* Visit https://example.invalid/tsconfig */\n  "compilerOptions": {\n    "strict": true, // on\n  },\n}\n')).toEqual([]);
  });

  it('does not count brackets in comments toward the nesting limit, but keeps the limit', async () => {
    expect(await codes('tsconfig.json', `// ${'['.repeat(DEFAULT_LIMITS.maxDataDepth + 1)}\n{"a": 1}\n`)).toEqual([]);
    expect(await codes('tsconfig.json', `${'['.repeat(DEFAULT_LIMITS.maxDataDepth + 1)}${']'.repeat(DEFAULT_LIMITS.maxDataDepth + 1)}`)).toEqual(['parse.too-deep']);
    expect(await codes('config.json', `// [\n{"a": 1}\n`)).toEqual(['parse.syntax']);
  });

  it('keeps other JSON strict', async () => {
    expect(await codes('config.json', '{\n  // comment\n  "a": 1\n}\n')).toEqual(['parse.syntax']);
    expect(await codes('package.json', '{"name": "x",}')).toEqual(['parse.syntax']);
  });

  it('stays INCOMPLETE when the JSONC is still broken', async () => {
    expect(await codes('tsconfig.json', '{"a": 1 /* open')).toEqual(['parse.syntax']);
    expect(await codes('tsconfig.json', '{"a": 1 "b": 2}')).toEqual(['parse.syntax']);
    expect(await codes('tsconfig.json', '{"__proto__": {"x": 1}, // c\n}')).toEqual(['parse.forbidden-key']);
  });
});
