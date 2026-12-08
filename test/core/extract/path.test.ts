import { describe, expect, it } from 'vitest';
import { Report } from '../../../src/core/extract/findings.js';
import { normalizeEntryPath, PathRegistry } from '../../../src/core/extract/path.js';

function check(raw: string) {
  const report = new Report();
  const path = normalizeEntryPath(raw, report);
  return { path, codes: report.findings.map((f) => f.code) };
}

function register(entries: readonly [string, boolean][]) {
  const report = new Report();
  const registry = new PathRegistry();
  for (const [path, isDir] of entries) registry.add(path, isDir, path, report);
  return report.findings.map((f) => f.code);
}

describe('normalizeEntryPath', () => {
  it.each([
    ['pkg/SKILL.md', 'pkg/SKILL.md'],
    ['./pkg/scripts/run.sh', 'pkg/scripts/run.sh'],
    ['dir/', 'dir'],
    ['a..b/c...d.txt', 'a..b/c...d.txt'],
    ['CONTRIBUTING.md', 'CONTRIBUTING.md'],
    ['src/console.js', 'src/console.js'],
    ['auxiliary/nullable.ts', 'auxiliary/nullable.ts'],
    ['docs/ünicode-ğüşıöç.md', 'docs/ünicode-ğüşıöç.md'],
  ])('accepts %s without findings (negative)', (raw, expected) => {
    expect(check(raw)).toEqual({ path: expected, codes: [] });
  });

  it.each(['../evil', 'a/../../evil', '..', 'a/b/../../../c'])('T-C1 rejects traversal %s', (raw) => {
    const r = check(raw);
    expect(r.path).toBeNull();
    expect(r.codes).toContain('extract.path-traversal');
  });

  it('T-C1 rejects backslash traversal and reports the separator', () => {
    const r = check('a\\..\\..\\evil');
    expect(r.path).toBeNull();
    expect(r.codes).toEqual(expect.arrayContaining(['extract.path-traversal', 'extract.backslash-separator']));
  });

  it('T-C1 flags a non-escaping .. as non-canonical but keeps the file', () => {
    expect(check('a/../b.txt')).toEqual({ path: 'b.txt', codes: ['extract.non-canonical-path'] });
  });

  it.each(['/etc/passwd', '\\Windows\\x.dll', 'C:\\x.txt', 'c:x.txt', 'C:/x', '\\\\server\\share\\x', '//server/x'])(
    'T-C2 rejects absolute path %s',
    (raw) => {
      const r = check(raw);
      expect(r.path).toBeNull();
      expect(r.codes).toContain('extract.absolute-path');
    },
  );

  it('T-C5 reports backslash separators and normalizes them', () => {
    expect(check('a\\b.txt')).toEqual({ path: 'a/b.txt', codes: ['extract.backslash-separator'] });
  });

  it.each(['CON', 'con.txt', 'dir/AUX.js', 'nul', 'COM1.log', 'lpt9', 'con .txt', 'CONOUT$'])(
    'T-C5 reports reserved Windows name %s',
    (raw) => {
      expect(check(raw).codes).toContain('extract.windows-reserved-name');
    },
  );

  it.each(['file.txt:stream', 'a\u0000b', 'x\u001b[31m', 'trailing.', 'trailing ', 'a<b', 'q?.md', 'dir./x'])(
    'T-C5 reports invalid character in %j',
    (raw) => {
      expect(check(raw).codes).toContain('extract.invalid-path-character');
    },
  );

  it('reports an empty name as corrupt', () => {
    expect(check('')).toEqual({ path: null, codes: ['extract.corrupt'] });
  });
});

describe('PathRegistry (T-C5)', () => {
  it('reports an exact duplicate file', () => {
    expect(register([['a.txt', false], ['a.txt', false]])).toEqual(['extract.duplicate-entry']);
  });

  it('reports a case collision', () => {
    expect(register([['README.md', false], ['readme.md', false]])).toEqual(['extract.path-collision']);
  });

  it('reports a Unicode normalization collision (NFC vs NFD)', () => {
    expect(register([['caf\u00e9.md', false], ['cafe\u0301.md', false]])).toEqual(['extract.path-collision']);
  });

  it('reports a file that is also used as a directory, in either order', () => {
    expect(register([['lib', false], ['lib/x.js', false]])).toEqual(['extract.path-collision']);
    expect(register([['lib/x.js', false], ['LIB', false]])).toEqual(['extract.path-collision']);
  });

  it('reports directories that differ only in case', () => {
    expect(register([['Lib', true], ['lib/a.js', false]])).toEqual(['extract.path-collision']);
  });

  it('accepts a normal tree, including repeated directories (negative)', () => {
    expect(register([['a', true], ['a/x', false], ['a/y', false], ['a', true], ['b.md', false]])).toEqual([]);
  });
});
