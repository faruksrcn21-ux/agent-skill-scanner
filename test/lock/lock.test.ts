// T-E12: a lock records what a package held when a person approved it; a later scan shows what changed.
import { describe, expect, it } from 'vitest';
import type { ExtractedFile } from '../../src/core/extract/context.ts';
import { DEFAULT_LIMITS, resolveLimits } from '../../src/core/limits/index.ts';
import type { Finding } from '../../src/core/types.ts';
import { decide } from '../../src/core/verdict/index.ts';
import { compareFiles, createLock, decodeLock, type Lock, LOCK_ISSUES, MAX_LISTED, newFindings, parseLock } from '../../src/lock/index.ts';
import { TOOL_VERSION } from '../../src/report/index.ts';

const files = (o: Record<string, string>): ExtractedFile[] => Object.entries(o).map(([path, s]) => ({ path, data: new TextEncoder().encode(s) }));
const finding = (code: string, path?: string, excerpt?: string, line?: number): Finding => ({
  code,
  threatId: 'T-E4',
  severity: 'review',
  message: 'm',
  ...(path === undefined ? {} : { untrustedLocation: path }),
  ...(excerpt === undefined ? {} : { untrustedExcerpt: excerpt }),
  ...(line === undefined ? {} : { line }),
});
const decision = (findings: Finding[]) => decide([{ layer: 'rules', findings, complete: true }]);
const lockText = (f: ExtractedFile[], found: Finding[] = [], kind: 'directory' | 'archive' = 'directory'): string => {
  const text = createLock(f, decision(found), kind, DEFAULT_LIMITS);
  if (text === null) throw new Error('no lock');
  return text;
};
const lockOf = (f: ExtractedFile[], found: Finding[] = [], kind: 'directory' | 'archive' = 'directory'): Lock => {
  const lock = parseLock(lockText(f, found, kind), DEFAULT_LIMITS);
  if (lock === null) throw new Error('lock does not parse');
  return lock;
};
const codes = (r: { findings: readonly Finding[] }) => r.findings.map((f) => [f.code, f.untrustedLocation]);

describe('comparing files (T-E12)', () => {
  const before = files({ 'SKILL.md': 'a', 'run.py': 'b' });

  it('reports nothing when nothing changed (negative)', () => {
    const r = compareFiles(lockOf(before), files({ 'run.py': 'b', 'SKILL.md': 'a' }), 'directory', true);
    expect(r).toMatchObject({ findings: [], changed: 0, added: 0, removed: 0, unchanged: 2 });
  });

  it('reports a changed, an added and a removed file, each as a review', () => {
    const r = compareFiles(lockOf(before), files({ 'SKILL.md': 'a!', 'new.sh': 'c' }), 'directory', true);
    expect(codes(r)).toEqual([
      ['lock.file-changed', 'SKILL.md'],
      ['lock.file-added', 'new.sh'],
      ['lock.file-removed', 'run.py'],
    ]);
    expect(r).toMatchObject({ changed: 1, added: 1, removed: 1, unchanged: 0 });
    expect(new Set(r.findings.map((f) => `${f.severity} ${f.threatId}`))).toEqual(new Set(['review T-E12']));
  });

  it('does not call a file removed when part of the package could not be read', () => {
    const r = compareFiles(lockOf(before), files({ 'SKILL.md': 'a' }), 'directory', false);
    expect(r).toMatchObject({ findings: [], removed: 0 });
  });

  it('ignores the top folder of an archive, which often carries the version', () => {
    const lock = lockOf(files({ 'demo-1.0/SKILL.md': 'a', 'demo-1.0/run.py': 'b' }), [], 'archive');
    expect(compareFiles(lock, files({ 'demo-1.1/SKILL.md': 'a', 'demo-1.1/run.py': 'x' }), 'archive', true).findings).toMatchObject([
      { code: 'lock.file-changed', untrustedLocation: 'demo-1.1/run.py' },
    ]);
    // The same content unpacked in a folder matches too.
    expect(compareFiles(lock, before, 'directory', true).findings).toEqual([]);
  });

  it('keeps the only subfolder of a directory in the path', () => {
    const lock = lockOf(files({ 'a/x.md': '1' }));
    expect(codes(compareFiles(lock, files({ 'b/x.md': '1' }), 'directory', true))).toEqual([
      ['lock.file-added', 'b/x.md'],
      ['lock.file-removed', 'a/x.md'],
    ]);
  });

  it('sees a second entry with the same path', () => {
    const twice = [...files({ 'SKILL.md': 'a' }), ...files({ 'SKILL.md': 'evil' })];
    expect(codes(compareFiles(lockOf(files({ 'SKILL.md': 'a' })), twice, 'directory', true))).toEqual([['lock.file-changed', 'SKILL.md']]);
  });

  it('handles names that are special in JavaScript', () => {
    const odd = files({ constructor: '1', 'a/__proto__': '2', toString: '3' });
    expect(compareFiles(lockOf(odd), odd, 'directory', true).findings).toEqual([]);
  });

  it('lists a limited number of files per kind and says that there are more', () => {
    const many = files(Object.fromEntries(Array.from({ length: MAX_LISTED + 5 }, (_, i) => [`f${i}`, 'x'])));
    const r = compareFiles(lockOf(before), [...before, ...many], 'directory', true);
    expect(r.added).toBe(MAX_LISTED + 5);
    expect(r.findings.filter((f) => f.code === 'lock.file-added')).toHaveLength(MAX_LISTED);
    expect(r.findings.filter((f) => f.code === 'lock.more-changes')).toHaveLength(1);
  });
});

describe('new findings (T-E12)', () => {
  const known = [finding('text.a', 'SKILL.md', 'curl x', 3)];
  const isNew = (lock: Lock, now: Finding[]) => {
    const d = decision(now);
    return [...newFindings(lock, d.findings, files({ 'SKILL.md': '' }), 'directory')];
  };

  it('a known finding is not new, also on another line (negative)', () => {
    expect(isNew(lockOf(files({}), known), [finding('text.a', 'SKILL.md', 'curl x', 9)])).toEqual([]);
  });

  it.each([
    ['another code', finding('text.b', 'SKILL.md', 'curl x')],
    ['another file', finding('text.a', 'b.md', 'curl x')],
    ['another text', finding('text.a', 'SKILL.md', 'curl y')],
    ['no text', finding('text.a', 'SKILL.md')],
    ['no place', finding('text.a')],
  ])('%s is new', (_name, f) => {
    expect(isNew(lockOf(files({}), known), [...known, f])).toEqual([1]);
  });

  it('a second copy of a known finding is new', () => {
    expect(isNew(lockOf(files({}), known), [...known, ...known])).toEqual([1]);
  });
});

describe('the lock file', () => {
  it('is plain ASCII, so no name can carry terminal codes or hidden characters (T-G1, T-G2)', () => {
    const name = 'x\u001b[31m\u202e\u200b\u009b-\u{1f600}-ğ.md';
    const text = lockText(files({ [name]: 'a' }));
    expect(text).toMatch(/^[\n\x20-\x7e]*$/);
    expect(compareFiles(lockOf(files({ [name]: 'a' })), files({ [name]: 'a' }), 'directory', true).findings).toEqual([]);
  });

  it('holds no text of a finding, only a hash', () => {
    expect(lockText(files({ 'SKILL.md': 'a' }), [finding('text.a', 'SKILL.md', 'curl secret-host')])).not.toContain('secret-host');
  });

  it('is the same for the same package, whatever the order of the files', () => {
    expect(lockText(files({ a: '1', b: '2' }))).toBe(lockText(files({ b: '2', a: '1' })));
  });

  it('remembers whether this version of the scanner made it', () => {
    const text = lockText(files({ a: '1' }));
    expect(parseLock(text, DEFAULT_LIMITS)?.sameVersion).toBe(true);
    expect(parseLock(text.replace(`"${TOOL_VERSION}"`, '"0.0.1"'), DEFAULT_LIMITS)?.sameVersion).toBe(false);
  });

  it('is not made when it could not be read back', () => {
    expect(createLock(files({ a: '1', b: '2' }), decision([]), 'directory', resolveLimits({ maxDataNodes: 5 }))).toBeNull();
  });

  const good = JSON.parse(lockText(files({ a: '1' }), [finding('text.a', 'a', 'x')])) as Record<string, unknown>;
  it.each([
    ['empty text', ''],
    ['not JSON', '{'],
    ['an array', '[]'],
    ['null', 'null'],
    ['another version of the format', JSON.stringify({ ...good, schema_version: 2 })],
    ['another kind of file', JSON.stringify({ ...good, type: 'package-lock' })],
    ['no files', JSON.stringify({ ...good, files: undefined })],
    ['files that are no list', JSON.stringify({ ...good, files: {} })],
    ['a file without a hash', JSON.stringify({ ...good, files: [{ untrusted_path: 'a' }] })],
    ['a short hash', JSON.stringify({ ...good, files: [{ untrusted_path: 'a', sha256: 'ab' }] })],
    ['a file without a path', JSON.stringify({ ...good, files: [{ sha256: 'a'.repeat(64) }] })],
    ['a file that is null', JSON.stringify({ ...good, files: [null] })],
    ['no findings list', JSON.stringify({ ...good, findings: 1 })],
    ['a finding without a code', JSON.stringify({ ...good, findings: [{ sha256: 'a'.repeat(64) }] })],
    ['no tool', JSON.stringify({ ...good, tool: null })],
    ['a scan report', JSON.stringify({ schema_version: 1, tool: { name: 'x', version: '1' }, findings: [] })],
  ])('refuses %s', (_name, text) => {
    expect(parseLock(text, DEFAULT_LIMITS)).toBeNull();
  });

  it('reads UTF-8, and the UTF-16 that Windows PowerShell writes with ">"', () => {
    const text = '{"a":1}';
    const utf16 = new Uint8Array(2 + text.length * 2);
    utf16.set([0xff, 0xfe]);
    for (let i = 0; i < text.length; i++) utf16[2 + i * 2] = text.charCodeAt(i);
    const bom = new Uint8Array([0xef, 0xbb, 0xbf, ...new TextEncoder().encode(text)]);
    expect([decodeLock(new TextEncoder().encode(text)), decodeLock(bom), decodeLock(utf16)]).toEqual([text, text, text]);
    expect(decodeLock(new Uint8Array([0xc3, 0x28]))).toBeNull();
  });

  it('an unreadable lock is INCOMPLETE, never a match (T-G6)', () => {
    expect(LOCK_ISSUES.invalid[1]).toBe('incomplete');
  });
});
