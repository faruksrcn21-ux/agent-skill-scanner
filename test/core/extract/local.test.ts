// Reading a package from the local disk: a directory, an archive file or one plain file (T-B1, T-B2, T-B3,
// T-C3, T-C4, T-C7, T-E3, T-G6). Every test builds its own tree in a fresh temporary directory.
import { lstatSync, mkdirSync, mkdtempSync, renameSync, rmSync, symlinkSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { resolveLimits } from '../../../src/core/limits/index.ts';
import { kindOf, readLocal, readRegularFile, unchangedSince } from '../../../src/core/extract/local.ts';
import { enc, zip } from '../../helpers/archives.ts';

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

/** Creates a temporary tree; keys are relative paths, values file contents ('/' suffix: a directory). */
function tree(files: Record<string, string | Uint8Array>): string {
  const root = mkdtempSync(join(tmpdir(), 'local-'));
  dirs.push(root);
  for (const [rel, content] of Object.entries(files)) {
    const full = join(root, ...rel.split('/'));
    if (rel.endsWith('/')) {
      mkdirSync(full, { recursive: true });
      continue;
    }
    mkdirSync(join(full, '..'), { recursive: true });
    writeFileSync(full, content);
  }
  return root;
}

const codes = (r: { findings: readonly { code: string }[] }): string[] => r.findings.map((f) => f.code);
const paths = (r: { files: readonly { path: string }[] }): string[] => r.files.map((f) => f.path);

describe('readLocal: directories', () => {
  it('reads every regular file with relative "/" paths, in sorted order', () => {
    const root = tree({ 'SKILL.md': '# a', 'scripts/run.sh': 'echo', 'scripts/lib/util.py': 'x = 1', 'empty/': '' });
    const r = readLocal(root);
    expect(r.kind).toBe('directory');
    expect(paths(r)).toEqual(['SKILL.md', 'scripts/lib/util.py', 'scripts/run.sh']);
    expect(new TextDecoder().decode(r.files[0]?.data)).toBe('# a');
    expect(r).toMatchObject({ findings: [], complete: true });
  });

  it('reads an empty directory as an empty package', () => {
    expect(readLocal(tree({ 'a/': '' }))).toMatchObject({ files: [], findings: [], complete: true });
  });

  it('walks deep trees without recursion', () => {
    const deep = Array.from({ length: 50 }, () => 'd').join('/');
    expect(paths(readLocal(tree({ [`${deep}/x.txt`]: 'x' })))).toEqual([`${deep}/x.txt`]);
  });

  it('does not follow a directory link and reports it (T-C3)', () => {
    const outside = tree({ 'secret.txt': 'outside the package' });
    const root = tree({ 'SKILL.md': '# a' });
    symlinkSync(outside, join(root, 'linked'), 'junction');
    const r = readLocal(root);
    expect(paths(r)).toEqual(['SKILL.md']);
    expect(r.findings).toEqual([expect.objectContaining({ code: 'extract.link-entry', severity: 'block', untrustedLocation: 'linked' })]);
  });

  it('does not follow a file link and reports it (T-C3)', (ctx) => {
    const outside = tree({ 'secret.txt': 'outside the package' });
    const root = tree({ 'SKILL.md': '# a' });
    try {
      symlinkSync(join(outside, 'secret.txt'), join(root, 'notes.txt'), 'file');
    } catch {
      ctx.skip(); // creating file symlinks needs extra rights on Windows
    }
    const r = readLocal(root);
    expect(paths(r)).toEqual(['SKILL.md']);
    expect(codes(r)).toEqual(['extract.link-entry']);
  });

  it('skips files above the per-file limit and keeps reading (T-B1)', () => {
    const r = readLocal(tree({ 'big.txt': 'x'.repeat(100), 'small.txt': 'x' }), resolveLimits({ maxFileBytes: 10 }));
    expect(paths(r)).toEqual(['small.txt']);
    expect(r.findings).toEqual([expect.objectContaining({ code: 'extract.file-too-large', untrustedLocation: 'big.txt' })]);
    expect(r.complete).toBe(false);
  });

  it('stops at the file count limit (T-B2)', () => {
    const r = readLocal(tree({ 'a.txt': 'a', 'b.txt': 'b', 'c.txt': 'c', 'd.txt': 'd' }), resolveLimits({ maxFileCount: 2 }));
    expect(paths(r)).toHaveLength(2); // which two depends on listing order once the limit is passed
    expect(codes(r)).toEqual(['extract.file-count-exceeded']);
    expect(r.complete).toBe(false);
  });

  it('stops at the total size limit (T-B3)', () => {
    const r = readLocal(tree({ 'a.txt': 'x'.repeat(60), 'b.txt': 'x'.repeat(60) }), resolveLimits({ maxTotalBytes: 100 }));
    expect(paths(r)).toEqual(['a.txt']);
    expect(codes(r)).toEqual(['extract.total-size-exceeded']);
  });

  it('opens archives inside the package (T-E3)', () => {
    const r = readLocal(tree({ 'bundle.zip': zip([{ name: 'x.txt', data: enc('x') }]) }));
    expect(paths(r)).toEqual(['bundle.zip', 'bundle.zip!/x.txt']);
    expect(codes(r)).toEqual([]);
    expect(r.complete).toBe(true);
  });

  it('reports archives inside the package as not analyzed when nesting is off (T-E3)', () => {
    const r = readLocal(tree({ 'bundle.zip': zip([{ name: 'x.txt', data: enc('x') }]) }), resolveLimits({ maxArchiveDepth: 1 }));
    expect(codes(r)).toEqual(['extract.nested-archive']);
    expect(r.complete).toBe(false);
  });
});

describe('readLocal: files', () => {
  it('extracts an archive file, whatever its extension (T-E3)', () => {
    const root = tree({ 'pkg.skill': zip([{ name: 'pkg/SKILL.md', data: enc('# a') }]) });
    const r = readLocal(join(root, 'pkg.skill'));
    expect(r.kind).toBe('archive');
    expect(paths(r)).toEqual(['pkg/SKILL.md']);
    expect(r.complete).toBe(true);
  });

  it('reads a plain file as a one-file package', () => {
    const root = tree({ 'SKILL.md': '# a' });
    const r = readLocal(join(root, 'SKILL.md'));
    expect(r).toMatchObject({ kind: 'file', findings: [], complete: true });
    expect(paths(r)).toEqual(['SKILL.md']);
  });

  it('refuses a plain file above the per-file limit (T-B1)', () => {
    const root = tree({ 'big.md': 'x'.repeat(100) });
    const r = readLocal(join(root, 'big.md'), resolveLimits({ maxFileBytes: 10 }));
    expect(codes(r)).toEqual(['extract.file-too-large']);
    expect(r.complete).toBe(false);
  });

  it('refuses an input above the input limit without reading it (T-B1)', () => {
    const root = tree({ 'big.zip': 'x'.repeat(100) });
    const r = readLocal(join(root, 'big.zip'), resolveLimits({ maxInputBytes: 10 }));
    expect(codes(r)).toEqual(['extract.input-too-large']);
    expect(r.complete).toBe(false);
  });

  it('reports a path that cannot be read as INCOMPLETE (T-G6)', () => {
    const r = readLocal(join(tree({}), 'missing'));
    expect(r).toMatchObject({ files: [], complete: false });
    expect(codes(r)).toEqual(['extract.unreadable']);
  });
});

describe('readRegularFile: the file must not change between check and read (T-C3)', () => {
  it('reads a file that matches what was checked', () => {
    const root = tree({ 'a.txt': 'hello' });
    const file = join(root, 'a.txt');
    const out = readRegularFile(file, lstatSync(file, { bigint: true }), 100);
    expect(out instanceof Uint8Array ? new TextDecoder().decode(out) : out).toBe('hello');
  });

  it('refuses a file that was swapped after the check', () => {
    const root = tree({ 'a.txt': 'checked', 'b.txt': 'swapped in' });
    expect(readRegularFile(join(root, 'b.txt'), lstatSync(join(root, 'a.txt'), { bigint: true }), 100)).toBe('changed');
  });

  it('refuses a directory in place of the checked file', () => {
    const root = tree({ 'a.txt': 'checked', 'd/': '' });
    expect(readRegularFile(join(root, 'd'), lstatSync(join(root, 'a.txt'), { bigint: true }), 100)).toBe('changed');
  });

  it('refuses a file larger than the limit, whatever its size said', () => {
    const root = tree({ 'a.txt': 'hello' });
    const file = join(root, 'a.txt');
    expect(readRegularFile(file, lstatSync(file, { bigint: true }), 3)).toBe('too-large');
  });

  it('refuses a file that grew after the check (T-C7)', () => {
    const root = tree({ 'a.txt': 'short' });
    const file = join(root, 'a.txt');
    const checked = lstatSync(file, { bigint: true });
    writeFileSync(file, 'x'.repeat(200));
    expect(readRegularFile(file, checked, 100)).toBe('changed');
  });

  it('refuses a file rewritten in place after the check, same inode and size (T-C7)', () => {
    const root = tree({ 'a.txt': 'checked' });
    const file = join(root, 'a.txt');
    const checked = lstatSync(file, { bigint: true });
    writeFileSync(file, 'swapped');
    utimesSync(file, new Date('2020-01-01'), new Date('2020-01-01')); // a different time, whatever the clock resolution
    expect(lstatSync(file, { bigint: true }).ino).toBe(checked.ino);
    expect(readRegularFile(file, checked, 100)).toBe('changed');
  });

  it.each([
    ['grows', 'checked, then more'],
    ['shrinks', 'c'],
    ['is rewritten with the same size', 'swapped'],
  ])('refuses a file that %s while it is open (T-C7)', (_name, content) => {
    const root = tree({ 'a.txt': 'checked' });
    const file = join(root, 'a.txt');
    const checked = lstatSync(file, { bigint: true });
    const rewrite = (): void => {
      writeFileSync(file, content);
      utimesSync(file, new Date('2020-01-01'), new Date('2020-01-01'));
    };
    expect(readRegularFile(file, checked, 100, false, rewrite)).toBe('changed');
  });

  it('reports a file that disappeared as unreadable', () => {
    const root = tree({ 'a.txt': 'x' });
    const file = join(root, 'a.txt');
    const checked = lstatSync(file, { bigint: true });
    rmSync(file);
    expect(readRegularFile(file, checked, 100)).toBe('unreadable');
  });
});

describe('unchangedSince: size and change times (T-C7)', () => {
  const st = (size: bigint, mtimeNs: bigint, ctimeNs: bigint) => ({ size, mtimeNs, ctimeNs });
  it('accepts the same size and times', () => expect(unchangedSince(st(5n, 1n, 2n), st(5n, 1n, 2n))).toBe(true));
  it.each([
    ['size', st(6n, 1n, 2n)],
    ['modification time', st(5n, 9n, 2n)],
    ['change time', st(5n, 1n, 9n)],
  ])('refuses a different %s', (_name, after) => expect(unchangedSince(st(5n, 1n, 2n), after)).toBe(false));
});

describe('readLocal: directories swapped during the walk (T-C3, T-C7)', () => {
  /** A package with sub/a.txt, and an outside tree with the same names; the probe swaps sub for a link to it. */
  function swapSetup(): { root: string; outside: string; swap: () => void } {
    const outside = tree({ 'a.txt': 'OUTSIDE', 'inner/b.txt': 'OUTSIDE' });
    const root = tree({ 'sub/a.txt': 'inside', 'sub/inner/b.txt': 'inside' });
    const swap = (): void => {
      renameSync(join(root, 'sub'), join(root, 'moved'));
      symlinkSync(outside, join(root, 'sub'), 'junction');
    };
    return { root, outside, swap };
  }
  const contents = (r: { files: readonly { data: Uint8Array }[] }): string[] => r.files.map((f) => new TextDecoder().decode(f.data));

  it('refuses a file reached through a directory swapped before the file was checked', () => {
    const { root, swap } = swapSetup();
    const stages: string[] = [];
    const r = readLocal(root, undefined, (rel, stage) => {
      stages.push(`${stage}:${rel}`);
      if (rel === 'sub/a.txt' && stage === 'check') swap();
    });
    expect(contents(r)).not.toContain('OUTSIDE');
    expect(stages).not.toContain('read:sub/a.txt'); // never opened through the link
    expect(r.findings).toEqual([expect.objectContaining({ code: 'extract.changed-during-read', untrustedLocation: 'sub' })]);
    expect(r.complete).toBe(false);
  });

  it('refuses a directory swapped for a link to an empty directory, which would hide its files', () => {
    const empty = tree({});
    const root = tree({ 'sub/a.txt': 'inside' });
    const r = readLocal(root, undefined, (rel, stage) => {
      if (rel === 'sub' && stage === 'read') {
        renameSync(join(root, 'sub'), join(root, 'moved'));
        symlinkSync(empty, join(root, 'sub'), 'junction');
      }
    });
    expect(r.findings).toEqual([expect.objectContaining({ code: 'extract.changed-during-read', untrustedLocation: 'sub' })]);
    expect(r.complete).toBe(false);
  });

  it('refuses a directory swapped between its check and its listing', () => {
    const { root, swap } = swapSetup();
    const r = readLocal(root, undefined, (rel, stage) => {
      if (rel === 'sub' && stage === 'read') swap();
    });
    expect(contents(r)).not.toContain('OUTSIDE');
    expect(r.findings).toContainEqual(expect.objectContaining({ code: 'extract.changed-during-read', untrustedLocation: 'sub' }));
  });

  it('refuses a subdirectory reached through a swapped parent', () => {
    const { root, swap } = swapSetup();
    const r = readLocal(root, undefined, (rel, stage) => {
      if (rel === 'sub/inner' && stage === 'check') swap();
    });
    expect(contents(r)).not.toContain('OUTSIDE');
    expect(codes(r)).toContain('extract.changed-during-read');
  });

  it('refuses a target directory swapped after it was checked', () => {
    const outside = tree({ 'a.txt': 'OUTSIDE' });
    const parent = tree({ 'pkg/a.txt': 'inside' });
    const root = join(parent, 'pkg');
    const r = readLocal(root, undefined, (rel, stage) => {
      if (rel === '' && stage === 'read') {
        renameSync(root, join(parent, 'moved'));
        symlinkSync(outside, root, 'junction');
      }
    });
    expect(contents(r)).not.toContain('OUTSIDE');
    expect(codes(r)).toContain('extract.changed-during-read');
    expect(r.complete).toBe(false);
  });

  it('refuses a directory reached through a link, even a link to the same directory', () => {
    const root = tree({ 'sub/a.txt': 'inside' });
    const r = readLocal(root, undefined, (rel, stage) => {
      if (rel === 'sub/a.txt' && stage === 'read') {
        renameSync(join(root, 'sub'), join(root, 'moved'));
        symlinkSync(join(root, 'moved'), join(root, 'sub'), 'junction');
      }
    });
    expect(paths(r)).toEqual([]);
    expect(r.findings).toEqual([expect.objectContaining({ code: 'extract.changed-during-read', untrustedLocation: 'sub' })]);
  });

  it('reads an untouched tree completely while the probe watches', () => {
    const { root } = swapSetup();
    const seen: string[] = [];
    const r = readLocal(root, undefined, (rel, stage) => seen.push(`${stage}:${rel}`));
    expect(contents(r)).toEqual(['inside', 'inside']);
    expect(r).toMatchObject({ findings: [], complete: true });
    expect(seen).toEqual(['read:', 'check:sub', 'read:sub', 'check:sub/a.txt', 'read:sub/a.txt', 'check:sub/inner', 'read:sub/inner', 'check:sub/inner/b.txt', 'read:sub/inner/b.txt']);
  });
});

describe('kindOf (T-C4)', () => {
  const stats = (type: string): Parameters<typeof kindOf>[0] => ({
    isFile: () => type === 'file',
    isDirectory: () => type === 'dir',
    isSymbolicLink: () => type === 'link',
    isFIFO: () => type === 'fifo',
    isSocket: () => type === 'socket',
    isBlockDevice: () => type === 'block',
    isCharacterDevice: () => type === 'char',
  });

  it.each([
    ['file', 'file'],
    ['dir', 'dir'],
    ['link', 'link'],
    ['fifo', 'special'],
    ['socket', 'special'],
    ['block', 'special'],
    ['char', 'special'],
    ['other', 'unsupported'],
  ])('maps %s to %s', (type, kind) => {
    expect(kindOf(stats(type))).toBe(kind);
  });
});
