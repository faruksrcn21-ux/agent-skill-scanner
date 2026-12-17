// T-E3 / T-B3: archives inside a package are opened in memory, under the same budgets as the outer one.
// All content is defanged test data.
import { describe, expect, it } from 'vitest';
import { ExtractContext } from '../../../src/core/extract/context.ts';
import { extractArchive } from '../../../src/core/extract/index.ts';
import { resolveLimits } from '../../../src/core/limits/index.ts';
import { enc, gzip, tar, zip } from '../../helpers/archives.ts';
import { codes, findingFor, paths, text } from './util.ts';

const inner = zip([{ name: 'pkg/SKILL.md', data: '# inner' }]);

describe('nested archives (T-E3)', () => {
  it('opens a zip inside a tar and keeps the archive itself', () => {
    const r = extractArchive(tar([{ name: 'scripts/bundle.zip', data: inner }]));
    expect(paths(r)).toEqual(['scripts/bundle.zip', 'scripts/bundle.zip!/pkg/SKILL.md']);
    expect(text(r, 'scripts/bundle.zip!/pkg/SKILL.md')).toBe('# inner');
    expect(codes(r)).toEqual([]);
    expect(r.complete).toBe(true);
  });

  it('opens a tar.gz inside a zip', () => {
    const tgz = gzip(tar([{ name: 'components/button.tsx', data: 'export {}' }]));
    const r = extractArchive(zip([{ name: 'shadcn.tar.gz', data: tgz, method: 0 }]));
    expect(paths(r)).toEqual(['shadcn.tar.gz', 'shadcn.tar.gz!/components/button.tsx']);
    expect(r.complete).toBe(true);
  });

  it('opens archives up to maxArchiveDepth levels, outer one included', () => {
    const l3 = zip([{ name: 'c.zip', data: zip([{ name: 'd.txt', data: 'deep' }]), method: 0 }]);
    const l2 = zip([{ name: 'b.zip', data: l3, method: 0 }]);
    const r = extractArchive(zip([{ name: 'a.zip', data: l2, method: 0 }]));
    expect(paths(r)).toEqual(['a.zip', 'a.zip!/b.zip', 'a.zip!/b.zip!/c.zip']);
    expect(findingFor(r, 'extract.nested-archive')).toMatchObject({ severity: 'incomplete', untrustedLocation: 'a.zip!/b.zip!/c.zip' });
    expect(r.complete).toBe(false);
  });

  it('does not open nested archives when maxArchiveDepth is 1', () => {
    const r = extractArchive(tar([{ name: 'bundle.zip', data: inner }]), resolveLimits({ maxArchiveDepth: 1 }));
    expect(paths(r)).toEqual(['bundle.zip']);
    expect(codes(r)).toEqual(['extract.nested-archive']);
  });

  it('reports formats it cannot open as not analyzed', () => {
    const sevenZip = new Uint8Array([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0, 4]);
    const r = extractArchive(tar([{ name: 'x.7z', data: sevenZip }]));
    expect(r.findings.map((f) => [f.code, f.untrustedLocation])).toEqual([['extract.nested-archive', 'x.7z']]);
    expect(r.complete).toBe(false);
  });
});

describe('single gzipped files inside a package (T-E3, T-B3)', () => {
  it('opens a gzipped file as one file named without .gz', () => {
    const r = extractArchive(tar([{ name: 'types/index.d.ts.gz', data: gzip(enc('export declare const a: 1;')) }]));
    expect(paths(r)).toEqual(['types/index.d.ts.gz', 'types/index.d.ts.gz!/index.d.ts']);
    expect(text(r, 'types/index.d.ts.gz!/index.d.ts')).toBe('export declare const a: 1;');
    expect(codes(r)).toEqual([]);
    expect(r.complete).toBe(true);
  });

  it.each([
    ['data.csv.GZ', 'data.csv'],
    ['x.gzip', 'x'],
    ['logs/a.tar.gz', 'a.tar'],
    ['blob', 'blob'],
    ['.gz', '.gz'],
    ['..gz', '..gz'],
    ['...gzip', '...gzip'],
    ['a.gz.gz', 'a.gz'],
    ['v.gz.txt.gz', 'v.gz.txt'],
    ['dir.gz/x.txt.gz', 'x.txt'],
  ])('names the content of %s as %s', (name, inner) => {
    const r = extractArchive(tar([{ name, data: gzip(enc('plain text')) }]));
    expect(paths(r)).toEqual([name, `${name}!/${inner}`]);
    expect(r.complete).toBe(true);
  });

  it('opens an archive inside a gzipped file, within maxArchiveDepth', () => {
    const r = extractArchive(tar([{ name: 'b.zip.gz', data: gzip(inner) }]));
    expect(paths(r)).toEqual(['b.zip.gz', 'b.zip.gz!/b.zip', 'b.zip.gz!/b.zip!/pkg/SKILL.md']);
    const deep = extractArchive(tar([{ name: 'b.zip.gz', data: gzip(inner) }]), resolveLimits({ maxArchiveDepth: 2 }));
    expect(deep.findings.map((f) => [f.code, f.untrustedLocation])).toEqual([['extract.nested-archive', 'b.zip.gz!/b.zip']]);
    expect(deep.complete).toBe(false);
  });

  it('T-B3 stops a gzip bomb by the compression ratio', () => {
    const r = extractArchive(tar([{ name: 'z.txt.gz', data: gzip(new Uint8Array(1_000_000)) }]), resolveLimits({ ratioFloorBytes: 1000 }));
    expect(codes(r)).toEqual(['extract.compression-ratio-exceeded']);
    expect(paths(r)).toEqual(['z.txt.gz']);
    expect(r.complete).toBe(false);
  });

  it('T-B2 counts the gzipped content as a file and its bytes against the total', () => {
    const count = extractArchive(tar([{ name: 'a.txt', data: 'x' }, { name: 'b.txt.gz', data: gzip(enc('y')) }]), resolveLimits({ maxFileCount: 2 }));
    expect(codes(count)).toEqual(['extract.file-count-exceeded']);
    const size = extractArchive(tar([{ name: 'b.txt.gz', data: gzip(enc('y'.repeat(990))) }]), resolveLimits({ maxTotalBytes: 1000, ratioFloorBytes: 10_000 }));
    expect(codes(size)).toEqual(['extract.total-size-exceeded']);
  });

  it('gives a nested context the path it has inside its parent, and none to the outer one', () => {
    const seen: (string | undefined)[] = [];
    const outer = new ExtractContext(resolveLimits(), 1000, (_data, c) => {
      seen.push(c.nestedPath);
      if (seen.length === 1) c.entry('x/b.zip', 'file', () => inner);
    });
    outer.entry('lib/a.zip', 'file', () => inner);
    expect(seen).toEqual(['lib/a.zip', 'x/b.zip']);
    expect(outer.nestedPath).toBeUndefined();
  });

  it('reports a corrupt gzipped file as incomplete, at its path', () => {
    const broken = gzip(enc('plain text')).slice(0, 12);
    const r = extractArchive(tar([{ name: 'x.txt.gz', data: broken }]));
    expect(r.findings.map((f) => [f.code, f.untrustedLocation])).toEqual([['extract.corrupt', 'x.txt.gz']]);
    expect(r.complete).toBe(false);
  });
});

describe('findings inside nested archives (T-C1, T-C3, T-G6)', () => {
  it('prefixes their locations with the archive path', () => {
    const bad = zip([{ name: '../escape.txt', data: 'x' }]);
    const r = extractArchive(tar([{ name: 'lib/bad.zip', data: bad }]));
    expect(findingFor(r, 'extract.path-traversal')).toMatchObject({ severity: 'block', untrustedLocation: 'lib/bad.zip!/../escape.txt' });
  });

  it('reports a corrupt nested archive as incomplete, at its path', () => {
    const broken = zip([{ name: 'a.txt', data: 'x' }]).slice(0, 40);
    const r = extractArchive(tar([{ name: 'broken.zip', data: broken }]));
    expect(r.complete).toBe(false);
    expect(r.findings.every((f) => f.untrustedLocation?.startsWith('broken.zip') === true)).toBe(true);
  });

  it('judges links against the nested archive root', () => {
    const links = zip([
      { name: 'pkg/a', data: 'x' },
      { name: 'pkg/in', data: 'a', unixMode: 0o120777 },
      { name: 'pkg/out', data: '../../outer.txt', unixMode: 0o120777 },
    ]);
    const r = extractArchive(tar([{ name: 'deep/dir/links.zip', data: links }, { name: 'outer.txt', data: 'x' }]));
    expect(findingFor(r, 'extract.internal-link')).toMatchObject({ untrustedLocation: 'deep/dir/links.zip!/pkg/in' });
    expect(findingFor(r, 'extract.link-entry')).toMatchObject({ severity: 'block', untrustedLocation: 'deep/dir/links.zip!/pkg/out' });
  });

  it('keeps link chains apart between the outer and the nested archive', () => {
    // An outer link named like an inner folder must not make the inner link a chain, nor the other way round.
    const nested = zip([{ name: 'd/x', data: 'y', unixMode: 0o120777 }]);
    const r = extractArchive(tar([{ name: 'd', type: '2', linkname: 'sub' }, { name: 'n.zip', data: nested }]));
    expect(codes(r)).toEqual(['extract.internal-link', 'extract.internal-link']);
  });
});

describe('budgets shared with nested archives (T-B2, T-B3)', () => {
  it('counts nested entries against the file count', () => {
    const many = zip(Array.from({ length: 5 }, (_, i) => ({ name: `f${i}`, data: 'x' })));
    const r = extractArchive(tar([{ name: 'many.zip', data: many }]), resolveLimits({ maxFileCount: 4 }));
    expect(codes(r)).toEqual(['extract.file-count-exceeded']);
    expect(r.complete).toBe(false);
  });

  it('stops a recursive zip bomb on the overall compression ratio', () => {
    const zeros = new Uint8Array(1024 * 1024);
    const layer = zip(Array.from({ length: 10 }, (_, i) => ({ name: `z${i}`, data: zeros, method: 8 })));
    const bomb = zip(Array.from({ length: 10 }, (_, i) => ({ name: `l${i}.zip`, data: layer, method: 0 })));
    const r = extractArchive(gzip(tar([{ name: 'bomb.zip', data: bomb }])));
    expect(codes(r)).toContain('extract.compression-ratio-exceeded');
    expect(findingFor(r, 'extract.compression-ratio-exceeded')?.severity).toBe('block');
  });

  it('stops at the total size across levels', () => {
    const nestedBig = zip([{ name: 'big.txt', data: 'x'.repeat(900) }]); // under 1000 alone, over it with the zip itself
    const r = extractArchive(tar([{ name: 'n.zip', data: nestedBig }]), resolveLimits({ maxTotalBytes: 1000, ratioFloorBytes: 10_000 }));
    expect(codes(r)).toContain('extract.total-size-exceeded');
  });

  it('caps a nested gzip at what is left of the total size', () => {
    const tgz = gzip(tar([{ name: 'tiny.txt', data: 'x' }])); // about 2 KiB once inflated
    const files = tar([{ name: 'a.txt', data: 'x'.repeat(4000) }, { name: 'n.tgz', data: tgz }]);
    const r = extractArchive(files, resolveLimits({ maxTotalBytes: 5000 }));
    expect(codes(r)).toEqual(['extract.total-size-exceeded']);
  });

  it('reports an error inside a nested archive as incomplete and stops', () => {
    const ctx = new ExtractContext(resolveLimits(), 1000, () => {
      throw new Error('reader bug');
    });
    ctx.entry('lib/a.zip', 'file', () => inner);
    expect(ctx.report.findings.map((f) => [f.code, f.untrustedLocation])).toEqual([['extract.internal-error', 'lib/a.zip']]);
    expect(ctx.stopped).toBe(true);
  });

  it('stops the outer archive once a nested one stops', () => {
    const many = zip(Array.from({ length: 5 }, (_, i) => ({ name: `f${i}`, data: 'x' })));
    const r = extractArchive(tar([{ name: 'many.zip', data: many }, { name: 'after.txt', data: 'x' }]), resolveLimits({ maxFileCount: 4 }));
    expect(paths(r)).not.toContain('after.txt');
  });
});
