import { describe, expect, it } from 'vitest';
import { extractArchive } from '../../../src/core/extract/index.ts';
import { resolveLimits } from '../../../src/core/limits/index.ts';
import { enc, gzip, paxRecord, tar, zip } from '../../helpers/archives.ts';
import { codes, findingFor, paths, text } from './util.ts';

/** Rewrites one header field and recomputes the checksum. */
function patchHeader(archive: Uint8Array, headerOffset: number, fieldOffset: number, bytes: number[]): Uint8Array {
  const out = archive.slice();
  out.set(bytes, headerOffset + fieldOffset);
  out.fill(0x20, headerOffset + 148, headerOffset + 156);
  let sum = 0;
  for (let i = 0; i < 512; i++) sum += out[headerOffset + i] ?? 0;
  out.set(enc(sum.toString(8).padStart(6, '0') + '\0 '), headerOffset + 148);
  return out;
}

const clean = () =>
  tar([
    { name: 'pkg/' },
    { name: 'pkg/SKILL.md', data: '# Demo skill\n' },
    { name: 'pkg/scripts/run.sh', data: 'echo hi\n' },
  ]);

describe('tar: clean archives (negative)', () => {
  it('extracts a plain tar with no findings', () => {
    const r = extractArchive(clean());
    expect(r.format).toBe('tar');
    expect(r.complete).toBe(true);
    expect(r.findings).toEqual([]);
    expect(paths(r)).toEqual(['pkg/SKILL.md', 'pkg/scripts/run.sh']);
    expect(text(r, 'pkg/scripts/run.sh')).toBe('echo hi\n');
  });

  it('extracts a .tgz', () => {
    const r = extractArchive(gzip(clean()));
    expect(r.format).toBe('tar+gzip');
    expect(r.complete).toBe(true);
    expect(r.findings).toEqual([]);
    expect(paths(r)).toEqual(['pkg/SKILL.md', 'pkg/scripts/run.sh']);
  });

  it('joins the ustar prefix field', () => {
    const r = extractArchive(tar([{ name: 'file.txt', prefix: 'deep/dir', data: 'x' }]));
    expect(paths(r)).toEqual(['deep/dir/file.txt']);
  });

  it('accepts UTF-8 names from pax headers', () => {
    const r = extractArchive(tar([{ name: 'x', pax: { path: 'docs/ünicode.md' }, data: 'x' }]));
    expect(r.findings).toEqual([]);
    expect(paths(r)).toEqual(['docs/ünicode.md']);
  });

  it('accepts an empty archive', () => {
    const r = extractArchive(tar([]));
    expect(r.complete).toBe(true);
    expect(r.files).toEqual([]);
  });
});

describe('tar: paths and entry types', () => {
  it('T-C1 rejects zip slip and does not extract the file', () => {
    const r = extractArchive(tar([{ name: '../../.bashrc', data: 'x' }, { name: 'ok.txt', data: 'y' }]));
    expect(findingFor(r, 'extract.path-traversal')).toMatchObject({
      severity: 'block',
      threatId: 'T-C1',
      untrustedLocation: '../../.bashrc',
    });
    expect(paths(r)).toEqual(['ok.txt']);
  });

  it('T-C2 rejects absolute paths', () => {
    expect(codes(extractArchive(tar([{ name: '/etc/passwd', data: 'x' }])))).toContain('extract.absolute-path');
  });

  it.each(['1', '2'])('T-C3 rejects link entries (typeflag %s)', (type) => {
    const r = extractArchive(tar([{ name: 'link', type, linkname: '/etc/passwd' }]));
    expect(findingFor(r, 'extract.link-entry')).toMatchObject({ severity: 'block', threatId: 'T-C3' });
    expect(r.files).toEqual([]);
  });

  it.each(['3', '4', '6'])('T-C4 rejects special files (typeflag %s)', (type) => {
    const r = extractArchive(tar([{ name: 'dev', type }]));
    expect(findingFor(r, 'extract.special-file')).toMatchObject({ severity: 'block', threatId: 'T-C4' });
    expect(r.files).toEqual([]);
  });

  it('reports an unknown typeflag as incomplete', () => {
    const r = extractArchive(tar([{ name: 'sparse', type: 'S', data: 'x' }]));
    expect(codes(r)).toContain('extract.unsupported-entry-type');
    expect(r.complete).toBe(false);
  });

  it('T-C5 reports duplicate entries and keeps both copies for analysis', () => {
    const r = extractArchive(tar([{ name: 'a.txt', data: 'first' }, { name: 'a.txt', data: 'second' }]));
    expect(codes(r)).toEqual(['extract.duplicate-entry']);
    expect(r.files.map((f) => new TextDecoder().decode(f.data))).toEqual(['first', 'second']);
  });

  it('T-C5 reports a non-UTF-8 header name as ambiguous', () => {
    const r = extractArchive(tar([{ name: 'x', nameBytes: new Uint8Array([0x61, 0xff, 0x2e, 0x74]), data: 'x' }]));
    expect(codes(r)).toEqual(['extract.ambiguous-name-encoding']);
  });

  it('rejects a directory entry that carries data', () => {
    const r = extractArchive(tar([{ name: 'dir/', type: '5', data: 'hidden' }]));
    expect(codes(r)).toContain('extract.corrupt');
    expect(r.complete).toBe(false);
  });

  it('T-E3 reports nested archives as not analyzed when nesting is off', () => {
    const inner = zip([{ name: 'a.txt', data: 'x' }]);
    const off = resolveLimits({ maxArchiveDepth: 1 });
    const r = extractArchive(tar([{ name: 'inner.zip', data: inner }, { name: 'inner.tgz', data: gzip(tar([])) }]), off);
    expect(codes(r)).toEqual(['extract.nested-archive', 'extract.nested-archive']);
    expect(r.complete).toBe(false);
  });
});

describe('tar: pax and GNU metadata', () => {
  it('T-C1 applies the pax path (it overrides the header name)', () => {
    const r = extractArchive(tar([{ name: 'harmless.txt', pax: { path: '../evil.sh' }, data: 'x' }]));
    expect(findingFor(r, 'extract.path-traversal')?.untrustedLocation).toBe('../evil.sh');
    expect(r.files).toEqual([]);
  });

  it('honours the pax size override', () => {
    const r = extractArchive(tar([{ name: 'a.txt', data: 'hello world', headerSize: 0, pax: { size: '11' } }]));
    expect(r.findings).toEqual([]);
    expect(text(r, 'a.txt')).toBe('hello world');
  });

  it('applies GNU long names', () => {
    const long = `${'a/'.repeat(60)}long.txt`;
    expect(paths(extractArchive(tar([{ name: 'short', gnuLongName: long, data: 'x' }])))).toEqual([long]);
  });

  it('T-C1 checks GNU long names for traversal', () => {
    const r = extractArchive(tar([{ name: 'short', gnuLongName: '../escape', data: 'x' }]));
    expect(codes(r)).toContain('extract.path-traversal');
  });

  it('reports GNU sparse files as unsupported', () => {
    const r = extractArchive(tar([{ name: 'x', pax: { 'GNU.sparse.major': '1' }, data: 'x' }]));
    expect(codes(r)).toContain('extract.unsupported-tar-feature');
    expect(r.complete).toBe(false);
  });

  it('reports a global pax header that sets a path as unsupported', () => {
    const r = extractArchive(tar([{ name: 'g', type: 'g', data: paxRecord('path', 'x') }, { name: 'a', data: 'x' }]));
    expect(codes(r)).toContain('extract.unsupported-tar-feature');
  });

  it('reports malformed pax records as corrupt', () => {
    const r = extractArchive(tar([{ name: 'p', type: 'x', data: 'garbage' }, { name: 'a', data: 'x' }]));
    expect(codes(r)).toContain('extract.corrupt');
    expect(r.complete).toBe(false);
  });

  it('reports metadata at the end of the archive as corrupt', () => {
    const r = extractArchive(tar([{ name: 'p', type: 'x', data: paxRecord('path', 'x') }]));
    expect(codes(r)).toContain('extract.corrupt');
  });
});

describe('tar: structure', () => {
  it('reports a bad header checksum', () => {
    const r = extractArchive(tar([{ name: 'ok.txt', data: 'x' }, { name: 'b.txt', data: 'y', corruptChecksum: true }]));
    expect(codes(r)).toContain('extract.checksum-mismatch');
    expect(r.complete).toBe(false);
  });

  it('reports a missing end-of-archive marker', () => {
    const r = extractArchive(tar([{ name: 'a', data: 'x' }], { omitEnd: true }));
    expect(codes(r)).toContain('extract.corrupt');
    expect(r.complete).toBe(false);
  });

  it('T-E3 reports data hidden after the end-of-archive marker', () => {
    const hidden = tar([{ name: 'hidden.sh', data: 'x' }]);
    const r = extractArchive(tar([{ name: 'a', data: 'x' }], { trailer: hidden }));
    expect(findingFor(r, 'extract.trailing-data')).toMatchObject({ severity: 'review', threatId: 'T-E3' });
  });

  it('accepts zero padding after the end marker (negative)', () => {
    const r = extractArchive(tar([{ name: 'a', data: 'x' }], { trailer: new Uint8Array(8192) }));
    expect(r.findings).toEqual([]);
  });

  it('reports base-256 size fields as unsupported', () => {
    const archive = patchHeader(tar([{ name: 'a', data: 'x' }]), 0, 124, [0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    expect(codes(extractArchive(archive))).toContain('extract.unsupported-tar-feature');
  });

  it('reports a non-octal size field as corrupt', () => {
    const archive = patchHeader(tar([{ name: 'a', data: 'x' }]), 0, 124, [...enc('00000000z01\0')]);
    expect(codes(extractArchive(archive))).toContain('extract.corrupt');
  });
});
