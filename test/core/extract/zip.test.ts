import { describe, expect, it } from 'vitest';
import { extractArchive } from '../../../src/core/extract/index.ts';
import { resolveLimits } from '../../../src/core/limits/index.ts';
import { enc, tar, unicodePathExtra, zip } from '../../helpers/archives.ts';
import { codes, findingFor, paths, text } from './util.ts';

function patchU16(archive: Uint8Array, offset: number, value: number): Uint8Array {
  const out = archive.slice();
  new DataView(out.buffer).setUint16(offset, value, true);
  return out;
}

describe('zip: clean archives (negative)', () => {
  it('extracts deflated and stored entries with no findings', () => {
    const r = extractArchive(
      zip([
        { name: 'pkg/' },
        { name: 'pkg/SKILL.md', data: '# Demo skill\n' },
        { name: 'pkg/server.py', data: 'print("hi")\n', method: 0 },
      ]),
    );
    expect(r.format).toBe('zip');
    expect(r.complete).toBe(true);
    expect(r.findings).toEqual([]);
    expect(paths(r)).toEqual(['pkg/SKILL.md', 'pkg/server.py']);
    expect(text(r, 'pkg/server.py')).toBe('print("hi")\n');
  });

  it('accepts an empty zip', () => {
    const r = extractArchive(zip([]));
    expect(r.complete).toBe(true);
    expect(r.files).toEqual([]);
  });

  it('accepts an archive comment', () => {
    expect(extractArchive(zip([{ name: 'a', data: 'x' }], { comment: 'made by a tool' })).findings).toEqual([]);
  });
});

describe('zip: paths and entry types', () => {
  it('T-C1 rejects zip slip', () => {
    const r = extractArchive(zip([{ name: '../../evil.sh', data: 'x' }, { name: 'ok.txt', data: 'y' }]));
    expect(findingFor(r, 'extract.path-traversal')).toMatchObject({ severity: 'block', untrustedLocation: '../../evil.sh' });
    expect(paths(r)).toEqual(['ok.txt']);
  });

  it.each(['/abs.txt', 'C:/x.txt'])('T-C2 rejects absolute path %s', (name) => {
    expect(codes(extractArchive(zip([{ name, data: 'x' }])))).toContain('extract.absolute-path');
  });

  it('T-C3 rejects symlink entries', () => {
    const r = extractArchive(zip([{ name: 'link', data: '/etc/passwd', unixMode: 0o120777 }]));
    expect(findingFor(r, 'extract.link-entry')).toMatchObject({ severity: 'block', threatId: 'T-C3' });
    expect(r.files).toEqual([]);
  });

  it.each([0o010644, 0o020644, 0o060644, 0o140644])('T-C4 rejects special file mode %o', (mode) => {
    const r = extractArchive(zip([{ name: 'dev', unixMode: mode }]));
    expect(findingFor(r, 'extract.special-file')).toMatchObject({ severity: 'block', threatId: 'T-C4' });
  });

  it('treats an entry as a file when only its mode claims it is a directory', () => {
    const r = extractArchive(zip([{ name: 'payload', unixMode: 0o040755, data: 'x' }]));
    expect(paths(r)).toEqual(['payload']);
  });

  it('rejects a directory entry that carries data', () => {
    const r = extractArchive(zip([{ name: 'dir/', data: 'hidden' }]));
    expect(codes(r)).toContain('extract.corrupt');
  });

  it('T-C5 blocks a local header name that differs from the central directory', () => {
    const r = extractArchive(zip([{ name: 'README.md', localName: 'install.sh', data: 'x' }]));
    expect(findingFor(r, 'extract.conflicting-entry-names')).toMatchObject({ severity: 'block' });
  });

  it('T-C5 blocks a Unicode path extra field that names a different file, and checks it', () => {
    const r = extractArchive(zip([{ name: 'ok.txt', data: 'x', extra: unicodePathExtra('../evil', 'ok.txt') }]));
    expect(codes(r)).toEqual(expect.arrayContaining(['extract.conflicting-entry-names', 'extract.path-traversal']));
  });

  it('accepts a Unicode path extra field that matches the name (negative)', () => {
    const r = extractArchive(zip([{ name: 'ok.txt', data: 'x', extra: unicodePathExtra('ok.txt', 'ok.txt') }]));
    expect(r.findings).toEqual([]);
  });

  it('T-C5 reports non-ASCII names without the UTF-8 flag as ambiguous', () => {
    const r = extractArchive(zip([{ name: 'x', nameBytes: new Uint8Array([0x63, 0x61, 0x66, 0x82]), flags: 0, data: 'x' }]));
    expect(codes(r)).toEqual(['extract.ambiguous-name-encoding']);
  });

  it('reports invalid UTF-8 in a name flagged as UTF-8', () => {
    const r = extractArchive(zip([{ name: 'x', nameBytes: new Uint8Array([0x61, 0xff]), data: 'x' }]));
    expect(codes(r)).toContain('extract.corrupt');
  });

  it('T-E3 reports nested archives', () => {
    const r = extractArchive(zip([{ name: 'vendor.tar', data: tar([{ name: 'a', data: 'x' }]), method: 0 }]), resolveLimits({ maxArchiveDepth: 1 }));
    expect(findingFor(r, 'extract.nested-archive')).toMatchObject({ severity: 'incomplete', threatId: 'T-E3' });
  });
});

describe('zip: unsupported and inconsistent data', () => {
  it('reports encrypted entries and does not extract them', () => {
    const r = extractArchive(zip([{ name: 'secret.js', data: 'x', flags: 0x801 }]));
    expect(codes(r)).toContain('extract.encrypted-entry');
    expect(r.files).toEqual([]);
    expect(r.complete).toBe(false);
  });

  it('reports unknown compression methods', () => {
    const r = extractArchive(zip([{ name: 'a.js', data: 'x', method: 12 }]));
    expect(codes(r)).toContain('extract.unsupported-compression');
    expect(r.complete).toBe(false);
  });

  it('reports CRC mismatches', () => {
    expect(codes(extractArchive(zip([{ name: 'a', data: 'hello', crc: 1 }])))).toContain('extract.checksum-mismatch');
  });

  it('reports a declared size that does not match the data', () => {
    expect(codes(extractArchive(zip([{ name: 'a', data: 'hello', declaredSize: 3 }])))).toContain('extract.size-mismatch');
    expect(codes(extractArchive(zip([{ name: 'a', data: 'hello', declaredSize: 3, method: 0 }])))).toContain(
      'extract.size-mismatch',
    );
  });

  it('reports ZIP64 archives as unsupported', () => {
    const archive = zip([{ name: 'a', data: 'x' }]);
    const eocd = archive.length - 22;
    const r = extractArchive(patchU16(patchU16(archive, eocd + 8, 0xffff), eocd + 10, 0xffff));
    expect(codes(r)).toContain('extract.unsupported-zip-feature');
  });

  it('T-E3 reports data before the first entry', () => {
    const r = extractArchive(zip([{ name: 'a', data: 'x' }], { prefix: enc('MZ fake stub') }));
    expect(findingFor(r, 'extract.trailing-data')).toMatchObject({ severity: 'review' });
    expect(paths(r)).toEqual(['a']);
  });

  it('T-E3 reports data between the central directory and its end record', () => {
    const r = extractArchive(zip([{ name: 'a', data: 'x' }], { betweenCdAndEocd: enc('hidden') }));
    expect(codes(r)).toContain('extract.trailing-data');
  });

  it('reports bytes after the end record as corrupt', () => {
    const archive = zip([{ name: 'a', data: 'x' }]);
    const r = extractArchive(new Uint8Array([...archive, ...enc('junk')]));
    expect(codes(r)).toContain('extract.corrupt');
    expect(r.complete).toBe(false);
  });

  it('T-B3 blocks overlapping entries and stops before decompressing', () => {
    const r = extractArchive(zip([{ name: 'a', data: 'x'.repeat(1000) }, { name: 'b', aliasOf: 0 }]));
    expect(findingFor(r, 'extract.overlapping-entries')).toMatchObject({ severity: 'block', threatId: 'T-B3' });
    expect(r.files).toEqual([]);
    expect(r.complete).toBe(false);
  });
});
