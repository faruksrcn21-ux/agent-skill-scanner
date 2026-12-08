import { describe, expect, it } from 'vitest';
import { extractArchive } from '../../../src/core/extract/index.js';
import { resolveLimits } from '../../../src/core/limits/index.js';
import { gzip, noise, paxRecord, tar, zip } from '../../helpers/archives.js';
import { codes, findingFor, paths } from './util.js';

const MiB = 1024 * 1024;
const zeros = (n: number) => new Uint8Array(n);

describe('T-B3 compression bombs', () => {
  it('blocks a .tgz whose ratio exceeds 100:1', () => {
    const r = extractArchive(gzip(tar([{ name: 'bomb.txt', data: zeros(3 * MiB) }])));
    expect(findingFor(r, 'extract.compression-ratio-exceeded')).toMatchObject({ severity: 'block', threatId: 'T-B3' });
    expect(r.complete).toBe(false);
    expect(r.files).toEqual([]);
  });

  it('blocks a deflate entry whose ratio exceeds 100:1', () => {
    const r = extractArchive(zip([{ name: 'bomb.txt', data: zeros(3 * MiB) }]));
    expect(findingFor(r, 'extract.compression-ratio-exceeded')).toMatchObject({ severity: 'block' });
    expect(r.complete).toBe(false);
  });

  it('blocks many small entries that together exceed the ratio', () => {
    const entries = Array.from({ length: 20 }, (_, i) => ({ name: `f${i}.txt`, data: zeros(200 * 1024) }));
    const r = extractArchive(zip(entries));
    expect(codes(r)).toContain('extract.compression-ratio-exceeded');
  });

  it('accepts incompressible data (negative)', () => {
    expect(extractArchive(gzip(tar([{ name: 'a.bin', data: noise(2 * MiB) }]))).findings).toEqual([]);
    expect(extractArchive(zip([{ name: 'a.bin', data: noise(2 * MiB) }])).findings).toEqual([]);
  });

  it('accepts a small, highly repetitive file below the ratio floor (negative)', () => {
    expect(extractArchive(gzip(tar([{ name: 'pad.txt', data: zeros(100 * 1024) }]))).findings).toEqual([]);
    expect(extractArchive(zip([{ name: 'pad.txt', data: zeros(100 * 1024) }])).findings).toEqual([]);
  });
});

describe('T-B1 size limits', () => {
  const limits = resolveLimits({ maxFileBytes: 1000 });

  it.each([
    ['tar', () => tar([{ name: 'big.bin', data: noise(2000) }, { name: 'small.txt', data: 'x' }])],
    ['zip deflate', () => zip([{ name: 'big.bin', data: noise(2000) }, { name: 'small.txt', data: 'x' }])],
    ['zip stored', () => zip([{ name: 'big.bin', data: noise(2000), method: 0 }, { name: 'small.txt', data: 'x' }])],
  ])('reports and skips an oversized file (%s), but keeps going', (_label, build) => {
    const r = extractArchive(build(), limits);
    expect(findingFor(r, 'extract.file-too-large')).toMatchObject({
      severity: 'incomplete',
      threatId: 'T-B1',
      untrustedLocation: 'big.bin',
    });
    expect(paths(r)).toEqual(['small.txt']);
    expect(r.complete).toBe(false);
  });

  it('accepts a file exactly at the limit (negative)', () => {
    const r = extractArchive(zip([{ name: 'edge.bin', data: noise(1000) }]), limits);
    expect(r.findings).toEqual([]);
  });

  it('rejects an oversized input without parsing it', () => {
    const r = extractArchive(noise(200), resolveLimits({ maxInputBytes: 100 }));
    expect(codes(r)).toEqual(['extract.input-too-large']);
    expect(r.complete).toBe(false);
  });

  it('reports an oversized pax record', () => {
    const r = extractArchive(
      tar([{ name: 'a', data: 'x', pax: { comment: 'y'.repeat(500) } }]),
      resolveLimits({ maxMetadataBytes: 100 }),
    );
    expect(codes(r)).toContain('extract.metadata-too-large');
    expect(paxRecord('k', 'v')).toBe('6 k=v\n');
  });
});

describe('T-B2 / T-B3 count and total limits', () => {
  it('stops at the entry count limit', () => {
    const entries = Array.from({ length: 5 }, (_, i) => ({ name: `f${i}.txt`, data: 'x' }));
    const r = extractArchive(tar(entries), resolveLimits({ maxFileCount: 3 }));
    expect(findingFor(r, 'extract.file-count-exceeded')).toMatchObject({ severity: 'incomplete', threatId: 'T-B2' });
    expect(r.files).toHaveLength(3);
  });

  it('accepts exactly the entry count limit (negative)', () => {
    const entries = Array.from({ length: 3 }, (_, i) => ({ name: `f${i}.txt`, data: 'x' }));
    expect(extractArchive(tar(entries), resolveLimits({ maxFileCount: 3 })).findings).toEqual([]);
  });

  it('stops at the total size limit (zip)', () => {
    const entries = Array.from({ length: 3 }, (_, i) => ({ name: `f${i}.bin`, data: noise(1500, i + 1) }));
    const r = extractArchive(zip(entries), resolveLimits({ maxTotalBytes: 3000, maxFileBytes: 2000 }));
    expect(codes(r)).toContain('extract.total-size-exceeded');
    expect(r.complete).toBe(false);
  });

  it('stops at the total size limit (.tgz)', () => {
    const r = extractArchive(gzip(tar([{ name: 'a.bin', data: noise(10_000) }])), resolveLimits({ maxTotalBytes: 4096 }));
    expect(codes(r)).toContain('extract.total-size-exceeded');
    expect(r.complete).toBe(false);
  });
});
