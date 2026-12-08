// T-G6: hostile or broken input never throws and never yields a "complete" result it did not earn.
import { describe, expect, it } from 'vitest';
import { extractArchive, type ExtractResult } from '../../../src/core/extract/index.js';
import { enc, gzip, noise, prng, tar, zip } from '../../helpers/archives.js';
import { codes } from './util.js';

const entries = [
  { name: 'pkg/SKILL.md', data: '# Demo\n'.repeat(50) },
  { name: 'pkg/a.js', data: noise(700) },
  { name: 'pkg/b.py', data: 'print(1)\n' },
];

const samples: [string, Uint8Array][] = [
  ['tar', tar(entries)],
  ['tgz', gzip(tar(entries))],
  ['zip', zip(entries)],
];

function expectWellFormed(r: ExtractResult): void {
  expect(typeof r.complete).toBe('boolean');
  expect(Array.isArray(r.findings)).toBe(true);
  if (r.findings.some((f) => f.severity === 'incomplete')) expect(r.complete).toBe(false);
}

describe('T-G6 robustness', () => {
  it.each(samples)('every truncation of a %s is incomplete and never throws', (_label, archive) => {
    const step = Math.max(1, Math.floor(archive.length / 150));
    const cuts = new Set<number>();
    for (let cut = 0; cut < archive.length; cut += step) cuts.add(cut);
    for (let k = 1; k <= 8 && k < archive.length; k++) cuts.add(archive.length - k);
    for (const cut of cuts) {
      const r = extractArchive(archive.subarray(0, cut));
      expectWellFormed(r);
      expect(r.complete, `cut at ${cut}`).toBe(false);
    }
  });

  it.each(samples)('random byte corruption of a %s never throws', (_label, archive) => {
    const rand = prng(42);
    for (let i = 0; i < 300; i++) {
      const copy = archive.slice();
      const flips = 1 + Math.floor(rand() * 4);
      for (let j = 0; j < flips; j++) copy[Math.floor(rand() * copy.length)] = Math.floor(rand() * 256);
      expectWellFormed(extractArchive(copy));
    }
  });

  it('random data behind archive magic bytes never throws', () => {
    const magics = [[0x50, 0x4b, 0x03, 0x04], [0x50, 0x4b, 0x05, 0x06], [0x1f, 0x8b, 0x08]];
    for (let i = 0; i < 200; i++) {
      const magic = magics[i % magics.length] ?? [];
      const r = extractArchive(new Uint8Array([...magic, ...noise(1 + (i * 37) % 2000, i + 1)]));
      expectWellFormed(r);
      expect(r.complete).toBe(false);
    }
  });

  it.each([
    ['plain text', enc('just a README, not an archive')],
    ['empty input', new Uint8Array(0)],
    ['gzip of non-tar data', gzip(enc('hello'))],
  ])('reports %s as an unknown format (T-E3)', (_label, input) => {
    const r = extractArchive(input);
    expect(codes(r)).toEqual(['extract.unknown-format']);
    expect(r.format).toBeNull();
    expect(r.complete).toBe(false);
  });

  it('returns frozen results', () => {
    const r = extractArchive(zip(entries));
    expect(Object.isFrozen(r)).toBe(true);
    expect(Object.isFrozen(r.files)).toBe(true);
    expect(Object.isFrozen(r.findings)).toBe(true);
  });
});
