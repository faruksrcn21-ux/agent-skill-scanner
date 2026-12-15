// T-C3: symlinks are never followed. One that surely stays inside the package is a review; anything else blocks.
import { describe, expect, it } from 'vitest';
import { extractArchive } from '../../../src/core/extract/index.ts';
import { tar, zip, type TarEntry } from '../../helpers/archives.ts';
import { internalLinkTarget } from '../../../src/core/extract/path.ts';
import { enc, paxRecord } from '../../helpers/archives.ts';
import { codes, findingFor, paths } from './util.ts';

const zipLink = (name: string, target: string) => ({ name, data: target, unixMode: 0o120777 });
const tarLink = (name: string, linkname: string): TarEntry => ({ name, type: '2', linkname });
const file = (name: string) => ({ name, data: 'x' });

/** Codes for a zip and a tar holding the same entries. */
function both(entries: readonly { name: string; target?: string }[]): string[][] {
  const z = zip(entries.map((e) => (e.target === undefined ? file(e.name) : zipLink(e.name, e.target))));
  const t = tar(entries.map((e) => (e.target === undefined ? file(e.name) : tarLink(e.name, e.target))));
  return [codes(extractArchive(z)), codes(extractArchive(t))];
}
const link = (name: string, target: string) => ({ name, target });

describe('symlinks inside the package (T-C3)', () => {
  it.each([
    ['a sibling', [file('pkg/a.md'), link('pkg/b.md', 'a.md')]],
    ['a file in a subfolder', [file('pkg/docs/a.md'), link('pkg/a.md', 'docs/a.md')]],
    ['a parent folder', [file('pkg/skills/x/SKILL.md'), link('pkg/agents/x', '../skills/x')]],
    ['the archive root', [file('a.md'), link('pkg/deep/b', '../../a.md')]],
    ['a missing file', [link('pkg/b', 'gone')]],
  ])('reviews a link to %s', (_name, entries) => {
    for (const c of both(entries)) expect(c).toEqual(['extract.internal-link']);
  });

  it('reports many internal links once, and never extracts them', () => {
    const entries = [file('pkg/a'), ...Array.from({ length: 50 }, (_, i) => link(`pkg/l${i}`, 'a'))];
    for (const c of both(entries)) expect(c).toEqual(['extract.internal-link']);
    const r = extractArchive(zip([file('pkg/a'), zipLink('pkg/l', 'a')]));
    expect(paths(r)).toEqual(['pkg/a']);
    expect(findingFor(r, 'extract.internal-link')).toMatchObject({ severity: 'review', threatId: 'T-C3', untrustedLocation: 'pkg/l' });
  });

  it('reads long tar targets from pax and GNU headers', () => {
    const deep = `${'d/'.repeat(60)}a.md`;
    const pax = tar([{ ...tarLink('pkg/l', 'x'), pax: { linkpath: deep } }]);
    const gnu = tar([{ ...tarLink('pkg/l', 'x'), gnuLongLink: deep }]);
    expect(codes(extractArchive(pax))).toEqual(['extract.internal-link']);
    expect(codes(extractArchive(gnu))).toEqual(['extract.internal-link']);
    const escaping = tar([{ ...tarLink('pkg/l', 'a.md'), pax: { linkpath: '../../etc/passwd' } }]);
    expect(codes(extractArchive(escaping))).toEqual(['extract.link-entry']); // the pax value wins
  });

  it('lets a pax linkpath win over a GNU long link in either order', () => {
    const pax = { name: 'PaxHeader', type: 'x', data: enc(paxRecord('linkpath', '/etc/passwd')) };
    const gnu = { name: '././@LongLink', type: 'K', data: enc('a.md\0') };
    for (const order of [[pax, gnu], [gnu, pax]]) {
      expect(codes(extractArchive(tar([...order, tarLink('pkg/l', 'b.md')])))).toEqual(['extract.link-entry']);
    }
  });

  it('blocks a tar target longer than the cap', () => {
    const long = `${'a/'.repeat(2100)}b`;
    expect(codes(extractArchive(tar([{ ...tarLink('pkg/l', 'x'), pax: { linkpath: long } }])))).toEqual(['extract.link-entry']);
  });
});

describe('symlinks that may leave the package (T-C3)', () => {
  it.each([
    ['an absolute path', '/etc/passwd'],
    ['a home path', '/home/user/.ssh/id_rsa'],
    ['a Windows drive', 'C:/Windows/System32'],
    ['a drive-relative path', 'C:x'],
    ['a UNC path', '//host/share'],
    ['a backslash path', '..\\..\\x'],
    ['too many parents', '../../../x'],
    ['parents only', '..'],
    ['its own folder', '.'],
    ['an empty target', ''],
    ['a dot segment', 'a/./b'],
    ['a parent after a name', 'a/../../../../x'],
    ['an empty segment', 'a//b'],
    ['a trailing slash', 'a/'],
    ['a trailing dot', 'a/b.'],
    ['a trailing space', 'a/b '],
    ['dots only', '...'],
    ['a control character', 'a\u001bb'],
    ['a line break', 'a\nb'],
    ['an alternate data stream', 'a:stream'],
    ['a very long target', `${'a/'.repeat(3000)}b`],
  ])('blocks %s', (_name, target) => {
    for (const c of both([link('pkg/sub/l', target)])) expect(c).toContain('extract.link-entry');
  });

  it('blocks a hardlink, even to a file inside the package', () => {
    const r = extractArchive(tar([file('pkg/a'), { name: 'pkg/b', type: '1', linkname: 'pkg/a' }]));
    expect(codes(r)).toEqual(['extract.link-entry']);
  });

  it('reads a tar target up to its NUL terminator, as tar itself does', () => {
    expect(codes(extractArchive(tar([tarLink('pkg/l', 'a\u0000/../../../../etc')])))).toEqual(['extract.internal-link']);
  });

  it('never inflates a zip link whose declared size is above the cap', () => {
    const r = extractArchive(zip([zipLink('pkg/l', 'a'.repeat(5000))]), { ...DEFAULT_LIMITS, maxFileBytes: 4500 });
    expect(codes(r)).toEqual(['extract.link-entry']); // not file-too-large: the data was never read
  });

  it('caps the target in bytes, not only in characters', () => {
    const wide = 'é'.repeat(2500); // 2500 characters, 5000 bytes
    expect(codes(extractArchive(tar([{ ...tarLink('pkg/l', 'x'), pax: { linkpath: wide } }])))).toEqual(['extract.link-entry']);
  });

  it('counts link targets against the total size budget', () => {
    const r = extractArchive(tar([{ name: 'pkg/a', data: '12345678' }, tarLink('pkg/l', 'abcd')]), { ...DEFAULT_LIMITS, maxTotalBytes: 10 });
    expect(codes(r)).toContain('extract.total-size-exceeded');
  });

  it('blocks a link whose target text is not UTF-8', () => {
    const r = extractArchive(zip([{ name: 'pkg/l', data: new Uint8Array([0xff, 0xfe]), unixMode: 0o120777 }]));
    expect(codes(r)).toContain('extract.link-entry');
  });

  // Resolving through another link could end anywhere: such chains are never trusted.
  it.each([
    ['a link to a link', [link('pkg/a', 'b'), link('pkg/b', 'c')]],
    ['a link through a linked folder', [link('pkg/d', 'sub'), link('pkg/x', 'd/f')]],
    ['a link inside a linked folder', [link('pkg/d', 'sub'), link('pkg/d/x', '../f')]],
    ['a chain that differs only in case', [link('pkg/D', 'sub'), link('pkg/x', 'd/f')]],
    ['a chain through a Windows-equivalent name', [link('pkg/d', 'sub'), link('pkg/x', 'd./f')]],
    ['a chain through a link whose name Windows trims', [link('pkg/d.', 'sub'), link('pkg/x', 'd/f')]],
    ['a chain through a compatibility form', [link('pkg/ｄ', 'sub'), link('pkg/x', 'd/f')]],
    ['a chain declared after its use', [link('pkg/x', 'd/f'), link('pkg/d', 'sub')]],
  ])('blocks %s', (_name, entries) => {
    for (const c of both(entries)) expect(c).toContain('extract.link-entry');
  });

  it('blocks every link when an entry path has ".." segments', () => {
    // "a/b/c/d/../../../q" looks like "a/q", but through a link at a/b/c/d it can land outside.
    const c = both([link('a/b/c/d', '../../x'), file('a/b/c/d/../../../q')]);
    for (const x of c) expect(x).toContain('extract.link-entry');
  });

  it('blocks every link when extraction stopped early', () => {
    const r = extractArchive(zip([zipLink('pkg/l', 'a'), file('pkg/a'), file('pkg/b')]), { ...limitsWith(2) });
    expect(codes(r)).toContain('extract.link-entry');
    expect(codes(r)).not.toContain('extract.internal-link');
  });
});

import { DEFAULT_LIMITS, type Limits } from '../../../src/core/limits/index.ts';
function limitsWith(maxFileCount: number): Limits {
  return { ...DEFAULT_LIMITS, maxFileCount };
}

describe('internalLinkTarget (T-C3)', () => {
  it('resolves relative targets against the link folder', () => {
    expect(internalLinkTarget('pkg/a/l', 'b')).toBe('pkg/a/b');
    expect(internalLinkTarget('pkg/a/l', '../../x/y')).toBe('x/y');
  });

  it.each(['', '.', '..', '../..', 'a/.', 'a/..', '/a', 'a/b/', '../../../x', `${'a/'.repeat(2048)}b`])('refuses %j', (target) => {
    expect(internalLinkTarget('pkg/a/l', target)).toBeNull();
  });

  it('caps the target length', () => {
    const ok = `${'a/'.repeat(2047)}b`; // 4095 characters
    expect(internalLinkTarget('l', ok)).not.toBeNull();
    expect(internalLinkTarget('l', `${ok}c`)).not.toBeNull(); // 4096
    expect(internalLinkTarget('l', `${ok}cc`)).toBeNull(); // 4097
  });
});
