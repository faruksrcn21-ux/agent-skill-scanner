// T-E3: file types are decided by content, not by extension.
import { describe, expect, it } from 'vitest';
import { classify, extensionOf } from '../../src/rules/classify.ts';

const bytes = (...b: number[]): Uint8Array => Uint8Array.from([...b, ...new Array<number>(32).fill(0)]);
const text = (s: string): Uint8Array => new TextEncoder().encode(s);

describe('binary files (T-E3)', () => {
  it.each([
    ['ELF', bytes(0x7f, 0x45, 0x4c, 0x46)],
    ['PE', bytes(0x4d, 0x5a, 0x90, 0x00)],
    ['Mach-O', bytes(0xcf, 0xfa, 0xed, 0xfe)],
    ['wasm', bytes(0x00, 0x61, 0x73, 0x6d, 0x01)],
    ['pyc', bytes(0x6f, 0x0d, 0x0d, 0x0a)],
  ])('flags %s as executable whatever its name', (_, data) => {
    expect(classify('README.md', data)).toEqual({ binary: true, issue: 'file.executable-binary' });
  });

  it('flags .pyc files by extension too', () => {
    expect(classify('a/__pycache__/m.cpython-312.pyc', text('x'))).toEqual({ binary: true, issue: 'file.executable-binary' });
  });

  it('accepts known data formats with a matching extension', () => {
    expect(classify('logo.png', bytes(0x89, 0x50, 0x4e, 0x47))).toEqual({ binary: true });
    expect(classify('a.JPG', bytes(0xff, 0xd8, 0xff, 0xe0))).toEqual({ binary: true });
  });

  it('flags known data formats with the wrong extension', () => {
    expect(classify('notes.md', bytes(0x89, 0x50, 0x4e, 0x47))).toEqual({ binary: true, issue: 'file.extension-mismatch' });
  });

  it('T-E3 accepts gzip, whose content the extractor opens or reports, under a gzip extension only', () => {
    for (const p of ['types.d.ts.gz', 'a.TGZ', 'x.gzip', 'icon.svgz']) expect(classify(p, bytes(0x1f, 0x8b, 0x08, 0))).toEqual({ binary: true });
    expect(classify('install.sh', bytes(0x1f, 0x8b, 0x08, 0))).toEqual({ binary: true, issue: 'file.extension-mismatch' });
    expect(classify('data.bin', bytes(0x1f, 0x8b, 0x07, 0))).toEqual({ binary: true, issue: 'file.unknown-binary' });
  });

  it('T-E3 keeps zip files a review: a zip can sit behind a script that runs', () => {
    expect(classify('bundle.zip', bytes(0x50, 0x4b, 0x03, 0x04, 0))).toEqual({ binary: true, issue: 'file.unknown-binary' });
  });

  it('flags invalid UTF-8 and NUL bytes as unknown binary', () => {
    expect(classify('a.txt', Uint8Array.from([0x61, 0xff, 0xfe, 0x62]))).toEqual({ binary: true, issue: 'file.unknown-binary' });
    expect(classify('a.txt', Uint8Array.from([0x61, 0x00, 0x62]))).toEqual({ binary: true, issue: 'file.unknown-binary' });
  });
});

describe('text files', () => {
  const kindOf = (path: string, content: string): unknown => {
    const c = classify(path, text(content));
    return c.binary ? 'binary' : [c.kind, c.issues];
  };

  it('uses the extension when there is no shebang', () => {
    expect(kindOf('SKILL.md', '# x')).toEqual(['markdown', []]);
    expect(kindOf('a/b.mjs', 'export {}')).toEqual(['js', []]);
    expect(kindOf('x.yml', 'a: 1')).toEqual(['yaml', []]);
    expect(kindOf('LICENSE', 'MIT')).toEqual(['text', []]);
  });

  it('uses the shebang when there is one', () => {
    expect(kindOf('bin/tool', '#!/usr/bin/env python3\nprint(1)')).toEqual(['python', []]);
    expect(kindOf('cli.js', '#!/usr/bin/env node\n')).toEqual(['js', []]);
    expect(kindOf('run.sh', '#!/bin/bash\necho')).toEqual(['shell', []]);
  });

  it('flags a shebang that does not match the extension', () => {
    expect(kindOf('notes.md', '#!/usr/bin/env node\nconsole.log(1)')).toEqual(['js', ['file.extension-mismatch']]);
    expect(kindOf('data.json', '#!/bin/sh\necho')).toEqual(['shell', ['file.extension-mismatch']]);
  });

  it('flags minified JavaScript', () => {
    expect(kindOf('lib.js', 'var a=1;'.repeat(500))).toEqual(['js', ['file.minified-code']]);
    expect(kindOf('lib.min.js', 'var a=1;')).toEqual(['js', ['file.minified-code']]);
    expect(kindOf('lib.js', 'const a = 1;\n'.repeat(500))).toEqual(['js', []]);
  });

  it('keeps a BOM in the text', () => {
    const c = classify('a.md', Uint8Array.from([0xef, 0xbb, 0xbf, 0x61]));
    expect(c.binary ? null : c.text).toBe('\ufeffa');
  });
});

describe('extensionOf', () => {
  it('reads the last extension of the file name only', () => {
    expect(extensionOf('a.b/c')).toBe('');
    expect(extensionOf('dir/.env')).toBe('');
    expect(extensionOf('x.tar.GZ')).toBe('gz');
  });
});
