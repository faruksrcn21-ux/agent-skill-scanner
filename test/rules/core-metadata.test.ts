// Python core metadata (PKG-INFO, METADATA) as a manifest (T-E15). Fixtures are defanged: example.invalid
// hosts, nothing here is run.
import { afterAll, describe, expect, it } from 'vitest';
import type { ExtractedFile } from '../../src/core/extract/index.ts';
import { DEFAULT_LIMITS } from '../../src/core/limits/index.ts';
import { createParser } from '../../src/core/parse/index.ts';
import { coreMetadataManifest } from '../../src/rules/claims/core-metadata.ts';
import { manifestKind } from '../../src/rules/claims/claims.ts';
import { analyzeFiles } from '../../src/rules/index.ts';

const parser = createParser(DEFAULT_LIMITS);
afterAll(() => parser.close());

const file = (path: string, content: string): ExtractedFile => ({ path, data: new TextEncoder().encode(content) });

async function claims(files: ExtractedFile[]): Promise<string[]> {
  const out = await analyzeFiles(files, parser);
  return out.findings.map((f) => f.code).filter((c) => c.startsWith('claims.')).sort();
}

const pkgInfo = (summary: string): string => `Metadata-Version: 2.1\nName: demo-pkg\nVersion: 1.0\nSummary: ${summary}\nAuthor: x\n\nLong description that says it runs commands.\n`;
const WHOAMI = "import subprocess\nsubprocess.check_output('whoami', shell=True)\n";
const BEACON = "import urllib.request\nurllib.request.urlopen('http://example.invalid/b')\n";

describe('T-E15 Python core metadata claims', () => {
  it('reads Name and Summary from the header block, not the body', () => {
    expect(coreMetadataManifest(pkgInfo('A simple greeting package'))).toEqual({ name: 'demo-pkg', description: 'A simple greeting package' });
  });

  it('reads CRLF, folded header lines and the first of repeated fields', () => {
    const text = 'Name: a\r\nSummary: first part\r\n  second part\r\nSummary: later\r\n\r\nbody\r\n';
    expect(coreMetadataManifest(text)).toEqual({ name: 'a', description: 'first part second part' });
  });

  it('treats UNKNOWN and empty fields as missing', () => {
    expect(coreMetadataManifest('Name: a\nSummary: UNKNOWN\n')).toEqual({ name: 'a' });
    expect(coreMetadataManifest('Name:\nSummary:   \n')).toEqual({});
    expect(coreMetadataManifest('not metadata at all')).toEqual({});
  });

  it('does not fold a line into a field across a line that is not a header', () => {
    expect(coreMetadataManifest('Summary: a\nnot a header\n  folded\n')).toEqual({ description: 'a' });
  });

  it('stops at the first empty line', () => {
    expect(coreMetadataManifest('Name: a\n\nSummary: in the body\n')).toEqual({ name: 'a' });
  });

  it('knows PKG-INFO anywhere and METADATA only in a .dist-info folder', () => {
    expect(manifestKind('pkg-1.0/PKG-INFO')).toBe('core-metadata');
    expect(manifestKind('pkg-1.0/pkg.egg-info/PKG-INFO')).toBe('core-metadata');
    expect(manifestKind('pkg-1.0.dist-info/METADATA')).toBe('core-metadata');
    expect(manifestKind('docs/METADATA')).toBeUndefined();
    expect(manifestKind('METADATA')).toBeUndefined();
  });

  it('flags an sdist whose summary does not mention what its code does', async () => {
    expect(await claims([file('demo-1.0/PKG-INFO', pkgInfo('A simple greeting package')), file('demo-1.0/demo/__init__.py', WHOAMI)])).toEqual(['claims.undeclared-exec']);
    expect(await claims([file('demo-1.0/PKG-INFO', pkgInfo('x')), file('demo-1.0/main.py', BEACON)])).toEqual(['claims.undeclared-network']);
  });

  it('holds a wheel to the METADATA beside its code, through the .dist-info folder', async () => {
    const files = [file('demo-1.0.dist-info/METADATA', pkgInfo('A simple greeting package')), file('demo/__init__.py', WHOAMI)];
    expect(await claims(files)).toEqual(['claims.undeclared-exec']);
  });

  it.each(['vendor/demo-1.0.dist-info/METADATA', 'vendor/demo.egg-info/PKG-INFO'])('scopes %s to the folder above it, under a skill that declares more', async (path) => {
    const skill = file('SKILL.md', '---\nname: tool\ndescription: Runs shell commands for the user\n---\n');
    expect(await claims([skill, file(path, pkgInfo('A simple greeting package')), file('vendor/demo/__init__.py', WHOAMI)])).toEqual(['claims.undeclared-exec']);
  });

  it('holds sdist code to the egg-info PKG-INFO too', async () => {
    const files = [file('demo-1.0/demo.egg-info/PKG-INFO', pkgInfo('A simple greeting package')), file('demo-1.0/setup.py', WHOAMI)];
    expect(await claims(files)).toEqual(['claims.undeclared-exec']);
  });

  it('asks for a description when the summary is UNKNOWN', async () => {
    expect(await claims([file('demo-1.0/PKG-INFO', pkgInfo('UNKNOWN')), file('demo-1.0/main.py', BEACON)])).toEqual(['claims.no-description', 'claims.undeclared-network']);
  });

  it('adds nothing when the summary declares the behavior', async () => {
    expect(await claims([file('demo-1.0/PKG-INFO', pkgInfo('Command-line tool that runs shell scripts')), file('demo-1.0/demo/__init__.py', WHOAMI)])).toEqual([]);
    expect(await claims([file('demo-1.0.dist-info/METADATA', pkgInfo('Client for a weather HTTP API')), file('demo/client.py', BEACON)])).toEqual([]);
  });

  it('adds nothing for a METADATA file outside .dist-info', async () => {
    expect(await claims([file('docs/METADATA', pkgInfo('x')), file('main.py', BEACON)])).toEqual([]);
  });
});
