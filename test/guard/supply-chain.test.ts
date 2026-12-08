// T-H1 / T-H2: our own supply chain. Dependencies come only from the npm registry with sha512 hashes, versions
// are exact, install scripts never run, and the runtime dependency list changes only with the user's approval
// (CLAUDE.md rule 10).
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const read = (path: string): string => readFileSync(new URL(`../../${path}`, import.meta.url), 'utf8');
const pkg = JSON.parse(read('package.json')) as {
  scripts?: Record<string, string>;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  engines?: { node?: string };
};
const lock = JSON.parse(read('package-lock.json')) as {
  lockfileVersion: number;
  packages: Record<string, { resolved?: string; integrity?: string; link?: boolean; dev?: boolean; optional?: boolean; hasInstallScript?: boolean }>;
};
const installed = Object.entries(lock.packages).filter(([path]) => path !== '');

/** Approved runtime dependencies; adding one needs the user's approval first. */
const APPROVED_RUNTIME = ['@babel/parser', 'web-tree-sitter', 'yaml'];

describe('package.json (T-H1, T-H2)', () => {
  it('has only the approved runtime dependencies', () => {
    expect(Object.keys(pkg.dependencies ?? {}).sort()).toEqual(APPROVED_RUNTIME);
  });

  it('pins every dependency to an exact version', () => {
    const ranges = Object.entries({ ...pkg.dependencies, ...pkg.devDependencies }).filter(([, v]) => !/^\d+\.\d+\.\d+$/.test(v));
    expect(ranges).toEqual([]);
  });

  it('uses the Node type definitions of the oldest supported Node', () => {
    // Newer types would let code use APIs that the oldest supported Node does not have.
    const engine = /^>=(\d+)\./.exec(pkg.engines?.node ?? '')?.[1];
    const types = /^(\d+)\./.exec(pkg.devDependencies?.['@types/node'] ?? '')?.[1];
    expect(engine).toBeDefined();
    expect(types).toBe(engine);
  });

  it('has no install-time scripts of its own', () => {
    const lifecycle = ['preinstall', 'install', 'postinstall', 'prepare', 'prepack', 'postpack', 'prepublish'];
    expect(Object.keys(pkg.scripts ?? {}).filter((s) => lifecycle.includes(s))).toEqual([]);
  });

  it('never runs dependency install scripts and saves exact versions (.npmrc)', () => {
    const npmrc = read('.npmrc').split(/\r?\n/).map((l) => l.trim());
    expect(npmrc).toContain('ignore-scripts=true');
    expect(npmrc).toContain('save-exact=true');
  });
});

describe('package-lock.json (T-H1)', () => {
  it('is a version 3 lockfile', () => {
    expect(lock.lockfileVersion).toBe(3);
  });

  it('resolves every package from the npm registry', () => {
    expect(installed.filter(([, p]) => !p.resolved?.startsWith('https://registry.npmjs.org/')).map(([path]) => path)).toEqual([]);
  });

  it('pins every package with a sha512 hash', () => {
    expect(installed.filter(([, p]) => !p.integrity?.startsWith('sha512-')).map(([path]) => path)).toEqual([]);
  });

  it('has no local links', () => {
    expect(installed.filter(([, p]) => p.link === true).map(([path]) => path)).toEqual([]);
  });

  it('has no install scripts outside optional dev dependencies', () => {
    const scripted = installed.filter(([, p]) => p.hasInstallScript === true && !(p.dev === true && p.optional === true));
    expect(scripted.map(([path]) => path)).toEqual([]);
  });
});
