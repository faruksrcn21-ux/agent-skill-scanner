// T-E13: the packages a scanned package is, bundles or depends on, read from its own manifests for the OSV lookup.
// Package names here are made up; nothing is installed or downloaded.
import { describe, expect, it } from 'vitest';
import type { ExtractedFile } from '../../src/core/extract/context.ts';
import type { ParseOutcome, SafeData } from '../../src/core/parse/index.ts';
import {
  collectCoordinates,
  coreMetadataCoordinates,
  lockCoordinates,
  packageCoordinates,
  requirementsCoordinates,
} from '../../src/rules/coordinates.ts';

const npm = (name: string, version?: string) => ({ ecosystem: 'npm', name, ...(version === undefined ? {} : { version }) });
const pypi = (name: string, version?: string) => ({ ecosystem: 'PyPI', name, ...(version === undefined ? {} : { version }) });
const strip = (list: readonly { ecosystem: string; name: string; version?: string }[]) =>
  list.map(({ ecosystem, name, version }) => ({ ecosystem, name, ...(version === undefined ? {} : { version }) }));

describe('package.json', () => {
  it('reads the package itself and every kind of dependency', () => {
    const value: SafeData = {
      name: 'demo-skill',
      version: '1.2.3',
      dependencies: { 'dep-exact': '2.0.0', 'dep-range': '^1.4.0', '@scope/dep': '=3.1.0-beta.1' },
      optionalDependencies: { 'dep-optional': 'v4.0.0' },
      peerDependencies: { 'dep-peer': '>=1' },
      devDependencies: { 'dep-dev': '~0.9.1' },
    };
    expect(strip(packageCoordinates(value, 'package.json'))).toEqual([
      npm('demo-skill', '1.2.3'),
      npm('dep-exact', '2.0.0'),
      npm('dep-range'),
      npm('@scope/dep', '3.1.0-beta.1'),
      npm('dep-optional', '4.0.0'),
      npm('dep-peer'),
      npm('dep-dev'),
    ]);
  });

  it('follows an npm: alias to the package it installs', () => {
    const value: SafeData = { dependencies: { local: 'npm:real-dep@1.0.0', other: 'npm:@scope/real' } };
    expect(strip(packageCoordinates(value, 'package.json'))).toEqual([npm('real-dep', '1.0.0'), npm('@scope/real')]);
  });

  it('skips git, URL and path dependencies, invalid names and values that are not text', () => {
    const value: SafeData = {
      name: 'Not A Valid Name!',
      version: '1.0.0',
      dependencies: {
        'from-git': 'git+https://example.invalid/a.git',
        'from-github': 'owner/repo',
        'from-file': 'file:../x',
        'from-url': 'https://example.invalid/x.tgz',
        '../escape': '1.0.0',
        'no-text': 1,
      },
    };
    expect(packageCoordinates(value, 'package.json')).toEqual([]);
  });

  it('reads nothing from a Unity package manifest: Unity resolves its dependencies from its own registry, not npm', () => {
    const unity: SafeData = { name: 'com.example.tool', version: '1.0.0', unity: '6000.0', dependencies: { 'com.unity.nuget.newtonsoft-json': '3.2.1' } };
    expect(packageCoordinates(unity, 'Packages/com.example.tool/package.json')).toEqual([]);
  });

  it('reads nothing from a value that is not an object', () => {
    expect(packageCoordinates(undefined, 'package.json')).toEqual([]);
    expect(packageCoordinates(['a'], 'package.json')).toEqual([]);
    expect(packageCoordinates({ name: 'demo' }, 'package.json')).toEqual([]);
    expect(packageCoordinates({ name: 'demo', version: '^1.0.0' }, 'package.json')).toEqual([]);
  });

  it('keeps the manifest path on every coordinate', () => {
    expect(packageCoordinates({ dependencies: { a: '1.0.0' } }, 'pkg/package.json')[0]?.path).toBe('pkg/package.json');
  });
});

describe('package-lock.json', () => {
  it('reads every installed package with its exact version', () => {
    const value: SafeData = {
      lockfileVersion: 3,
      packages: {
        '': { name: 'root', version: '1.0.0' },
        'node_modules/dep-a': { version: '1.2.3' },
        'node_modules/dep-a/node_modules/dep-b': { version: '0.1.0' },
        'node_modules/@scope/dep-c': { version: '2.0.0-rc.1' },
        'node_modules/alias': { name: 'real-name', version: '5.0.0' },
        'node_modules/linked': { link: true, resolved: 'packages/linked' },
        'node_modules/from-git': { version: 'git+ssh://git@example.invalid/a.git#abc' },
        'packages/linked': { name: 'linked', version: '1.0.0' },
      },
    };
    expect(strip(lockCoordinates(value, 'package-lock.json'))).toEqual([
      npm('dep-a', '1.2.3'),
      npm('dep-b', '0.1.0'),
      npm('@scope/dep-c', '2.0.0-rc.1'),
      npm('real-name', '5.0.0'),
      npm('linked', '1.0.0'),
    ]);
  });

  it('reads nothing from a lockfile without packages', () => {
    expect(lockCoordinates({ lockfileVersion: 1, dependencies: { a: { version: '1.0.0' } } }, 'package-lock.json')).toEqual([]);
    expect(lockCoordinates(undefined, 'package-lock.json')).toEqual([]);
    expect(lockCoordinates({ packages: { 'node_modules/a': 'x' } }, 'package-lock.json')).toEqual([]);
  });
});

describe('requirements files', () => {
  it('reads pinned versions exactly and other requirements by name', () => {
    const text = [
      '# comment',
      'Demo_Pkg==1.0.0',
      'other-pkg[extra]===2.0',
      'ranged>=1.0,<2',
      'wild==1.*',
      'bare',
      'marked==3.0 ; python_version < "3.12"',
      'hashed==4.0 \\',
      '    --hash=sha256:0000000000000000000000000000000000000000000000000000000000000000',
      '-r other.txt',
      '-e .',
      '--index-url https://example.invalid/simple',
      'git+https://example.invalid/a.git',
      'direct @ https://example.invalid/a.whl',
      './local',
    ].join('\n');
    expect(strip(requirementsCoordinates(text, 'requirements.txt'))).toEqual([
      pypi('demo-pkg', '1.0.0'),
      pypi('other-pkg', '2.0'),
      pypi('ranged'),
      pypi('wild'),
      pypi('bare'),
      pypi('marked', '3.0'),
      pypi('hashed', '4.0'),
    ]);
  });

  it('reads nothing from an empty file', () => {
    expect(requirementsCoordinates('\n# only comments\n', 'requirements.txt')).toEqual([]);
  });
});

describe('Python core metadata', () => {
  it('reads the package itself and its declared dependencies', () => {
    const text = [
      'Metadata-Version: 2.1',
      'Name: Demo.Pkg',
      'Version: 0.3.1',
      'Requires-Dist: dep-one (>=1.0)',
      'Requires-Dist: dep-two==2.1; extra == "dev"',
      'Requires-Dist: dep-three',
      'Requires-Dist: dep-four (==4.0)',
      'Requires-Dist: direct-dep @ https://example.invalid/a.whl',
      '',
      'Requires-Dist: in-the-description',
    ].join('\n');
    expect(strip(coreMetadataCoordinates(text, 'demo-0.3.1.dist-info/METADATA'))).toEqual([
      pypi('demo-pkg', '0.3.1'),
      pypi('dep-one'),
      pypi('dep-two', '2.1'),
      pypi('dep-three'),
      pypi('dep-four', '4.0'),
    ]);
  });

  it('reads no package when the name is missing', () => {
    expect(coreMetadataCoordinates('Version: 1.0\n', 'PKG-INFO')).toEqual([]);
  });
});

describe('collectCoordinates', () => {
  const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
  const file = (path: string, text: string): ExtractedFile => ({ path, data: enc(text) });
  const parser = {
    parseJson: async (text: string): Promise<ParseOutcome> => {
      try {
        return { ok: true, value: JSON.parse(text) as SafeData };
      } catch {
        return { ok: false, reason: 'syntax' };
      }
    },
  };

  it('reads each kind of manifest by its path', async () => {
    const files = [
      file('pkg/package.json', '{"name":"demo","version":"1.0.0","dependencies":{"dep-a":"^1.0.0"}}'),
      file('pkg/package-lock.json', '{"packages":{"node_modules/dep-a":{"version":"1.4.0"}}}'),
      file('pkg/npm-shrinkwrap.json', '{"packages":{"node_modules/dep-s":{"version":"1.0.0"}}}'),
      file('pkg/requirements-dev.txt', 'py-dep==1.0\n'),
      file('pkg/PKG-INFO', 'Name: py-self\nVersion: 2.0\n'),
      file('pkg/notes.txt', 'not-a-dep==1.0\n'),
      file('pkg/broken/package.json', '{'),
      file('pkg/data.json', '{"name":"not-a-manifest","version":"1.0.0"}'),
    ];
    expect(strip(await collectCoordinates(files, parser))).toEqual([
      npm('demo', '1.0.0'),
      npm('dep-a', '1.4.0'),
      npm('dep-s', '1.0.0'),
      pypi('py-dep', '1.0'),
      pypi('py-self', '2.0'),
    ]);
  });

  it('keeps one coordinate per package and version, and drops a name the scan also knows exactly', async () => {
    const files = [
      file('a/package.json', '{"dependencies":{"dep-a":"^1.0.0","dep-b":"^2.0.0","dep-c":"1.0.0"}}'),
      file('b/package.json', '{"dependencies":{"dep-b":"~2.1.0","dep-c":"1.0.0"}}'),
      file('a/package-lock.json', '{"packages":{"node_modules/dep-a":{"version":"1.2.0"}}}'),
    ];
    expect(strip(await collectCoordinates(files, parser))).toEqual([npm('dep-b'), npm('dep-c', '1.0.0'), npm('dep-a', '1.2.0')]);
  });

  it('collects nothing from a package without manifests', async () => {
    expect(await collectCoordinates([file('SKILL.md', '---\nname: x\n---\n')], parser)).toEqual([]);
  });
});
