// Payload split into dependencies (T-E13): install hooks, dependencies from outside the registry, versions
// without any bound. Fixtures are defanged: example.invalid hosts, nothing here is installed or run.
import { afterAll, describe, expect, it } from 'vitest';
import type { ExtractedFile } from '../../src/core/extract/index.ts';
import { DEFAULT_LIMITS } from '../../src/core/limits/index.ts';
import { createParser } from '../../src/core/parse/index.ts';
import { isRequirementsFile, npmSpecIssue, packageDeps, requirementsDeps } from '../../src/rules/deps.ts';
import { analyzeFiles } from '../../src/rules/index.ts';

const parser = createParser(DEFAULT_LIMITS);
afterAll(() => parser.close());

const file = (path: string, content: string): ExtractedFile => ({ path, data: new TextEncoder().encode(content) });

async function deps(files: ExtractedFile[]): Promise<string[]> {
  const out = await analyzeFiles(files, parser);
  return out.findings.map((f) => f.code).filter((c) => c.startsWith('deps.')).sort();
}

const issues = (hits: readonly { issue: string }[]): string[] => hits.map((h) => h.issue).sort();

describe('package.json install scripts', () => {
  it.each(['preinstall', 'install', 'postinstall'])('reports a %s script', (hook) => {
    expect(issues(packageDeps({ scripts: { [hook]: 'node setup.js' } }))).toEqual(['deps.install-script']);
  });

  it('names the hook and its command in the excerpt', () => {
    expect(packageDeps({ scripts: { postinstall: 'node setup.js' } })[0]?.excerpt).toBe('postinstall: node setup.js');
  });

  it('ignores scripts npm does not run on install (negative)', () => {
    expect(packageDeps({ scripts: { test: 'vitest', build: 'tsc', prepare: 'tsc', prepublishOnly: 'npm test', start: 'node .' } })).toEqual([]);
  });

  it('ignores an install script that is not a string (negative)', () => {
    expect(packageDeps({ scripts: { postinstall: ['node', 'x'] } })).toEqual([]);
  });

  it('reports binding.gyp, which npm builds on install', async () => {
    expect(await deps([file('binding.gyp', "{ 'targets': [] }")])).toEqual(['deps.install-script']);
  });
});

describe('npm dependency specs', () => {
  it.each([
    'git+https://example.invalid/r.git',
    'git://example.invalid/r.git',
    'git+ssh://git@example.invalid/r.git#main',
    'github:someone/repo',
    'gitlab:someone/repo',
    'bitbucket:someone/repo',
    'gist:abc123',
    'someone/repo',
    'someone/repo#semver:^1.0.0',
    'https://example.invalid/pkg.tgz',
    'http://example.invalid/pkg.tgz',
    'file:../pkg',
    'link:../pkg',
    './vendor/pkg',
    '../pkg',
    '/opt/pkg',
    '~/pkg',
    'npm:other@git+https://example.invalid/r.git',
  ])('reports %s as a remote source', (spec) => {
    expect(npmSpecIssue(spec)).toBe('deps.remote-source');
  });

  it.each(['*', '', ' ', 'x', 'X', 'latest', 'next', 'beta', '1.0.0 || *', 'npm:other@*', 'npm:other@latest', 'npm:other'])(
    'reports %j as unpinned',
    (spec) => {
      expect(npmSpecIssue(spec)).toBe('deps.unpinned');
    },
  );

  it.each(['1.2.3', '^1.2.3', '~1.2.3', '>=1.0.0 <2.0.0', '1.x', '1.2.x', '>=1.0.0', '1.0.0 - 2.0.0', 'v1.2.3', '=1.2.3', 'npm:other@^2.0.0', '^1 || ^2'])(
    'accepts %j (negative)',
    (spec) => {
      expect(npmSpecIssue(spec)).toBeUndefined();
    },
  );

  it('checks dependencies, optionalDependencies and peerDependencies', () => {
    for (const field of ['dependencies', 'optionalDependencies', 'peerDependencies']) {
      expect(issues(packageDeps({ [field]: { a: 'github:someone/repo' } })), field).toEqual(['deps.remote-source']);
    }
  });

  it('ignores devDependencies, which consumers never install (negative)', () => {
    expect(packageDeps({ devDependencies: { a: 'github:someone/repo', b: '*' } })).toEqual([]);
  });

  it('names the dependency in the excerpt', () => {
    expect(packageDeps({ dependencies: { helper: 'https://example.invalid/h.tgz' } })[0]?.excerpt).toBe('helper: https://example.invalid/h.tgz');
  });

  it('reports every offending entry (the sink keeps the first of each kind per file)', () => {
    const hits = packageDeps({
      scripts: { postinstall: 'node x.js' },
      dependencies: { a: '^1.0.0', b: 'github:someone/b', c: '*', d: 'github:someone/d' },
    });
    expect(issues(hits)).toEqual(['deps.install-script', 'deps.remote-source', 'deps.remote-source', 'deps.unpinned']);
  });

  it('ignores anything that is not a manifest object (negative)', () => {
    for (const value of [undefined, null, 'x', 1, [1], { dependencies: 'x' }, { dependencies: { a: 1 } }]) {
      expect(packageDeps(value as never)).toEqual([]);
    }
  });
});

describe('requirements files', () => {
  it.each(['requirements.txt', 'requirements-dev.txt', 'requirements/base.txt', 'Requirements.in', 'deps/requirements_prod.txt'])('recognizes %s', (path) => {
    expect(isRequirementsFile(path)).toBe(true);
  });

  it.each(['requirements.md', 'my-requirements.txt.bak', 'README.txt', 'requirements.py'])('ignores %s (negative)', (path) => {
    expect(isRequirementsFile(path)).toBe(false);
  });

  it.each([
    'git+https://example.invalid/r.git#egg=r',
    'https://example.invalid/r-1.0.tar.gz',
    'file:///opt/r',
    './vendor/r',
    '../r',
    'r @ https://example.invalid/r-1.0-py3-none-any.whl',
    'r[extra] @ git+https://example.invalid/r.git',
    '-e git+https://example.invalid/r.git#egg=r',
    '--editable ./r',
    '--index-url https://example.invalid/simple',
    '-i https://example.invalid/simple',
    '--extra-index-url https://example.invalid/simple',
    '--extra-index-url=https://example.invalid/simple',
    '-f https://example.invalid/wheels',
    '--find-links ./wheels',
    '--trusted-host example.invalid',
    'requests==2.0 \\\n  --extra-index-url https://example.invalid/simple',
  ])('reports %j as a remote source', (line) => {
    expect(issues(requirementsDeps(`${line}\n`))).toEqual(['deps.remote-source']);
  });

  it('gives the line of the requirement', () => {
    expect(requirementsDeps('requests==2.31.0\n\n--extra-index-url https://example.invalid/simple\n')[0]?.line).toBe(3);
  });

  it.each([
    'requests',
    'requests==2.31.0',
    'requests>=2.0',
    'requests[socks]~=2.31',
    'requests ; python_version >= "3.8"',
    '# git+https://example.invalid/r.git',
    'requests==2.31.0  # see https://example.invalid/notes',
    '-r base.txt',
    '-e .',
    '--editable ./',
    '-c constraints.txt',
    '--require-hashes',
    'requests==2.31.0 --hash=sha256:0000000000000000000000000000000000000000000000000000000000000000',
    '',
  ])('accepts %j (negative)', (line) => {
    expect(requirementsDeps(`${line}\n`)).toEqual([]);
  });
});

describe('wired into the rules layer', () => {
  it('scans package.json and requirements files of a package', async () => {
    const pkg = JSON.stringify({ name: 'demo', scripts: { postinstall: 'node x.js' }, dependencies: { a: '*' } });
    expect(await deps([file('package/package.json', pkg), file('package/requirements.txt', '-e git+https://example.invalid/r.git\n')])).toEqual([
      'deps.install-script',
      'deps.remote-source',
      'deps.unpinned',
    ]);
  });

  it('does not read dependency fields from other JSON files (negative)', async () => {
    expect(await deps([file('config.json', JSON.stringify({ scripts: { postinstall: 'x' }, dependencies: { a: '*' } }))])).toEqual([]);
  });

  it('a pinned package has no dependency findings (negative)', async () => {
    const pkg = JSON.stringify({ name: 'demo', scripts: { test: 'vitest' }, dependencies: { a: '^1.0.0' }, devDependencies: { b: '*' } });
    expect(await deps([file('package.json', pkg), file('requirements.txt', 'requests==2.31.0\nmcp>=1.0\n')])).toEqual([]);
  });
});
