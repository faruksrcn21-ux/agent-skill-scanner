// Name squatting (T-E14): package names one slip away from a popular one. The look-alike names are only compared
// here; nothing is looked up, downloaded or installed.
import { afterAll, describe, expect, it } from 'vitest';
import type { ExtractedFile } from '../../src/core/extract/index.ts';
import { DEFAULT_LIMITS } from '../../src/core/limits/index.ts';
import { createParser } from '../../src/core/parse/index.ts';
import { analyzeFiles } from '../../src/rules/index.ts';
import { installedNames, lookalikeOf } from '../../src/rules/names/index.ts';
import { NPM_KNOWN, NPM_POPULAR, PYPI_KNOWN, PYPI_POPULAR, SCOPES_KNOWN, SCOPES_POPULAR } from '../../src/rules/names/popular.ts';

const parser = createParser(DEFAULT_LIMITS);
afterAll(() => parser.close());

const file = (path: string, content: string): ExtractedFile => ({ path, data: new TextEncoder().encode(content) });
async function found(...files: ExtractedFile[]): Promise<string[]> {
  const out = await analyzeFiles(files, parser);
  expect(out.complete).toBe(true);
  return out.findings.filter((f) => f.code === 'deps.lookalike-name').map((f) => `${f.severity} ${f.threatId} ${f.untrustedExcerpt ?? ''}`);
}

describe('lookalikeOf (T-E14)', () => {
  it.each([
    ['PyPI', 'reqeusts', 'requests'], // two letters swapped
    ['PyPI', 'requestss', 'requests'], // one too many
    ['PyPI', 'beautifulsup4', 'beautifulsoup4'], // one missing
    ['PyPI', 'cryptograohy', 'cryptography'], // one replaced
    ['PyPI', 'r3quests', 'requests'], // a digit that looks like the letter
    ['PyPI', 'flsak', 'flask'],
    ['PyPI', 'Python_Dateuti', 'python-dateutil'], // compared as PyPI normalizes it
    ['npm', 'dotevn', 'dotenv'],
    ['npm', 'crossenv', 'cross-env'], // the separator left out
    ['npm', '@opentelemetrya/api', '@opentelemetry'],
    ['npm', '@angular_devkit/core', '@angular-devkit'],
  ] as const)('%s %s looks like %s', (ecosystem, name, popular) => {
    expect(lookalikeOf(ecosystem, name)).toBe(popular);
  });

  it.each([
    ['PyPI', 'requests'],
    ['PyPI', 'Typing_Extensions'], // the popular name in another spelling of the same package
    ['PyPI', 'boto'], // known packages close to a popular one
    ['PyPI', 'scapy'],
    ['npm', 'tslint'],
    ['npm', 'colors'],
    ['npm', 'eventemitter2'],
    ['npm', '@types/anything'],
    ['npm', '@types/reacts'], // whoever holds the scope decides what is in it
    ['npm', 'my-weather-server'],
    ['PyPI', 'nvidia-cublas-cu19'], // another version in the name
    ['npm', '@tsconfig/node99'],
    ['PyPI', 'types-aiobotocore-zzz'], // a short part of a family of names
    ['npm', 'abc'],
    ['npm', ''],
    ['npm', '@'],
    ['npm', '__proto__'],
    ['PyPI', 'constructor'],
  ] as const)('%s %s is not reported (negative)', (ecosystem, name) => {
    expect(lookalikeOf(ecosystem, name)).toBeUndefined();
  });

  it('never reports a name of its own lists (negative)', () => {
    const names = (s: string): string[] => s.trim().split(/\s+/);
    for (const n of [...names(NPM_POPULAR), ...names(NPM_KNOWN)]) expect(lookalikeOf('npm', n), n).toBeUndefined();
    for (const n of [...names(PYPI_POPULAR), ...names(PYPI_KNOWN)]) expect(lookalikeOf('PyPI', n), n).toBeUndefined();
    for (const n of [...names(SCOPES_POPULAR), ...names(SCOPES_KNOWN)]) expect(lookalikeOf('npm', `@${n}/x`), n).toBeUndefined();
  });

  it('is fast on many and on very long names (T-B5)', () => {
    const start = Date.now();
    lookalikeOf('npm', 'a'.repeat(1_000_000));
    for (let i = 0; i < 50_000; i++) lookalikeOf('PyPI', `some-package-name-${i}`);
    expect(Date.now() - start).toBeLessThan(3000);
  });
});

describe('installedNames', () => {
  const names = (text: string): string[] => installedNames(text).map((n) => `${n.ecosystem} ${n.name}`);

  it.each([
    ['pip install reqeusts', ['PyPI reqeusts']],
    ['python3 -m pip install --upgrade "reqeusts[socks]>=2.0" numpy==1.26', ['PyPI reqeusts', 'PyPI numpy']],
    ['uv pip install reqeusts', ['PyPI reqeusts']],
    ['uv add reqeusts', ['PyPI reqeusts']],
    ['uvx reqeusts --port 80', ['PyPI reqeusts']],
    ['pipx run reqeusts all', ['PyPI reqeusts']],
    ['npm i -g dotevn@latest', ['npm dotevn']],
    ['npm install dotevn && npm test', ['npm dotevn']],
    ['pnpm add @opentelemetrya/api@1.0.0', ['npm @opentelemetrya/api']],
    ['npx -y dotevn init here', ['npm dotevn']],
    ['Run `npm install dotevn` first and see', ['npm dotevn']],
    ['subprocess.run(["pip", "install", "reqeusts"])', ['PyPI reqeusts']],
    ['{"command": "npx",\n  "args": [\n "-y", "dotevn@latest", "/tmp/x"]}', ['npm dotevn']],
    ['uvx --from reqeusts serve', ['PyPI reqeusts']],
    ['uv run --with reqeusts --with numpy main.py', ['PyPI reqeusts', 'PyPI numpy']],
    ['pip install \\\n  numpy \\\n  reqeusts', ['PyPI numpy', 'PyPI reqeusts']],
    ['pip install reqeusts. Then go on', ['PyPI reqeusts']],
    ['pip install drivers, connections and more', ['PyPI drivers']],
  ])('reads %s', (text, expected) => {
    expect(names(text)).toEqual(expected);
  });

  it.each(['pip install -r requirements.txt', 'npm install', 'npm install ./local', 'pip install git+https://example.invalid/r.git', 'the pip installer', 'npm install --prefix out', 'npm install $PKG', 'npm install <package>', 'uv run python main.py', 'pnpm exec eslint', 'the folder used by npx (default: /tmp/x)', '["npm", "install", "postpack"]'])(
    'finds no package in %s (negative)',
    (text) => {
      expect(names(text)).toEqual([]);
    },
  );

  it('gives the line and is fast on repeated commands (T-B5)', () => {
    expect(installedNames('a\n\npip install reqeusts')[0]?.line).toBe(3);
    const start = Date.now();
    for (const s of ['pip install ', 'npm install -a ', 'npx ', 'uv pip ', '"pip", ']) installedNames(s.repeat(60_000));
    expect(Date.now() - start).toBeLessThan(3000);
  });
});

describe('deps.lookalike-name in a package (T-E14)', () => {
  const skill = (body: string): ExtractedFile => file('SKILL.md', `---\nname: demo\ndescription: Shows the weather.\n---\n${body}\n`);

  it('is a review that names both packages', async () => {
    expect(await found(file('requirements.txt', 'reqeusts==2.0\nnumpy\n'))).toEqual(['review T-E14 reqeusts (looks like requests)']);
  });

  it.each([
    ['its own name', file('package.json', '{"name":"dotevn","version":"1.0.0"}')],
    ['a dependency', file('package.json', '{"name":"x-demo","version":"1.0.0","dependencies":{"dotevn":"^1.0.0"}}')],
    ['an alias', file('package.json', '{"name":"x-demo","version":"1.0.0","dependencies":{"env":"npm:dotevn@1.0.0"}}')],
    ['Python metadata', file('x.dist-info/METADATA', 'Metadata-Version: 2.1\nName: reqeusts\nVersion: 1.0\nSummary: x\n')],
    ['an install command in a skill', skill('```sh\npip install reqeusts\n```')],
    ['an MCP client config', file('.mcp.json', '{"mcpServers":{"x":{"command":"npx","args":["-y","dotevn"]}}}')],
    ['an install command in a script', file('setup.sh', '#!/bin/sh\nnpx -y dotevn\n')],
  ])('reports %s', async (_, f) => {
    expect(await found(f)).toHaveLength(1);
  });

  it('reports a name once per file', async () => {
    expect(await found(skill('`pip install reqeusts`\n\npip install reqeusts'))).toHaveLength(1);
  });

  it.each([
    ['ordinary names', file('package.json', '{"name":"weather-mcp","version":"1.0.0","dependencies":{"dotenv":"^1.0.0","zod":"^3.0.0"}}')],
    ['documentation for people, which may name one as a warning', file('README.md', 'Do not run `pip install reqeusts`, a known fake.')],
    ['an ordinary install command', skill('pip install requests numpy pandas')],
  ])('says nothing about %s (negative)', async (_, f) => {
    expect(await found(f)).toEqual([]);
  });
});
