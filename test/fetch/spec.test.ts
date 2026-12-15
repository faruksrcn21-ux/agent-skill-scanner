// Registry targets (T-D3): only registry names and versions, never a URL, path, git reference or range.
import { describe, expect, it } from 'vitest';
import { describeSpec, isRegistryTarget, normalizePypiName, parseSpec } from '../../src/fetch/spec.ts';

describe('parseSpec: npm', () => {
  it.each([
    ['npm:left-pad', 'left-pad', null],
    ['npm:left-pad@1.3.0', 'left-pad', '1.3.0'],
    ['npm:@scope/pkg', '@scope/pkg', null],
    ['npm:@scope/pkg@2.0.0-beta.1+build.5', '@scope/pkg', '2.0.0-beta.1+build.5'],
    ['npm:pkg@next', 'pkg', 'next'],
    ['npm:JSONStream@1.3.5', 'JSONStream', '1.3.5'],
  ])('accepts %s', (target, name, version) => {
    expect(parseSpec(target)).toEqual({ registry: 'npm', name, version });
  });

  it.each([
    'npm:',
    'npm:@scope',
    'npm:@scope/',
    'npm:../etc/passwd',
    'npm:pkg/../../x',
    'npm:.hidden',
    'npm:_private',
    'npm:pkg@^1.0.0',
    'npm:pkg@>=1',
    'npm:pkg@1.x',
    'npm:pkg@',
    'npm:pkg@1.0.0/../../x',
    'npm:https://example.invalid/pkg.tgz',
    'npm:git+https://example.invalid/r.git',
    'npm:file:../pkg',
    'npm:pkg name',
    'npm:pkg%2f..',
    'npm:pkg?x=1',
    `npm:${'a'.repeat(215)}`,
  ])('refuses %s', (target) => {
    expect(parseSpec(target)).toBeNull();
  });
});

describe('parseSpec: pypi', () => {
  it.each([
    ['pypi:requests', 'requests', null],
    ['pypi:mcp-server-git==0.6.2', 'mcp-server-git', '0.6.2'],
    ['pypi:Zope.Interface==1!5.0rc1', 'Zope.Interface', '1!5.0rc1'],
  ])('accepts %s', (target, name, version) => {
    expect(parseSpec(target)).toEqual({ registry: 'pypi', name, version });
  });

  it.each([
    'pypi:',
    'pypi:-bad',
    'pypi:bad-',
    'pypi:pkg>=1.0',
    'pypi:pkg~=1.0',
    'pypi:pkg==',
    'pypi:pkg==v1.0',
    'pypi:pkg==1.0/../../x',
    'pypi:pkg[extra]',
    'pypi:https://example.invalid/p.whl',
    'pypi:pkg ; python_version<"3"',
  ])('refuses %s', (target) => {
    expect(parseSpec(target)).toBeNull();
  });
});

describe('isRegistryTarget', () => {
  it('recognizes the prefixes, valid or not, in any case', () => {
    for (const t of ['npm:x', 'pypi:x', 'NPM:x', 'npm:', 'pypi:../x']) expect(isRegistryTarget(t), t).toBe(true);
  });

  it('leaves local paths alone (negative)', () => {
    for (const t of ['./npm', 'C:\\pkg', 'npm', 'pypi-mirror/x', '/tmp/npm:x']) expect(isRegistryTarget(t), t).toBe(false);
  });

  it('refuses an upper-case prefix instead of reading it as a path', () => {
    expect(parseSpec('NPM:left-pad')).toBeNull();
  });
});

describe('names in the report', () => {
  it('shows the resolved version', () => {
    expect(describeSpec({ registry: 'npm', name: '@s/p', version: null }, '1.0.0')).toBe('npm:@s/p@1.0.0');
    expect(describeSpec({ registry: 'pypi', name: 'p', version: null }, '2.0')).toBe('pypi:p==2.0');
    expect(describeSpec({ registry: 'npm', name: 'p', version: null })).toBe('npm:p');
  });

  it('normalizes PyPI names (PEP 503)', () => {
    expect(normalizePypiName('Zope__Interface.x')).toBe('zope-interface-x');
  });
});
