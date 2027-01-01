// TOML reading (T-A4, T-B4, T-B5): values as written, and a failure for everything TOML forbids.
import { describe, expect, it } from 'vitest';
import { parseToml } from '../../../src/core/parse/toml.ts';

const LIMITS = { maxDataDepth: 8, maxDataNodes: 1000 };
const read = (text: string): unknown => {
  const r = parseToml(text, LIMITS);
  return r.ok ? JSON.parse(JSON.stringify(r.value)) : r.reason;
};

describe('values', () => {
  it.each([
    ['', {}],
    ['\uFEFF# only a comment', {}],
    ['a = "x\\ty" # c\r\nb = \'C:\\x\'\n', { a: 'x\ty', b: 'C:\\x' }],
    ['a = """\nx\ny"""\nb = true\nc = false', { a: 'x\ny', b: true, c: false }],
    ['a = ["x", \'y\', # c\n  "z",\n]', { a: ['x', 'y', 'z'] }],
    ['a = { b = "x", c.d = ["y"], "e f" = {} }', { a: { b: 'x', c: { d: ['y'] }, 'e f': {} } }],
    ['a.b = "x"\na."c.d" = "y"', { a: { b: 'x', 'c.d': 'y' } }],
    ['[a.b]\nc = "x"\n[a]\nd = "y"\n[a.b.e]\nf = "z"', { a: { b: { c: 'x', e: { f: 'z' } }, d: 'y' } }],
    ['[[a]]\nb = "x"\n[a.c]\nd = "y"\n[[a]]\nb = "z"', { a: [{ b: 'x', c: { d: 'y' } }, { b: 'z' }] }],
    ["[p.'c:\\x\\y']\nt = \"u\"", { p: { 'c:\\x\\y': { t: 'u' } } }],
    ['hasOwnProperty = "x"', { hasOwnProperty: 'x' }],
  ])('%j', (text, value) => {
    expect(read(text)).toEqual(value);
  });

  it.each(['1', '-1_000', '+1.5e-3', '0xff', 'inf', '-nan', '1979-05-27', '1979-05-27T07:32:00Z', '1979-05-27 07:32:00.5-07:00', '07:32:00'])('reads %s as null, never as a string', (v) => {
    expect(read(`a = ${v}\nb = [${v}]`)).toEqual({ a: null, b: [null] });
  });
});

describe('failures', () => {
  it.each([
    'a', 'a =', 'a = x', 'a = "x', 'a = "x\ny"', 'a = "x" b = "y"', '= "x"', 'a = ["x"', 'a = ["x" "y"]', 'a = { b = "x"', 'a = [,]', 'a = "\\q"', 'a = -', 'a = tru', '1979-05-27 x = 1',
    '[a', '[a]]', '[[a]', '[]', '[a] b = "x"', '[a]\n[a]', '[[a]]\n[a]', 'a = []\n[[a]]', '[a]\n[[a]]', 'a = {}\n[a]', 'a = {}\na.b = "x"', 'a = {}\n[a.b]', 'a = "x"\n[a.b]', 'a = ["x"]\n[a.b]',
  ])('%j is not read', (text) => {
    expect(read(text)).toBe('syntax');
  });

  it.each(['a = "x"\na = "y"', 'a.b = "x"\na.b = "y"', 'a = { b = "x", b = "y" }', '[a]\nb = "x"\n[a.c]\n[d]\n"" = "1"\n\'\' = "2"'])('%j has a key twice', (text) => {
    expect(read(text)).toBe('duplicate-key');
  });

  it.each(['__proto__ = "x"', '[a.constructor]\nb = "x"', 'a = { prototype = "x" }', '"__proto__".a = "x"'])('%j names a prototype (T-A4)', (text) => {
    expect(read(text)).toBe('forbidden-key');
    expect(({} as Record<string, unknown>)['a']).toBeUndefined();
  });

  it('has limits for depth and size (T-B4)', () => {
    expect(read(`a = ${'['.repeat(20)}${']'.repeat(20)}`)).toBe('too-deep');
    expect(read(`a = ${'['.repeat(100_000)}`)).toBe('too-deep');
    expect(read(`${'a.'.repeat(50)}a = "x"`)).toBe('too-deep');
    expect(read(`a = [${'"x",'.repeat(2000)}]`)).toBe('too-many-nodes');
  });
});

it('reads a large file in time that grows with its size only (T-B5)', () => {
  const start = performance.now();
  for (const text of ['a.'.repeat(400_000), `a = "${'\\u0041'.repeat(150_000)}"`, '['.repeat(800_000), `a = [${' #\n'.repeat(250_000)}`]) expect(typeof read(text)).toBe(text.startsWith('a = "') ? 'object' : 'string');
  expect(performance.now() - start).toBeLessThan(5000);
});
