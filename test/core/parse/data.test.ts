// In-process tests of the safe JSON / YAML readers (the worker runs the same code).
import { describe, expect, it } from 'vitest';
import { parseJsonText } from '../../../src/core/parse/json.ts';
import type { ParseOutcome, SafeData } from '../../../src/core/parse/safe-data.ts';
import { parseYamlStreamText, parseYamlText } from '../../../src/core/parse/yaml.ts';
import { resolveLimits } from '../../../src/core/limits/index.ts';

const limits = resolveLimits({ maxDataDepth: 10, maxDataNodes: 1000 });
const json = (text: string): ParseOutcome => parseJsonText(text, limits);
const yaml = (text: string): ParseOutcome => parseYamlText(text, limits);
const stream = (text: string): ParseOutcome => parseYamlStreamText(text, limits);

function value(outcome: ParseOutcome): SafeData {
  if (!outcome.ok) throw new Error(`expected success, got ${outcome.reason}`);
  return outcome.value;
}

function deepNullPrototypes(data: SafeData): boolean {
  if (data === null || typeof data !== 'object') return true;
  if (Array.isArray(data)) return data.every(deepNullPrototypes);
  return Object.getPrototypeOf(data) === null && Object.values(data).every(deepNullPrototypes);
}

describe('JSON (negative: ordinary files)', () => {
  it('reads a package.json into null-prototype, frozen data', () => {
    const v = value(json('{"name":"demo","version":"1.0.0","scripts":{"test":"vitest"},"files":["dist"],"private":true,"n":1.5,"x":null}'));
    expect(JSON.parse(JSON.stringify(v))).toEqual({
      name: 'demo', version: '1.0.0', scripts: { test: 'vitest' }, files: ['dist'], private: true, n: 1.5, x: null,
    });
    expect(deepNullPrototypes(v)).toBe(true);
    expect(Object.isFrozen(v)).toBe(true);
  });

  it('accepts a leading BOM', () => {
    expect(value(json('\ufeff{"a":1}'))).toEqual(expect.objectContaining({ a: 1 }));
  });

  it('accepts depth exactly at the limit', () => {
    expect(json(`${'['.repeat(10)}${']'.repeat(10)}`).ok).toBe(true);
  });
});

describe('JSON (positive: hostile input)', () => {
  it.each(['__proto__', 'constructor', 'prototype'])('T-A4 rejects the key %s at any depth', (key) => {
    expect(json(`{"${key}":{"polluted":true}}`)).toEqual({ ok: false, reason: 'forbidden-key' });
    expect(json(`{"a":[{"${key}":1}]}`)).toEqual({ ok: false, reason: 'forbidden-key' });
  });

  it('T-A4 rejects an escaped __proto__ key', () => {
    expect(json('{"\\u005f_proto__":{"x":1}}')).toEqual({ ok: false, reason: 'forbidden-key' });
  });

  it('T-B4 rejects nesting past the limit before parsing', () => {
    expect(json(`${'['.repeat(11)}${']'.repeat(11)}`)).toEqual({ ok: false, reason: 'too-deep' });
    expect(json(`${'['.repeat(1_000_000)}`)).toEqual({ ok: false, reason: 'too-deep' });
  });

  it('T-B4 does not count brackets inside strings', () => {
    expect(json(`["${'['.repeat(50)}"]`).ok).toBe(true);
  });

  it('T-B4 rejects too many nodes', () => {
    expect(json(`[${Array.from({ length: 1500 }, () => '1').join(',')}]`)).toEqual({ ok: false, reason: 'too-many-nodes' });
  });

  it('reports syntax errors', () => {
    expect(json('{"a":')).toEqual({ ok: false, reason: 'syntax' });
    expect(json('')).toEqual({ ok: false, reason: 'syntax' });
  });
});

describe('YAML (negative: ordinary SKILL.md frontmatter)', () => {
  it('reads frontmatter into null-prototype, frozen data', () => {
    const v = value(
      yaml('name: pdf-tools\ndescription: "Fill PDF forms"\nallowed-tools: [Read, Bash]\nversion: 2\nbeta: false\nnotes: ~\n'),
    );
    expect(JSON.parse(JSON.stringify(v))).toEqual({
      name: 'pdf-tools', description: 'Fill PDF forms', 'allowed-tools': ['Read', 'Bash'], version: 2, beta: false, notes: null,
    });
    expect(deepNullPrototypes(v)).toBe(true);
  });

  it('accepts anchors and aliases within the node budget', () => {
    expect(JSON.parse(JSON.stringify(value(yaml('a: &x [1, 2]\nb: *x'))))).toEqual({ a: [1, 2], b: [1, 2] });
  });

  it('accepts explicit core tags', () => {
    expect(JSON.parse(JSON.stringify(value(yaml('a: !!str 123\nb: !!int "7"'))))).toEqual({ a: '123', b: 7 });
  });

  it('treats an empty document as null', () => {
    expect(value(yaml(''))).toBeNull();
  });
});

describe('YAML (positive: hostile input)', () => {
  it.each([
    ['python object', 'x: !!python/object/apply:os.system ["echo hi"]'],
    ['js function', 'x: !!js/function "function () {}"'],
    ['local tag', 'x: !custom value'],
    ['binary', 'x: !!binary aGk='],
  ])('T-A4 rejects the %s tag', (_label, text) => {
    expect(yaml(text)).toEqual({ ok: false, reason: 'unsupported-tag' });
  });

  it.each(['__proto__', 'constructor', 'prototype'])('T-A4 rejects the key %s', (key) => {
    expect(yaml(`a:\n  ${key}:\n    polluted: true`)).toEqual({ ok: false, reason: 'forbidden-key' });
  });

  it('T-A4 rejects duplicate keys (parsers disagree on which wins)', () => {
    expect(yaml('name: a\nname: b')).toEqual({ ok: false, reason: 'duplicate-key' });
  });

  it('T-A4 rejects keys that collide after conversion to strings', () => {
    expect(yaml('1: a\n"1": b')).toEqual({ ok: false, reason: 'duplicate-key' });
  });

  it('rejects complex (non-scalar) keys', () => {
    expect(yaml('? [a, b]\n: value')).toEqual({ ok: false, reason: 'unsupported-key' });
  });

  it('rejects multiple documents', () => {
    expect(yaml('a: 1\n---\nb: 2')).toEqual({ ok: false, reason: 'syntax' });
  });

  it('T-B4 stops a billion-laughs alias bomb', () => {
    const bomb = [
      'a: &a ["x","x","x","x","x","x","x","x","x","x"]',
      'b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]',
      'c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]',
      'd: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c,*c]',
      'e: [*d,*d,*d,*d,*d,*d,*d,*d,*d,*d]',
    ].join('\n');
    expect(yaml(bomb)).toEqual({ ok: false, reason: 'too-many-nodes' });
  });

  it('T-B4 rejects nesting past the limit', () => {
    expect(yaml(`${'['.repeat(11)}${']'.repeat(11)}`)).toEqual({ ok: false, reason: 'too-deep' });
    expect(yaml(`${'- '.repeat(11)}x`)).toEqual({ ok: false, reason: 'too-deep' });
  });

  it('reports syntax errors', () => {
    expect(yaml('a: [1, 2')).toEqual({ ok: false, reason: 'syntax' });
  });

  it('is strict about what the spec forbids: long implicit keys, multi-line flow keys', () => {
    expect(yaml(`${'k'.repeat(1100)}: v`)).toEqual({ ok: false, reason: 'syntax' });
    expect(yaml('[a\n b: c]\n')).toEqual({ ok: false, reason: 'syntax' });
    expect(stream(`a: 1\n---\n${'k'.repeat(1100)}: v`)).toEqual({ ok: false, reason: 'syntax' });
  });

  it('reads YAML 1.2 core types only: yes, on and 0o12 as YAML 1.2 reads them', () => {
    expect(value(yaml('a: yes\nb: 012\nc: 0o12\nd: on\n'))).toEqual({ a: 'yes', b: 12, c: 10, d: 'on' });
    expect(value(stream('a: yes\nc: 0o12\n'))).toEqual([{ a: 'yes', c: 10 }]);
  });

  it('keeps a merge key (<<) as a plain key instead of merging', () => {
    const text = 'a: &x {k: 1}\nb:\n  <<: *x\n  j: 2\n';
    expect(value(yaml(text))).toEqual({ a: { k: 1 }, b: { '<<': { k: 1 }, j: 2 } });
    expect(value(stream(text))).toEqual([{ a: { k: 1 }, b: { '<<': { k: 1 }, j: 2 } }]);
  });
});

describe('YAML streams (negative: multi-document files such as Kubernetes manifests)', () => {
  it('reads every document, in order', () => {
    const v = value(stream('kind: Service\n---\nkind: Deployment\nspec: [1, 2]\n...\n---\n- x\n'));
    expect(v).toEqual([{ kind: 'Service' }, { kind: 'Deployment', spec: [1, 2] }, ['x']]);
    expect(Object.isFrozen(v)).toBe(true);
    expect(deepNullPrototypes(v)).toBe(true);
  });

  it('reads one document as a list of one, and an empty file as an empty list', () => {
    expect(value(stream('a: 1\n'))).toEqual([{ a: 1 }]);
    expect(value(stream('---\na: 1\n'))).toEqual([{ a: 1 }]);
    expect(value(stream(''))).toEqual([]);
    expect(value(stream('# only a comment\n'))).toEqual([]);
    expect(value(stream('%YAML 1.2\n'))).toEqual([]);
    expect(Object.isFrozen(value(stream('')))).toBe(true);
  });

  it('allows the same key in different documents', () => {
    expect(value(stream('name: a\n---\nname: b\n'))).toEqual([{ name: 'a' }, { name: 'b' }]);
  });
});

describe('YAML streams (positive: hostile input)', () => {
  it.each([
    ['a tag in a later document', 'a: 1\n---\nx: !!python/object/apply:os.system ["echo"]\n', 'unsupported-tag'],
    ['a forbidden key in a later document', 'a: 1\n---\n__proto__: {x: 1}\n', 'forbidden-key'],
    ['a duplicate key in a later document', 'a: 1\n---\nb: 1\nb: 2\n', 'duplicate-key'],
    ['a syntax error in a later document', 'a: 1\n---\nb: [1, 2\n', 'syntax'],
    ['an alias to an anchor of another document', 'a: &x 1\n---\nb: *x\n', 'syntax'],
    ['a complex key in a later document', 'a: 1\n---\n? [a, b]\n: v\n', 'unsupported-key'],
    ['a broken directive without a document', '%TAG !x!\n', 'syntax'],
    ['an unknown directive without a document', '%FOO\n', 'syntax'],
    ['an unknown directive before a document', '%FOO bar\n---\na: 1\n', 'syntax'],
  ])('rejects %s', (_label, text, reason) => {
    expect(stream(text)).toEqual({ ok: false, reason });
  });

  it('T-B4 counts nodes across all documents', () => {
    const doc = `[${Array.from({ length: 300 }, () => '1').join(',')}]`;
    expect(stream([doc, doc, doc].join('\n---\n'))).toEqual({ ok: true, value: expect.any(Array) });
    expect(stream([doc, doc, doc, doc].join('\n---\n'))).toEqual({ ok: false, reason: 'too-many-nodes' });
    expect(stream('---\n'.repeat(1001))).toEqual({ ok: false, reason: 'too-many-nodes' });
  });

  it('T-B4 checks depth in every document', () => {
    expect(stream(`a: 1\n---\n${'['.repeat(11)}${']'.repeat(11)}`)).toEqual({ ok: false, reason: 'too-deep' });
  });

  it('T-B4 stops an alias bomb in a later document', () => {
    const bomb = ['a: &a [x,x,x,x,x,x,x,x,x,x]', 'b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]', 'c: [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]'].join('\n');
    expect(stream(`a: 1\n---\n${bomb}`)).toEqual({ ok: false, reason: 'too-many-nodes' });
  });
});
