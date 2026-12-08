// In-process tests of the safe JSON / YAML readers (the worker runs the same code).
import { describe, expect, it } from 'vitest';
import { parseJsonText } from '../../../src/core/parse/json.ts';
import type { ParseOutcome, SafeData } from '../../../src/core/parse/safe-data.ts';
import { parseYamlText } from '../../../src/core/parse/yaml.ts';
import { resolveLimits } from '../../../src/core/limits/index.ts';

const limits = resolveLimits({ maxDataDepth: 10, maxDataNodes: 1000 });
const json = (text: string): ParseOutcome => parseJsonText(text, limits);
const yaml = (text: string): ParseOutcome => parseYamlText(text, limits);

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
});
