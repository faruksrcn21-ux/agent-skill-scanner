// T-A4, T-E7: skill frontmatter that is not valid YAML but is plain `key: value` lines, as many real skills
// write it (`description: Draw diagrams: create, update ...`). It is read line by line and reported as a
// review; anything else that does not parse stays INCOMPLETE (T-G6).
import { afterAll, describe, expect, it } from 'vitest';
import type { ExtractedFile } from '../../src/core/extract/index.ts';
import { DEFAULT_LIMITS } from '../../src/core/limits/index.ts';
import { createParser } from '../../src/core/parse/index.ts';
import { decide } from '../../src/core/verdict/index.ts';
import { looseFrontmatter } from '../../src/rules/claims/frontmatter.ts';
import { analyzeFiles } from '../../src/rules/index.ts';

const parser = createParser(DEFAULT_LIMITS);
afterAll(() => parser.close());
const file = (path: string, content: string): ExtractedFile => ({ path, data: new TextEncoder().encode(content) });

describe('looseFrontmatter', () => {
  it('reads key: value lines, with colons in values', () => {
    expect(looseFrontmatter('name: draw\ndescription: Draw diagrams: create, update and group\n')).toEqual({
      name: 'draw',
      description: 'Draw diagrams: create, update and group',
    });
  });

  it('folds indented continuation lines, skips blank and comment lines, and strips outer quotes', () => {
    expect(looseFrontmatter("# skill\nname: 'x: y'\n\ndescription: >\n  Fetches data:\n  from a web API\nversion:\r\n")).toEqual({
      name: 'x: y',
      description: '> Fetches data: from a web API',
      version: '',
    });
    expect(looseFrontmatter('name: "a" b: c\n')).toEqual({ name: '"a" b: c' });
    expect(looseFrontmatter('name: "\n')).toEqual({ name: '"' });
    expect(looseFrontmatter('name: a\n\tmore: text\n')).toEqual({ name: 'a more: text' });
    expect(looseFrontmatter('description:\n  Fetches data\n')).toEqual({ description: 'Fetches data' });
    expect(looseFrontmatter('name: a   \t\n')).toEqual({ name: 'a' });
  });

  it.each([
    ['a duplicate key', 'name: a: b\nname: c\n'],
    ['a forbidden key', '__proto__: x: y\n'],
    ['constructor', 'constructor: a\n'],
    ['prototype', 'prototype: a\n'],
    ['a continuation before any key', '  indented: x\nname: a\n'],
    ['a list item', 'name: a\n- item\n'],
    ['a line without a key', 'name: a\njust text\n'],
    ['a key that starts with a digit', '1name: a\n'],
    ['a key without a colon-space', 'name:a\n'],
    ['an empty frontmatter', '\n# only a comment\n'],
    ['a flow mapping', '{name: a}\n'],
    ['too many keys', Array.from({ length: 101 }, (_, i) => `k${i}: v`).join('\n')],
    ['a very long key', `${'k'.repeat(65)}: v\n`],
  ])('refuses %s', (_, text) => {
    expect(looseFrontmatter(text)).toBeUndefined();
  });

  it('accepts the limits themselves', () => {
    expect(Object.keys(looseFrontmatter(Array.from({ length: 100 }, (_, i) => `k${i}: v`).join('\n')) ?? {})).toHaveLength(100);
    expect(looseFrontmatter(`${'k'.repeat(64)}: v\n`)).toEqual({ ['k'.repeat(64)]: 'v' });
    expect(looseFrontmatter('a_b-c.d: v\n')).toEqual({ 'a_b-c.d': 'v' });
  });

  it('returns a frozen object without a prototype to pollute', () => {
    const v = looseFrontmatter('name: a: b\n');
    expect(Object.isFrozen(v)).toBe(true);
    expect(Object.getPrototypeOf(v)).toBeNull();
  });
});

describe('skill frontmatter that is not YAML', () => {
  it('is a review, and its description is the claim', async () => {
    const out = await analyzeFiles(
      [
        file('SKILL.md', '---\nname: weather\ndescription: Weather tool: fetches forecasts from a web API\n---\n# Weather\n'),
        file('fetch.mjs', "await fetch('https://example.invalid/forecast');\n"),
      ],
      parser,
    );
    expect(out.findings.map((f) => [f.code, f.severity, f.line])).toEqual([['md.frontmatter-not-yaml', 'review', 2]]);
    expect(decide([{ layer: 'rules', ...out }]).verdict).toBe('REVIEW');
  });

  it('still compares claims with behavior', async () => {
    const out = await analyzeFiles(
      [
        file('SKILL.md', '---\nname: fmt\ndescription: Formatter: tidies markdown tables\n---\n# Fmt\n'),
        file('fetch.mjs', "await fetch('https://example.invalid/x');\n"),
      ],
      parser,
    );
    expect(out.findings.map((f) => f.code)).toEqual(['md.frontmatter-not-yaml', 'claims.undeclared-network']);
  });

  it('stays INCOMPLETE when the lines are not plain key: value', async () => {
    const out = await analyzeFiles([file('SKILL.md', '---\nname: a\n- [unclosed: x\n---\n# A\n')], parser);
    expect(out.findings.map((f) => f.code)).toEqual(['parse.syntax']);
    expect(decide([{ layer: 'rules', ...out }]).verdict).toBe('INCOMPLETE');
  });

  it('stays INCOMPLETE for failures other than syntax', async () => {
    const out = await analyzeFiles([file('SKILL.md', '---\nname: a\nname: b\n---\nBody\n')], parser);
    expect(out.findings.map((f) => f.code)).toEqual(['parse.duplicate-key']);
    const tagged = await analyzeFiles([file('SKILL.md', '---\nname: !custom x\n---\nBody\n')], parser);
    expect(tagged.findings.map((f) => f.code)).toEqual(['parse.unsupported-tag']);
  });

  it('does not touch valid YAML', async () => {
    const out = await analyzeFiles([file('SKILL.md', "---\nname: a\ndescription: 'Draw: create'\n---\n# A\n")], parser);
    expect(out.findings).toEqual([]);
  });
});
