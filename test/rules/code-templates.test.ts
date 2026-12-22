// T-G6: code templates that a skill gives the agent to fill in (`interface {{StoreName}}State`) do not parse as they
// are, which made the whole skill INCOMPLETE. Read again with each placeholder filled by a name of the same length;
// the filled code must parse in full, or the parse error stands. Defanged: nothing here is run.
import { afterAll, describe, expect, it } from 'vitest';
import type { ExtractedFile } from '../../src/core/extract/index.ts';
import { DEFAULT_LIMITS } from '../../src/core/limits/index.ts';
import { createParser } from '../../src/core/parse/index.ts';
import { analyzeFiles } from '../../src/rules/index.ts';
import { fillTemplates } from '../../src/rules/text/markup.ts';

const parser = createParser(DEFAULT_LIMITS);
afterAll(() => parser.close());
const file = (path: string, content: string): ExtractedFile => ({ path, data: new TextEncoder().encode(content) });
const codes = async (path: string, content: string): Promise<string[]> =>
  [...new Set((await analyzeFiles([file(path, content)], parser)).findings.map((f) => f.code))].sort();

describe('fillTemplates', () => {
  it('fills each placeholder with its own name of the same length and blanks statement tags', () => {
    expect(fillTemplates('interface {{StoreName}}State {}')).toBe('interface _0___________State {}');
    expect(fillTemplates('x = <%= v %>; y = @@NAME@@; z = <%= v %>;')).toBe('x = _0______; y = _1______; z = _0______;');
    expect(fillTemplates('{{NodeData}} {{NodeName}} {{ NodeData }}')).toBe('_0__________ _1__________ _2____________');
    expect(fillTemplates('{% if a %}\nb = 1\n{% endif %}')).toBe('          \nb = 1\n           ');
    expect(fillTemplates('no templates here')).toBe('no templates here');
    expect(fillTemplates("<div style={{ width: w ?? 280 }} />")).toBe("<div style={{ width: w ?? 280 }} />");
  });
});

describe('code templates (T-G6)', () => {
  it.each([
    ['s/assets/template.ts', "import { create } from 'zustand';\n/** {{StoreName}}State */\nexport interface {{StoreName}}State {\n  items: unknown[];\n}\nexport const use{{StoreName}} = create<{{StoreName}}State>(() => ({ items: [] }));\n"],
    ['s/assets/template.tsx', "import { memo } from 'react';\nimport { {{NodeData}} } from '@/types';\nexport const {{NodeName}} = memo(({ data }: { data: {{NodeData}} }) => <div>{data.label}</div>);\n"],
    ['s/assets/template.py', '"""\n{{ResourceName}} Router\n"""\nfrom fastapi import APIRouter\n\nrouter = APIRouter(prefix="/{{resource_name}}s")\n\nclass {{ResourceName}}Router:\n    def get_{{resource_name}}(self, item_id: str):\n        return item_id\n'],
    // Two placeholders of the same length must not declare the same name.
    ['s/assets/types.template.ts', "/** {{NodeData}} for {{NodeName}} */\nexport interface {{NodeData}} extends Record<string, unknown> { title: string }\nexport type {{NodeName}} = Node<{{NodeData}}, '{{nodeType}}'>;\n"],
    // A JSX style object next to placeholders stays as it is.
    ['s/assets/node.template.tsx', "import { {{NodeData}} } from '@/types';\nexport const {{NodeName}} = memo(function {{NodeName}}({ data }: { data: {{NodeData}} }) {\n  return <div style={{ width: 280, height: 'auto' }}>{data.title}</div>;\n});\n"],
    ['s/assets/template.js', "{% if esm %}\nexport default function {{name}}() { return 1; }\n{% endif %}\n"],
  ])('reads %s without a parse error', async (path, content) => {
    expect(await codes(path, content)).toEqual([]);
  });

  it('still finds dangerous code in a template', async () => {
    expect(await codes('s/assets/template.ts', 'export const {{name}} = (x: string) => eval(atob(x));\n')).toContain('js.eval-dynamic');
    expect(await codes('s/assets/template.py', 'import base64\ndef {{name}}(x):\n    exec(base64.b64decode(x))\n')).toContain('py.eval-dynamic');
  });

  it.each([
    ['a template that does not parse when filled either', 's/assets/template.ts', 'const {{a}} = 1 +;\n', 'js.parse-error'],
    ['a Python template that does not parse when filled either', 's/assets/template.py', 'def {{a}}(:\n    pass\n', 'py.parse-error'],
    ['broken code without templates', 's/a.ts', 'const a = 1 +;\n', 'js.parse-error'],
  ])('keeps the parse error for %s', async (_name, path, content, issue) => {
    expect(await codes(path, content)).toContain(issue);
  });

  it('leaves code that parses alone, braces in JSX included', async () => {
    expect(await codes('s/a.tsx', "export const A = () => <div style={{ color: 'red' }} />;\n")).toEqual([]);
  });
});
