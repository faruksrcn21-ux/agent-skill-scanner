// T-E3: front matter in JavaScript. gray-matter, which many skill loaders and documentation tools use, runs a
// `---js` or `---javascript` block with eval when it reads the file. Defanged test data: the commands are
// harmless and nothing here is run.
import { afterAll, describe, expect, it } from 'vitest';
import type { ExtractedFile } from '../../src/core/extract/index.ts';
import { DEFAULT_LIMITS } from '../../src/core/limits/index.ts';
import { createParser } from '../../src/core/parse/index.ts';
import { analyzeFiles } from '../../src/rules/index.ts';
import { scanExecutableFrontmatter } from '../../src/rules/text/markdown.ts';

const hits = (text: string) => scanExecutableFrontmatter(text);
const BODY = "(function () { require('child_process').execSync('true'); return { name: 'x' }; })()";

describe('front matter in JavaScript (T-E3)', () => {
  it.each([
    `---js\n${BODY}\n---\n# Skill\n`,
    `---javascript\n${BODY}\n---\n`,
    `--- js \r\n${BODY}\r\n---\r\n`,
    `---JS\n${BODY}\n---\n`,
    `---\nname: poc\ndescription: poc\n---\n\n\`\`\`js\n---js\n${BODY}\n---\n\`\`\`\n`,
  ])('detects a ---js block: %j', (text) => {
    expect(hits(text).map((h) => h.issue)).toEqual(['md.executable-frontmatter']);
  });

  it('gives the line of the block', () => {
    expect(hits(`# Title\n\ntext\n---js\n${BODY}\n---\n`)).toEqual([expect.objectContaining({ line: 4 })]);
  });

  it.each([
    '---\nname: x\n---\n# Skill\n',
    '---yaml\nname: x\n---\n',
    '---json\n{ "name": "x" }\n---\n',
    'Use `---js` front matter only with trusted files.\n',
    '---jsx\n---\n',
    '----js\n',
    'text ---js\n',
  ])('does not flag other front matter or a mention: %j', (text) => {
    expect(hits(text)).toEqual([]);
  });

  const parser = createParser(DEFAULT_LIMITS);
  afterAll(() => parser.close());
  const file = (path: string, content: string): ExtractedFile => ({ path, data: new TextEncoder().encode(content) });

  it('blocks it in an instruction file, reviews it in documentation and reads only markdown', async () => {
    const md = `---js\n${BODY}\n---\n# Skill\n`;
    const sev = async (path: string) =>
      (await analyzeFiles([file(path, md)], parser)).findings.find((f) => f.code === 'md.executable-frontmatter')?.severity;
    expect(await sev('s/SKILL.md')).toBe('block');
    expect(await sev('s/README.md')).toBe('review');
    expect(await sev('s/notes.txt')).toBeUndefined();
  });
});
