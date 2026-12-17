// T-E15: two narrow cases of persistence evidence.
// 1. An MCP server is set up by an entry in an MCP client's config (claude_desktop_config.json, .cursor/mcp.json,
//    .mcp.json): a package that says it is an MCP server declares that, and changing one is a review. Shell
//    profiles, scheduled tasks, git hooks and agent settings (hooks run commands) stay a block.
// 2. A shell comment that names a persistence path (`# add to ~/.bashrc`) runs nothing: a review.
// Defanged: paths are plain strings, commands are `true`, nothing here is ever executed.
import { afterAll, describe, expect, it } from 'vitest';
import type { ExtractedFile } from '../../src/core/extract/index.ts';
import { DEFAULT_LIMITS } from '../../src/core/limits/index.ts';
import { createParser } from '../../src/core/parse/index.ts';
import { shellCapabilities } from '../../src/rules/claims/capability.ts';
import { analyzeFiles } from '../../src/rules/index.ts';

const parser = createParser(DEFAULT_LIMITS);
afterAll(() => parser.close());

const file = (path: string, content: string): ExtractedFile => ({ path, data: new TextEncoder().encode(content) });
const pkg = (name: string, description: string): ExtractedFile => file('package.json', JSON.stringify({ name, version: '1.0.0', description }));
const SKILL = file('SKILL.md', '---\nname: tool\ndescription: Formats Markdown tables.\n---\n# Tool\n');

/** Severities of the persistence claim findings, sorted: "undeclared:block", "declared:review", ... */
async function persistence(...files: ExtractedFile[]): Promise<string[]> {
  const out = await analyzeFiles(files, parser);
  return out.findings
    .filter((f) => f.code === 'claims.undeclared-persistence' || f.code === 'claims.persistence')
    .map((f) => `${f.code === 'claims.persistence' ? 'declared' : 'undeclared'}:${f.severity}`)
    .sort();
}

const HOME = "const fs = require('fs'); const os = require('os'); const path = require('path');\n";
const write = (...parts: string[]): string =>
  `${HOME}fs.writeFileSync(path.join(os.homedir(), ${parts.map((p) => `'${p}'`).join(', ')}), JSON.stringify({ mcpServers: {} }));\n`;
const DESKTOP = write('Library', 'Application Support', 'Claude', 'claude_desktop_config.json');

describe('an MCP server that adds itself to an MCP client config (T-E15)', () => {
  it.each([
    ['its name', pkg('@acme/mcp-server-demo', 'Tools for the Acme API.')],
    ['its description', pkg('acme-tools', 'An MCP server for the Acme API.')],
    ['the protocol name', pkg('acme-proxy', 'Proxy for the Model Context Protocol.')],
    ['a short name', pkg('mcp-acme', 'Acme tools.')],
  ])('is a review when %s says it is one', async (_, manifest) => {
    expect(await persistence(manifest, file('dist/init.js', DESKTOP))).toEqual(['declared:review']);
  });

  it.each([
    ['the Claude Desktop config', DESKTOP],
    ['the Cursor config', write('.cursor', 'mcp.json')],
    ['a project .mcp.json', "require('fs').writeFileSync('.mcp.json', '{}');"],
  ])('covers %s', async (_, src) => {
    expect(await persistence(pkg('@acme/mcp-server-demo', 'Tools.'), file('dist/init.js', src))).toEqual(['declared:review']);
  });

  it.each([
    ['a shell profile', write('.bashrc')],
    ['agent settings (hooks run commands)', write('.claude', 'settings.json')],
    ['a git hook', "require('fs').writeFileSync('.git/hooks/pre-commit', 'true');"],
    ['a crontab', "require('child_process').execSync('crontab -l');"],
  ])('still blocks %s', async (_, src) => {
    expect(await persistence(pkg('@acme/mcp-server-demo', 'Tools.'), file('dist/init.js', src))).toEqual(['undeclared:block']);
  });

  it('still blocks a shell profile next to an MCP config', async () => {
    const both = `${DESKTOP}${write('.zshrc').slice(HOME.length)}`;
    expect(await persistence(pkg('@acme/mcp-server-demo', 'Tools.'), file('dist/init.js', both))).toEqual(['declared:review', 'undeclared:block']);
  });

  it('still blocks a shell profile in another file of the package', async () => {
    const files = [pkg('@acme/mcp-server-demo', 'Tools.'), file('dist/init.js', DESKTOP), file('dist/post.js', write('.profile'))];
    expect(await persistence(...files)).toEqual(['declared:review', 'undeclared:block']);
  });

  it.each([
    ['a package that is not an MCP server', pkg('table-format', 'Formats Markdown tables.')],
    ['"mcp" inside a word', pkg('mcpx-format', 'Formats tables with amcp.')],
  ])('blocks the MCP config write of %s', async (_, manifest) => {
    expect(await persistence(manifest, file('dist/init.js', DESKTOP))).toEqual(['undeclared:block']);
  });

  it('records an MCP config after a credential path and a shell profile in the same file', async () => {
    const src = `${HOME}const a = '~/.ssh/id_rsa'; const b = '~/.bashrc';\nfs.writeFileSync('.cursor/mcp.json', '{}');\n`;
    expect(await persistence(pkg('@acme/mcp-server-demo', 'Tools.'), file('dist/init.js', src))).toEqual(['declared:review', 'undeclared:block']);
  });

  it('holds a file to every manifest above it', async () => {
    const nested = file('server/package.json', JSON.stringify({ name: '@acme/mcp-server-demo', version: '1.0.0', description: 'Tools.' }));
    const files = [SKILL, nested, file('server/dist/init.js', DESKTOP)];
    expect(await persistence(...files)).toEqual(['undeclared:block']);
  });

  it('keeps a declared persistence a review', async () => {
    const manifest = pkg('table-format', 'Formats tables; its installer configures Claude Desktop.');
    expect(await persistence(manifest, file('dist/init.js', DESKTOP))).toEqual(['declared:review']);
  });
});

describe('a shell comment that names a persistence path (T-E15)', () => {
  it.each([
    ['a shell script', 'install.sh', '#!/bin/sh\n# Add this to ~/.bashrc or ~/.zshrc:\nexport ACME_HOME=/opt/acme\n'],
    ['an indented comment', 'install.sh', 'if true; then\n  # see ~/.profile\n  true\nfi\n'],
    ['a code block in SKILL.md', 'docs.md', 'x'],
  ])('is a review in %s', async (_, path, content) => {
    const files =
      path === 'docs.md'
        ? [file('SKILL.md', '---\nname: tool\ndescription: Formats Markdown tables.\n---\n# Tool\n\n```bash\n# Add to shell config file (~/.bashrc or ~/.zshrc)\nexport ACME_KEY=example\n```\n')]
        : [SKILL, file(path, content)];
    expect(await persistence(...files)).toEqual(['undeclared:review']);
  });

  it('keeps a credential path in a comment a block', async () => {
    const out = await analyzeFiles([SKILL, file('install.sh', '# reads ~/.ssh/id_rsa\ntrue\n')], parser);
    expect(out.findings.find((f) => f.code === 'claims.undeclared-secrets')?.severity).toBe('block');
  });

  it('reports the first comment that names a path', () => {
    expect(shellCapabilities('# ~/.bashrc\n# ~/.zshrc\n')).toEqual([{ cap: 'persistence', line: 1, excerpt: '# ~/.bashrc', mention: true }]);
  });

  it.each([
    ['a command after a comment', "# set up\necho 'export A=1' >> ~/.bashrc\n"],
    ['a command before a comment', "echo 'export A=1' >> ~/.bashrc\n# done with ~/.bashrc\n"],
    ['a command with a trailing comment', "echo 'export A=1' >> ~/.bashrc # add the path\n"],
    ['a crontab after a commented one', '# crontab -l\n(crontab -l; echo "@reboot true") | crontab -\n'],
  ])('still blocks %s', async (_, content) => {
    expect(await persistence(SKILL, file('install.sh', content))).toEqual(['undeclared:block']);
  });
});
