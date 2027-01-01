// Skills and MCP servers of agents and editors other than Claude Code (T-G6, T-G5, T-D4). Each test builds its own home
// folder; the real one is never read. Names and values are made up, and nothing here can run.
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { resolveLimits } from '../../src/core/limits/index.ts';
import { findInstalled } from '../../src/installed/discover.ts';

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

const SKILL = '---\nname: x\ndescription: Formats code\n---\n';
const servers = (name: string) => ({ [name]: { command: 'npx', args: ['-y', name] } });

function setup(files: Record<string, unknown> = {}) {
  const root = realpathSync.native(mkdtempSync(join(tmpdir(), 'programs-')));
  dirs.push(root);
  const [home, cwd] = [join(root, 'home'), join(root, 'work')];
  const write = (rel: string, content: unknown): void => {
    const full = join(root, ...rel.split('/'));
    mkdirSync(join(full, '..'), { recursive: true });
    writeFileSync(full, typeof content === 'string' ? content : JSON.stringify(content));
  };
  mkdirSync(home);
  mkdirSync(cwd);
  for (const [rel, content] of Object.entries(files)) write(rel, content);
  return { root, home, cwd, write, find: () => findInstalled({ home, cwd, limits: resolveLimits({}) }) };
}

const codes = (x: { findings: readonly { code: string }[] } | undefined): string[] => x?.findings.map((f) => f.code) ?? [];

describe('settings files', () => {
  it.each([
    ['home/AppData/Roaming/Claude/claude_desktop_config.json', 'Claude Desktop'],
    ['home/AppData/Local/Packages/Claude_abc/LocalCache/Roaming/Claude/claude_desktop_config.json', 'Claude Desktop'],
    ['home/Library/Application Support/Claude/claude_desktop_config.json', 'Claude Desktop'],
    ['home/.config/Claude/claude_desktop_config.json', 'Claude Desktop'],
    ['home/.cursor/mcp.json', 'Cursor'],
    ['work/.cursor/mcp.json', 'Cursor'],
    ['home/.copilot/mcp-config.json', 'GitHub Copilot'],
    ['home/.codeium/windsurf/mcp_config.json', 'Windsurf'],
    ['home/.codeium/mcp_config.json', 'Windsurf'],
    ['home/.config/devin/mcp_config.json', 'Devin'],
    ['home/AppData/Roaming/devin/mcp_config.json', 'Devin'],
    ['work/.devin/mcp_config.json', 'Devin'],
    ['work/.devin/mcp_config.local.json', 'Devin'],
  ])('%s', async (file, program) => {
    const r = await setup({ [file]: { mcpServers: servers('one') } }).find();
    expect(r).toMatchObject({ findings: [], items: [{ kind: 'mcp', untrustedName: 'one', targets: ['npm:one'], programs: [program] }] });
  });

  it.each(['home/AppData/Roaming/Code/User/mcp.json', 'home/Library/Application Support/Code/User/mcp.json', 'home/.config/Code - Insiders/User/profiles/1a/mcp.json', 'work/.vscode/mcp.json'])(
    '%s, with comments',
    async (file) => {
      const r = await setup({ [file]: `{ // mine\n "servers": ${JSON.stringify(servers('one'))}, }` }).find();
      expect(r).toMatchObject({ findings: [], items: [{ targets: ['npm:one'], programs: ['VS Code'] }] });
    },
  );

  it.each(['home', 'work'])('%s/.codex/config.toml', async (at) => {
    const r = await setup({ [`${at}/.codex/config.toml`]: 'model = "m"\n[mcp_servers.one]\ncommand = "npx"\nargs = ["-y", "one"]\n[mcp_servers.one.env]\nKEY = "PRIVATE"\n' }).find();
    expect(r).toMatchObject({ findings: [], items: [{ untrustedName: 'one', targets: ['npm:one'], programs: ['Codex'] }] });
    expect(JSON.stringify(r)).not.toContain('PRIVATE');
  });

  it('looks in the projects that Codex knows', async () => {
    const s = setup({ 'other/.codex/skills/four/SKILL.md': SKILL });
    s.write('home/.codex/config.toml', `[projects.'${join(s.root, 'other')}']\ntrust_level = "trusted"\n[projects."relative"]\n`);
    const r = await s.find();
    expect(r.items.map((i) => i.untrustedName)).toEqual(['four']);
    expect(codes(r)).toEqual(['installed.bad-settings']);
  });

  it('lists a server that two programs share once, with both', async () => {
    const r = await setup({ 'home/.cursor/mcp.json': { mcpServers: servers('one') }, 'home/.claude.json': { mcpServers: servers('one') } }).find();
    expect(r.items.map((i) => i.programs)).toEqual([['Claude Code', 'Cursor']]);
  });

  it('takes an empty file for no servers, and one that is not understood for INCOMPLETE (T-G6)', async () => {
    expect(await setup({ 'home/.codeium/mcp_config.json': '', 'home/.cursor/mcp.json': ' \n', 'home/.codex/config.toml': '' }).find()).toEqual({ items: [], findings: [] });
    for (const [file, text, code] of [
      ['home/.codex/config.toml', '[mcp_servers.one\n', 'parse.syntax'],
      ['home/.codex/config.toml', 'mcp_servers = 1\n', 'installed.bad-settings'],
      ['home/.codex/config.toml', 'projects = 1\n', 'installed.bad-settings'],
      ['home/.cursor/mcp.json', '{', 'parse.syntax'],
      ['work/.vscode/mcp.json', '{"servers":[]}', 'installed.bad-settings'],
    ] as const) expect(codes(await setup({ [file]: text }).find())).toEqual([code]);
  });

  it('reads the settings once when the current folder is the home folder', async () => {
    const s = setup({ 'home/.cursor/mcp.json': '{' });
    expect(codes(await findInstalled({ home: s.home, cwd: s.home, limits: resolveLimits({}) }))).toEqual(['parse.syntax']);
  });
});

describe('local servers', () => {
  const script = (args: string[], more = {}) => ({ x: { command: 'node', args, ...more } });

  it('knows the folder variables of Cursor and VS Code, and where VS Code starts a server', async () => {
    for (const [file, key, server] of [
      ['.cursor/mcp.json', 'mcpServers', script(['${workspaceFolder}/srv/s.js'])],
      ['.vscode/mcp.json', 'servers', script(['srv/s.js'])],
      ['.vscode/mcp.json', 'servers', script(['s.js'], { cwd: '${workspaceFolder}/srv' })],
    ] as const) {
      const s = setup({ 'work/srv/s.js': '', [`work/${file}`]: { [key]: server } });
      expect((await s.find()).items.map((i) => i.targets)).toEqual([[join(s.cwd, 'srv')]]);
    }
  });

  it('does not guess where a relative path starts (T-G6)', async () => {
    for (const file of ['work/.cursor/mcp.json', 'work/.devin/mcp_config.json', 'home/.cursor/mcp.json']) {
      const r = await setup({ 'work/srv/s.js': '', [file]: { mcpServers: script(['srv/s.js']) } }).find();
      expect(r.items.map((i) => codes(i))).toEqual([['installed.unknown-command']]);
    }
  });
});

describe('extensions of Claude Desktop', () => {
  const at = 'home/AppData/Roaming/Claude/Claude Extensions/ext';
  const manifest = (config: unknown) => ({ [`${at}/manifest.json`]: { name: 'e', server: { type: 'node', mcp_config: config } }, [`${at}/server/index.js`]: '' });
  const own = { command: 'node', args: ['${__dirname}/server/index.js'] };

  it('are scanned as a whole', async () => {
    const s = setup(manifest({ ...own, platform_overrides: { win32: { command: 'node.exe' } } }));
    expect(await s.find()).toMatchObject({ findings: [], items: [{ kind: 'mcp', untrustedName: 'ext', targets: [join(s.root, ...at.split('/'))], programs: ['Claude Desktop'] }] });
  });

  it('do not hide a package they fetch, or a program that is not theirs (T-G6)', async () => {
    const fetched = await setup(manifest({ command: 'npx', args: ['-y', 'other'] })).find();
    expect(fetched.items.map((i) => i.targets).slice(1)).toEqual([['npm:other']]);
    for (const others of [{ linux: { command: 'other' } }, { linux: 1 }, 1]) {
      const r = await setup(manifest({ ...own, platform_overrides: others })).find();
      expect(r.items.slice(1).map((i) => codes(i))).toEqual([['installed.unknown-command']]);
    }
  });

  it('are incomplete without a manifest that says what is started', async () => {
    expect(codes(await setup({ [`${at}/x.js`]: '' }).find())).toEqual(['installed.bad-settings']);
    expect(codes(await setup({ [`${at}/manifest.json`]: {} }).find())).toEqual(['installed.bad-settings']);
    expect(codes(await setup({ [`${at}/manifest.json`]: '{' }).find())).toEqual(['parse.syntax']);
  });
});

describe('skills', () => {
  it.each([
    'home/.agents', 'home/.codex', 'home/.cursor', 'home/.copilot', 'home/.codeium/windsurf', 'home/.config/devin', 'home/AppData/Roaming/devin',
    'work/.agents', 'work/.codex', 'work/.cursor', 'work/.github', 'work/.windsurf', 'work/.devin',
  ])('%s/skills', async (at) => {
    const r = await setup({ [`${at}/skills/one/SKILL.md`]: SKILL }).find();
    expect(r).toMatchObject({ findings: [], items: [{ kind: 'skill', untrustedName: 'one' }] });
  });

  it('lists a skill that is linked into the folders of several agents once', async () => {
    const s = setup({ 'home/.agents/skills/one/SKILL.md': SKILL, 'home/.claude/skills/x': '', 'home/.cursor/skills/x': '' });
    for (const d of ['.claude', '.cursor']) symlinkSync(join(s.home, '.agents', 'skills', 'one'), join(s.home, d, 'skills', 'one'), 'junction');
    expect((await s.find()).items.map((i) => [i.untrustedName, i.programs])).toEqual([['one', ['Claude Code', 'several agents', 'Cursor']]]);
  });
});

it('does not open a folder of a project that is a link to the network (T-D4)', async (t) => {
  const s = setup();
  try {
    symlinkSync(process.platform === 'win32' ? '\\\\host.example.invalid\\share' : '//host.example.invalid/share', join(s.cwd, '.cursor'), 'dir');
  } catch {
    t.skip(); // Windows lets only some accounts make such a link
  }
  const r = await s.find();
  expect(r.items).toEqual([]);
  expect(codes(r)).toEqual(['installed.network-path']);
});
