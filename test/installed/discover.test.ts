// Finding what is installed (T-G6): skills, plugins and MCP servers of Claude Code. Each test builds its own home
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

/** A folder with a home and a project in it. */
function setup(files: Record<string, unknown> = {}) {
  const root = realpathSync.native(mkdtempSync(join(tmpdir(), 'installed-')));
  dirs.push(root);
  const home = join(root, 'home');
  const cwd = join(root, 'work');
  const write = (rel: string, content: unknown): void => {
    const full = join(root, ...rel.split('/'));
    mkdirSync(join(full, '..'), { recursive: true });
    writeFileSync(full, typeof content === 'string' ? content : JSON.stringify(content));
  };
  mkdirSync(home);
  mkdirSync(cwd);
  for (const [rel, content] of Object.entries(files)) write(rel, content);
  const find = (limits = {}) => findInstalled({ home, cwd, limits: resolveLimits(limits) });
  return { root, home, cwd, write, find };
}

const codes = (x: { findings: readonly { code: string }[] }): string[] => x.findings.map((f) => f.code);

describe('skills', () => {
  it('finds those of the user, of the project and synced ones, each once', async () => {
    const s = setup({
      'home/.claude/skills/one/SKILL.md': SKILL,
      'home/.claude/skills/one/inner/SKILL.md': SKILL,
      'home/.claude/skills/synced/account/two/SKILL.md': SKILL,
      'work/.claude/skills/three/SKILL.md': SKILL,
    });
    const r = await s.find();
    expect(r.findings).toEqual([]);
    expect(r.items.map((i) => [i.kind, i.untrustedName, i.targets])).toEqual([
      ['skill', 'one', [join(s.home, '.claude', 'skills', 'one')]],
      ['skill', 'two', [join(s.home, '.claude', 'skills', 'synced', 'account', 'two')]],
      ['skill', 'three', [join(s.cwd, '.claude', 'skills', 'three')]],
    ]);
  });

  it('leaves out deleted skills and folders without a skill (negative)', async () => {
    const s = setup({ 'home/.claude/skills/.trash/1/old/SKILL.md': SKILL, 'home/.claude/skills/notes/readme.md': 'x' });
    expect(await s.find()).toEqual({ items: [], findings: [] });
  });

  it('finds a skill that is a link to a folder elsewhere', async () => {
    const s = setup({ 'elsewhere/SKILL.md': SKILL, 'home/.claude/skills/readme.md': 'x' });
    symlinkSync(join(s.root, 'elsewhere'), join(s.home, '.claude', 'skills', 'linked'), 'junction');
    expect((await s.find()).items.map((i) => i.untrustedName)).toEqual(['linked']);
  });

  it('looks in the other projects that Claude Code knows', async () => {
    const s = setup({ 'other/.claude/skills/four/SKILL.md': SKILL });
    s.write('home/.claude.json', { projects: { [join(s.root, 'other')]: {}, [join(s.root, 'gone')]: {}, [s.home]: {} } });
    expect((await s.find()).items.map((i) => i.untrustedName)).toEqual(['four']);
  });

  it('says so when there are more folders than the limit', async () => {
    const s = setup({ 'home/.claude/skills/a/SKILL.md': SKILL, 'home/.claude/skills/b/SKILL.md': SKILL, 'home/.claude/skills/c/SKILL.md': SKILL });
    const r = await s.find({ maxFileCount: 2 });
    expect(codes(r)).toEqual(['installed.too-many']);
  });
});

describe('MCP servers', () => {
  it('reads the settings of the user, of each project and the shared file of a project', async () => {
    const s = setup({ 'work/.mcp.json': { mcpServers: { shared: { command: 'npx', args: ['-y', 'shared-server'] } } } });
    s.write('home/.claude.json', {
      mcpServers: { user: { command: 'uvx', args: ['user-server'] } },
      projects: { [s.cwd]: { mcpServers: { local: { command: 'npx', args: ['-y', 'local-server@1.0.0'] } } } },
    });
    const r = await s.find();
    expect(r.findings).toEqual([]);
    expect(r.items.map((i) => [i.kind, i.untrustedName, i.targets])).toEqual([
      ['mcp', 'user', ['pypi:user-server']],
      ['mcp', 'local', ['npm:local-server@1.0.0']],
      ['mcp', 'shared', ['npm:shared-server']],
    ]);
  });

  it('never passes on a value of the settings (T-G5)', async () => {
    const s = setup({
      'home/.claude.json': {
        mcpServers: {
          a: { command: 'npx', args: ['-y', 'server', '--token', 'PRIVATE-1'], env: { KEY: 'PRIVATE-2' } },
          b: { url: 'https://example.invalid/PRIVATE-3', headers: { Authorization: 'PRIVATE-4' } },
          c: { command: 'PRIVATE-5', args: ['PRIVATE-6'] },
        },
      },
    });
    const r = await s.find();
    expect(r.items).toHaveLength(3);
    expect(JSON.stringify(r)).not.toContain('PRIVATE');
  });

  it.each([
    ['installed.remote-server', { url: 'https://example.invalid' }],
    ['installed.unknown-command', { command: 'docker', args: ['run', 'x'] }],
    ['installed.changed-source', { command: 'npx', args: ['-y', 'x'], env: { npm_config_registry: 'x' } }],
  ])('reports %s', async (code, server) => {
    const r = await setup({ 'work/.mcp.json': { mcpServers: { x: server } } }).find();
    expect(r.items.map((i) => [i.targets, codes(i)])).toEqual([[[], [code]]]);
    expect(r.items[0]?.findings[0]?.severity).toBe('incomplete');
  });

  it('lists a server that several projects share once', async () => {
    const server = { mcpServers: { x: { command: 'npx', args: ['-y', 'x'] } } };
    const s = setup({ 'work/.mcp.json': server, 'other/.mcp.json': server });
    s.write('home/.claude.json', { projects: { [join(s.root, 'other')]: {} } });
    expect((await s.find()).items).toHaveLength(1);
  });

  it.each([
    ['not JSON', '{', 'parse.syntax'],
    ['a prototype key', '{"__proto__":{}}', 'parse.forbidden-key'],
    ['a list', '[]', 'installed.bad-settings'],
    ['servers of the wrong type', '{"mcpServers":[]}', 'installed.bad-settings'],
  ])('is incomplete when the settings are %s', async (_name, text, code) => {
    const r = await setup({ 'work/.mcp.json': text }).find();
    expect(codes(r)).toEqual([code]);
    expect(r.findings[0]?.severity).toBe('incomplete');
  });

  it('is incomplete when a settings file is over the size limit or is a folder', async () => {
    expect(codes(await setup({ 'work/.mcp.json': { a: 'x'.repeat(200) } }).find({ maxFileBytes: 100 }))).toEqual(['installed.bad-settings']);
    expect(codes(await setup({ 'work/.mcp.json/x': 'x' }).find())).toEqual(['installed.bad-settings']);
  });
});

describe('local servers', () => {
  const node = (path: string) => ({ mcpServers: { x: { command: 'node', args: [path] } } });

  it('scans the whole package of the script', async () => {
    const s = setup({ 'srv/package.json': '{}', 'srv/build/index.js': '' });
    s.write('work/.mcp.json', node(join(s.root, 'srv', 'build', 'index.js')));
    expect((await s.find()).items[0]?.targets).toEqual([join(s.root, 'srv')]);
  });

  it('scans the folder of the script when no package file is near', async () => {
    const s = setup({ 'srv/index.js': '' });
    s.write('work/.mcp.json', node('../srv/index.js'));
    expect((await s.find()).items[0]?.targets).toEqual([join(s.root, 'srv')]);
  });

  it('reports a script that does not exist', async () => {
    const s = setup({ 'srv/package.json': '{}' });
    s.write('work/.mcp.json', node(join(s.root, 'srv', 'gone.js')));
    expect((await s.find()).items.map((i) => [i.targets, codes(i)])).toEqual([[[], ['installed.missing']]]);
  });

  it.each(['home/index.js', 'home/Desktop/index.js'])('does not scan the whole home or a folder like the desktop: %s', async (rel) => {
    const s = setup({ [rel]: '', 'home/package.json': '{}' });
    s.write('work/.mcp.json', node(join(s.root, ...rel.split('/'))));
    const [item] = (await s.find()).items;
    expect(item?.targets).toEqual([]);
    expect(codes(item as never)).toEqual(['installed.no-folder']);
  });
});

describe('plugins', () => {
  const plugin = (at: string) => ({
    [`${at}/.claude-plugin/plugin.json`]: { name: 'p' },
    [`${at}/skills/a/SKILL.md`]: SKILL,
    [`${at}/.mcp.json`]: { inside: { command: 'node', args: ['${CLAUDE_PLUGIN_ROOT}/s.js'] }, outside: { command: 'npx', args: ['-y', 'outside'] } },
  });

  it('finds installed and synced plugins, and the packages their servers fetch', async () => {
    const s = setup({ ...plugin('home/.claude/plugins/cache/m/one/1.0.0'), ...plugin('home/.claude/plugins/synced/account/two') });
    const one = join(s.home, '.claude', 'plugins', 'cache', 'm', 'one', '1.0.0');
    s.write('home/.claude/plugins/installed_plugins.json', { version: 2, plugins: { 'one@m': [{ scope: 'user', installPath: one }] } });
    const r = await s.find();
    expect(r.findings).toEqual([]);
    expect(r.items.map((i) => [i.kind, i.untrustedName, i.targets])).toEqual([
      ['plugin', 'one@m', [one]],
      ['mcp', 'outside', ['npm:outside']],
      ['plugin', 'two', [join(s.home, '.claude', 'plugins', 'synced', 'account', 'two')]],
    ]);
  });

  it('reads servers named in the plugin file, directly or as a path', async () => {
    const s = setup({
      'home/.claude/plugins/synced/a/p/.claude-plugin/plugin.json': { mcpServers: { direct: { command: 'npx', args: ['direct'] } } },
      'home/.claude/plugins/synced/a/q/.claude-plugin/plugin.json': { mcpServers: './servers.json' },
      'home/.claude/plugins/synced/a/q/servers.json': { mcpServers: { named: { command: 'npx', args: ['named'] } } },
      'home/.claude/plugins/synced/a/r/.claude-plugin/plugin.json': { mcpServers: '../../../x.json' },
    });
    const r = await s.find();
    expect(r.items.filter((i) => i.kind === 'mcp').map((i) => i.targets)).toEqual([['npm:direct'], ['npm:named']]);
    expect(codes(r)).toEqual(['installed.bad-settings']);
  });

  it('is incomplete when the list of plugins is not understood', async () => {
    for (const plugins of [[], { p: 'x' }, { p: [{}] }, { p: [{ installPath: 'relative' }] }]) {
      const s = setup({ 'home/.claude/plugins/installed_plugins.json': { plugins } });
      expect(codes(await s.find())).toEqual(['installed.bad-settings']);
    }
  });
});

it.runIf(process.platform === 'win32')('never opens a network path named in the settings (T-D4)', async () => {
  const share = '\\\\host.example.invalid\\share';
  const s = setup({ 'work/.mcp.json': { mcpServers: { x: { command: 'node', args: [`${share}\\s.js`] }, y: { command: 'uv', args: ['--directory', share, 'run', 's'] } } } });
  s.write('home/.claude.json', { projects: { [share]: {}, '//host.example.invalid/share': {} } });
  s.write('home/.claude/plugins/installed_plugins.json', { plugins: { p: [{ installPath: share }] } });
  const r = await s.find();
  expect(r.items.map((i) => codes(i))).toEqual([['installed.unknown-command'], ['installed.unknown-command']]);
  expect(codes(r)).toEqual(['installed.bad-settings', 'installed.network-path']); // once for each settings file
});

it('does not follow a link to a network path (T-D4)', async (t) => {
  const s = setup({ 'home/.claude/skills/one/SKILL.md': SKILL });
  try {
    symlinkSync(process.platform === 'win32' ? '\\\\host.example.invalid\\share' : '//host.example.invalid/share', join(s.home, '.claude', 'skills', 'far'), 'dir');
  } catch {
    t.skip(); // Windows lets only some accounts make such a link
  }
  const r = await s.find();
  expect(r.items.map((i) => i.untrustedName)).toEqual(['one']);
  expect(codes(r)).toEqual(['installed.network-path']);
});
