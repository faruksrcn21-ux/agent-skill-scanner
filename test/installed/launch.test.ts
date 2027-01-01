// How an MCP client starts a server, and which package or folder that is (T-G6): what cannot be traced for certain
// is never guessed, since scanning the wrong package would report on code that does not run.
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { type LaunchContext, traceLaunch } from '../../src/installed/launch.ts';

const ROOT = join(tmpdir(), 'servers'); // absolute on every platform; never read by these tests
const trace = (server: unknown, context: LaunchContext = {}) => traceLaunch(server as never, context);
const npx = (...args: string[]) => trace({ command: 'npx', args });

describe('npm packages', () => {
  it.each([
    [['-y', '@scope/server'], ['npm:@scope/server']],
    [['server'], ['npm:server']],
    [['--yes', 'server@1.2.3', '--root', '/data'], ['npm:server@1.2.3']],
    [['-y', 'server@latest'], ['npm:server@latest']],
    [['-y', '-p', 'server', 'server-cli'], ['npm:server']],
    [['-y', '--package=server@1.0.0', '--', 'server-cli'], ['npm:server@1.0.0']],
    [['-y', '--package', 'one', '--package', 'two', 'cli'], ['npm:one', 'npm:two']],
  ])('npx %j', (args, targets) => {
    expect(npx(...args)).toEqual({ targets });
  });

  it.each([
    ['npx.cmd', ['-y', 'server']],
    ['cmd', ['/c', 'npx', '-y', 'server']],
    ['cmd.exe', ['/C', 'npx.cmd', '-y', 'server']],
    ['bunx', ['server']],
    ['bun', ['x', 'server']],
    ['npm', ['exec', '--', 'server']],
    ['pnpm', ['dlx', 'server']],
    ['yarn', ['dlx', 'server']],
  ])('%s %j', (command, args) => {
    expect(trace({ command, args })).toEqual({ targets: ['npm:server'] });
  });

  it.each([
    ['a git address', ['-y', 'github:someone/server']],
    ['a repository', ['-y', 'someone/server']],
    ['a URL', ['-y', 'https://example.invalid/server.tgz']],
    ['a range', ['-y', 'server@^1.0.0']],
    ['another registry', ['--registry', 'https://example.invalid', 'server']],
    ['an unknown flag', ['--prefix=/x', 'server']],
    ['a shell command', ['-c', 'server']],
    ['no package', ['-y']],
    ['a variable', ['-y', '${SERVER}']],
  ])('does not guess: %s', (_name, args) => {
    expect(npx(...args)).toEqual({ issue: 'unknown-command' });
  });

  it('does not take a second command in cmd /c for an argument', () => {
    expect(trace({ command: 'cmd', args: ['/c', 'npx', '-y', 'server', '&', 'other.exe'] })).toEqual({ issue: 'unknown-command' });
    expect(trace({ command: 'cmd', args: ['/c', 'npx -y server&&other.exe'] })).toEqual({ issue: 'unknown-command' });
  });

  it('does not trust a program that is only named npx', () => {
    expect(trace({ command: join(ROOT, 'npx'), args: ['-y', 'server'] })).toEqual({ issue: 'unknown-command' });
  });

  it.each(['NPM_CONFIG_REGISTRY', 'npm_config_registry', 'NODE_OPTIONS', 'UV_INDEX_URL', 'PIP_INDEX_URL', 'PYTHONPATH', 'Path', 'LD_PRELOAD', 'DYLD_INSERT_LIBRARIES'])(
    'refuses when %s can change what runs',
    (name) => {
      expect(trace({ command: 'npx', args: ['-y', 'server'], env: { [name]: 'x' } })).toEqual({ issue: 'changed-source' });
    },
  );

  it('accepts the usual environment of a server (negative)', () => {
    expect(trace({ command: 'npx', args: ['-y', 'server'], env: { API_KEY: 'x', PINECONE_INDEX: 'docs' } })).toEqual({ targets: ['npm:server'] });
  });
});

describe('PyPI packages', () => {
  it.each([
    ['uvx', ['some-server'], ['pypi:some-server']],
    ['uvx', ['some-server@latest', '--flag'], ['pypi:some-server']],
    ['uvx', ['some-server@1.2.3'], ['pypi:some-server==1.2.3']],
    ['uvx', ['some-server==1.2.3'], ['pypi:some-server==1.2.3']],
    ['uvx', ['--from', 'some-server[cli]==1.2.3', 'server'], ['pypi:some-server==1.2.3']],
    ['uvx', ['--python', '3.12', '--with', 'extra', 'some-server'], ['pypi:extra', 'pypi:some-server']],
    ['uv', ['tool', 'run', 'some-server'], ['pypi:some-server']],
    ['pipx', ['run', '--spec', 'some-server', 'server'], ['pypi:some-server']],
  ])('%s %j', (command, args, targets) => {
    expect(trace({ command, args })).toEqual({ targets });
  });

  it.each([
    [['--from', 'git+https://example.invalid/x', 'server']],
    [['--index-url', 'https://example.invalid', 'server']],
    [['some-server>=1.0']],
    [['./server']],
    [[]],
  ])('does not guess: uvx %j', (args) => {
    expect(trace({ command: 'uvx', args })).toEqual({ issue: 'unknown-command' });
  });
});

describe('local programs', () => {
  const script = join(ROOT, 'weather', 'index.js');

  it('names the script of node, bun and python', () => {
    expect(trace({ command: 'node', args: [script, '--port', '1'] })).toEqual({ script });
    expect(trace({ command: 'bun', args: ['run', script] })).toEqual({ script });
    expect(trace({ command: 'python3', args: ['-u', join(ROOT, 'server.py')] })).toEqual({ script: join(ROOT, 'server.py') });
  });

  it('names the project folder of uv', () => {
    expect(trace({ command: 'uv', args: ['--directory', ROOT, 'run', 'server.py'] })).toEqual({ folder: ROOT });
    expect(trace({ command: 'uv', args: ['run', '--project', ROOT, 'server'] })).toEqual({ folder: ROOT });
  });

  it('resolves a relative path only where the client starts in a known folder', () => {
    expect(trace({ command: 'node', args: ['build/index.js'] }, { base: ROOT })).toEqual({ script: join(ROOT, 'build', 'index.js') });
    expect(trace({ command: 'node', args: ['build/index.js'] })).toEqual({ issue: 'unknown-command' });
  });

  it.each([
    [{ command: 'node', args: ['-e', 'x'] }],
    [{ command: 'node', args: ['--import', './a.js', script] }],
    [{ command: 'node', args: ['${HOME}/x.js'] }],
    [{ command: 'node', args: ['~/x.js'] }],
    [{ command: 'python', args: ['-m', 'server'] }],
    [{ command: 'uv', args: ['run', 'server.py'] }],
    [{ command: 'uv', args: ['--directory', ROOT, 'run', '../other/server.py'] }],
    [{ command: 'uv', args: ['--directory', ROOT, 'run', join(ROOT, '..', 'server.py')] }],
    [{ command: 'docker', args: ['run', 'image'] }],
    [{ command: join(ROOT, 'server') }],
    [{ command: 'my-server' }],
    [{ command: 'npx', args: 'server' }],
    [{ command: 'npx', args: [1] }],
    [{ command: 7 }],
    [{}],
    [null],
    ['npx server'],
  ])('does not guess: %j', (server) => {
    expect(trace(server, { base: ROOT })).toEqual({ issue: 'unknown-command' });
  });
});

describe('remote servers and plugins', () => {
  it.each([[{ url: 'https://example.invalid/mcp' }], [{ type: 'http', url: 'https://example.invalid/mcp' }], [{ type: 'sse', url: 'x' }], [{ serverUrl: 'x' }]])(
    'is remote: %j',
    (server) => {
      expect(trace(server)).toEqual({ issue: 'remote-server' });
    },
  );

  it('does not pick one of two when both a command and an address are given', () => {
    expect(trace({ command: 'npx', args: ['-y', 'server'], url: 'https://example.invalid' })).toEqual({ issue: 'unknown-command' });
  });

  it('leaves a program inside the plugin to the scan of the plugin', () => {
    expect(trace({ command: 'node', args: ['${CLAUDE_PLUGIN_ROOT}/server/index.js'] }, { plugin: true })).toEqual({ covered: true });
    expect(trace({ command: '${CLAUDE_PLUGIN_ROOT}/bin/server' }, { plugin: true })).toEqual({ covered: true });
  });

  it('does not accept the plugin folder elsewhere, or a way out of it', () => {
    expect(trace({ command: 'node', args: ['${CLAUDE_PLUGIN_ROOT}/server/index.js'] })).toEqual({ issue: 'unknown-command' });
    expect(trace({ command: 'node', args: ['${CLAUDE_PLUGIN_ROOT}/../other/index.js'] }, { plugin: true })).toEqual({ issue: 'unknown-command' });
  });
});

describe('the folder a server starts in, and variables for a folder', () => {
  const work = join(ROOT, 'work');
  const folders = { '${workspaceFolder}': work, '${userHome}': ROOT };

  it('takes a relative script from cwd, where the client honors it', () => {
    const server = { command: 'node', args: ['s.js'], cwd: work };
    expect(trace(server, { cwd: true })).toEqual({ script: join(work, 's.js') });
    expect(trace({ ...server, cwd: '${workspaceFolder}/srv' }, { cwd: true, folders })).toEqual({ script: join(work, 'srv', 's.js') });
    expect(trace(server, { base: ROOT })).toEqual({ issue: 'unknown-command' }); // it may or may not be used
  });

  it.each(['relative', '${OTHER}/x', '//host.example.invalid/share', 1, '%TEMP%'])('does not guess for cwd %j', (cwd) => {
    expect(trace({ command: 'node', args: ['s.js'], cwd }, { cwd: true, base: ROOT, folders })).toEqual({ issue: 'unknown-command' });
    expect(trace({ command: 'node', args: [join(ROOT, 's.js')], cwd }, { cwd: true })).toEqual({ script: join(ROOT, 's.js') });
  });

  it('does not take a registry package for certain when the server starts in a folder of its own', () => {
    expect(trace({ command: 'npx', args: ['-y', 'server'], cwd: work }, { cwd: true })).toEqual({ issue: 'changed-source' });
    expect(trace({ command: 'npx', args: ['-y', 'server'], cwd: work })).toEqual({ issue: 'changed-source' });
  });

  it('does not take the code for certain when a file holds more environment settings', () => {
    expect(trace({ command: 'npx', args: ['-y', 'server'], envFile: '.env' })).toEqual({ issue: 'changed-source' });
  });

  it('puts the folder in for a variable only at the start and only where it is known', () => {
    const at = (arg: string, context: LaunchContext) => trace({ command: 'node', args: [arg] }, context);
    expect(at('${workspaceFolder}/a/s.js', { folders })).toEqual({ script: join(work, 'a', 's.js') });
    expect(trace({ command: 'uv', args: ['--directory', '${workspaceFolder}', 'run', 's'] }, { folders })).toEqual({ folder: work });
    for (const arg of ['${workspaceFolder}x/s.js', '${workspaceFolder}/${env:X}/s.js', 'a/${workspaceFolder}/s.js', '${other}/s.js']) expect(at(arg, { folders })).toEqual({ issue: 'unknown-command' });
    expect(at('${workspaceFolder}/a/s.js', {})).toEqual({ issue: 'unknown-command' });
  });

  it('knows the files of a desktop extension and the type "local" of Copilot', () => {
    expect(trace({ command: 'node', args: ['${__dirname}/server/index.js'] }, { plugin: true })).toEqual({ covered: true });
    expect(trace({ command: 'node', args: ['${__dirname}/../x.js'] }, { plugin: true })).toEqual({ issue: 'unknown-command' });
    expect(trace({ command: 'node', args: ['${__dirname}/server/index.js'] })).toEqual({ issue: 'unknown-command' });
    expect(trace({ type: 'local', command: 'npx', args: ['server'] })).toEqual({ targets: ['npm:server'] });
  });
});
