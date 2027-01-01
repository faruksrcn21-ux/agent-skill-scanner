// What is installed for Claude Code on this computer: skills, plugins and MCP servers (T-G6, T-G5, T-D4).
//
// - Nothing is started and nothing is sent. A path on the network is never opened, since opening it would contact
//   the host it names (T-D4); a project's .mcp.json may come from somebody else.
// - Settings hold keys and tokens. Only names, package names and local paths leave this module (T-G5).
// - A settings file that exists but is not understood is a finding, never an empty result (T-G6).
import { lstatSync, readlinkSync, realpathSync, statSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { listDir, readLocal } from '../core/extract/local.ts';
import type { Limits } from '../core/limits/index.ts';
import { createParser, parseFailureFinding, type Parser, type SafeData } from '../core/parse/index.ts';
import type { Finding } from '../core/types.ts';
import { installedFinding, type InstalledIssue } from './findings.ts';
import { climbs, isNetworkPath, isObject, type LaunchContext, traceLaunch } from './launch.ts';

export type InstalledKind = 'skill' | 'plugin' | 'mcp';

export interface InstalledItem {
  readonly kind: InstalledKind;
  /** Folder or server name. Scanned content: untrusted. */
  readonly untrustedName: string;
  /** Local paths, or registry targets such as "npm:name"; empty when nothing could be traced. */
  readonly targets: readonly string[];
  /** The settings file that names a server. */
  readonly source?: string;
  readonly findings: readonly Finding[];
}

export interface Installed {
  readonly items: readonly InstalledItem[];
  /** Problems of the search itself. */
  readonly findings: readonly Finding[];
}

export interface Places {
  readonly home: string;
  readonly cwd: string;
  readonly limits: Limits;
}

/** Skills lie at skills/<name> or skills/synced/<account>/<name>. */
const SKILL_DEPTH = 3;
/** How far above a script its package file is looked for. */
const PACKAGE_DEPTH = 5;
const PACKAGE_FILES = ['package.json', 'pyproject.toml', 'setup.py', 'requirements.txt'];

/** What is at a path; undefined when nothing is. Links are followed, except to a network path (T-D4). */
function typeAt(path: string): 'dir' | 'file' | 'network' | 'unreadable' | undefined {
  try {
    if (lstatSync(path).isSymbolicLink() && isNetworkPath(readlinkSync(path))) return 'network';
    return statSync(path).isDirectory() ? 'dir' : 'file';
  } catch (err) {
    const code = (err as { code?: unknown }).code;
    return code === 'ENOENT' || code === 'ENOTDIR' ? undefined : 'unreadable';
  }
}

const keyOf = (path: string): string => (process.platform === 'win32' ? resolve(path).toLowerCase() : resolve(path));

/** True when `folder` is `inner` or holds it. */
function holds(folder: string, inner: string): boolean {
  const rel = relative(folder, inner);
  return rel === '' || (!climbs(rel) && !isAbsolute(rel));
}

class Search {
  readonly items: InstalledItem[] = [];
  readonly findings: Finding[] = [];
  private readonly seen = new Set<string>();
  private readonly home: string;
  private readonly limits: Limits;
  private readonly parser: Parser;
  private budget: number;

  constructor(home: string, limits: Limits, parser: Parser) {
    this.home = home;
    this.limits = limits;
    this.parser = parser;
    this.budget = limits.maxFileCount;
  }

  /** What is at a path, where something that cannot be opened is reported and counts as nothing. */
  private look(path: string): 'dir' | 'file' | undefined {
    const type = typeAt(path);
    if (type !== 'network' && type !== 'unreadable') return type;
    this.report(type === 'network' ? 'network-path' : 'bad-settings', path);
    return undefined;
  }

  private report(issue: InstalledIssue, path: string): void {
    this.findings.push(installedFinding(issue, path));
  }

  private add(item: InstalledItem): boolean {
    const what = item.targets.length > 0 ? item.targets.map((t) => (isAbsolute(t) ? keyOf(t) : t)) : [item.source];
    const key = JSON.stringify([item.kind, item.kind === 'mcp' ? item.untrustedName : '', ...what]);
    if (this.seen.has(key)) return false;
    this.seen.add(key);
    this.items.push(item);
    return true;
  }

  /** The folders directly in `root`, or none when it does not exist. All searches share one budget (T-B2). */
  private folders(root: string): string[] {
    if (this.look(root) === undefined || this.budget < 0) return [];
    const names = listDir(root, this.budget + 1);
    if (names === null) {
      this.report('bad-settings', root);
      return [];
    }
    this.budget -= names.length;
    if (this.budget < 0) this.report('too-many', root);
    return names.map((n) => join(root, n)).filter((p) => this.look(p) === 'dir');
  }

  skills(root: string, depth = SKILL_DEPTH): void {
    for (const path of this.folders(root)) {
      if (depth === SKILL_DEPTH && basename(path) === '.trash') continue; // skills that Claude Code deleted
      if (typeAt(join(path, 'SKILL.md')) !== undefined) this.add({ kind: 'skill', untrustedName: basename(path), targets: [path], findings: [] });
      else if (depth > 1) this.skills(path, depth - 1);
    }
  }

  /** A JSON settings file; null when it does not exist or was reported. */
  async settings(path: string): Promise<Readonly<Record<string, SafeData>> | null> {
    if (this.look(path) === undefined) return null;
    const { kind, files, complete } = readLocal(path, this.limits);
    const data = files[0]?.data;
    if (kind !== 'file' || !complete || data === undefined) {
      this.report('bad-settings', path);
      return null;
    }
    const parsed = await this.parser.parseJson(new TextDecoder().decode(data));
    if (!parsed.ok) {
      this.findings.push(parseFailureFinding(parsed.reason, path));
      return null;
    }
    if (isObject(parsed.value)) return parsed.value;
    this.report('bad-settings', path);
    return null;
  }

  servers(servers: SafeData | undefined, source: string, context: LaunchContext): void {
    if (servers === undefined) return;
    if (!isObject(servers)) return this.report('bad-settings', source);
    for (const [untrustedName, server] of Object.entries(servers)) {
      const launch = traceLaunch(server, context);
      if ('covered' in launch) continue; // part of a plugin that is scanned as a whole
      const found = 'targets' in launch ? launch.targets : 'issue' in launch ? launch.issue : this.localTarget(launch);
      this.add(
        typeof found === 'string'
          ? { kind: 'mcp', untrustedName, targets: [], source, findings: [installedFinding(found)] }
          : { kind: 'mcp', untrustedName, targets: found, source, findings: [] },
      );
    }
  }

  /**
   * The folder to scan for a local server. A script alone is not enough, as it loads the files around it. The home
   * folder, the folders above it, and folders such as the desktop hold far more than the server.
   */
  private localTarget(launch: { readonly script: string } | { readonly folder: string }): readonly string[] | InstalledIssue {
    const named = 'script' in launch ? launch.script : launch.folder;
    const type = typeAt(named);
    if (type === undefined) return 'missing';
    if (type === 'network') return 'network-path';
    let path: string;
    try {
      path = realpathSync.native(named);
    } catch {
      return [named]; // the scan reports it as unreadable
    }
    if (isNetworkPath(path)) return 'network-path';
    if ('folder' in launch) return holds(path, this.home) ? 'no-folder' : [path];
    const own = dirname(path);
    for (let dir = own, i = 0; i < PACKAGE_DEPTH && !holds(dir, this.home); dir = dirname(dir), i++) {
      if (PACKAGE_FILES.some((f) => typeAt(join(dir, f)) !== undefined)) return [dir];
      if (dirname(dir) === dir) break;
    }
    return holds(own, this.home) || dirname(own) === this.home || dirname(own) === own ? 'no-folder' : [own];
  }

  async project(root: string): Promise<void> {
    if (this.look(join(root, '.claude')) === 'dir') this.skills(join(root, '.claude', 'skills'));
    const path = join(root, '.mcp.json');
    this.servers((await this.settings(path))?.['mcpServers'], path, { base: root });
  }

  async plugin(untrustedName: string, root: string): Promise<void> {
    if (!this.add({ kind: 'plugin', untrustedName, targets: [root], findings: [] })) return;
    const context = { plugin: true };
    const shared = join(root, '.mcp.json');
    const file = await this.settings(shared);
    if (file !== null) this.servers(file['mcpServers'] ?? file, shared, context);
    const manifest = join(root, '.claude-plugin', 'plugin.json');
    const named = (await this.settings(manifest))?.['mcpServers'];
    for (const entry of Array.isArray(named) ? (named as readonly SafeData[]) : [named]) {
      if (typeof entry !== 'string') this.servers(entry, manifest, context);
      else if (isAbsolute(entry) || climbs(entry)) this.report('bad-settings', manifest);
      else {
        const path = join(root, entry);
        const servers = await this.settings(path);
        if (servers !== null) this.servers(servers['mcpServers'] ?? servers, path, context);
        else if (typeAt(path) === undefined) this.report('bad-settings', manifest);
      }
    }
  }

  async plugins(root: string): Promise<void> {
    const path = join(root, 'installed_plugins.json');
    const list = await this.settings(path);
    const plugins = list?.['plugins'] ?? {};
    if (!isObject(plugins)) this.report('bad-settings', path);
    else {
      for (const [name, entry] of Object.entries(plugins)) {
        for (const install of Array.isArray(entry) ? (entry as readonly SafeData[]) : [entry]) {
          const at = isObject(install) ? install['installPath'] : undefined;
          if (typeof at !== 'string' || !isAbsolute(at) || isNetworkPath(at)) this.report('bad-settings', path);
          else await this.plugin(name, at);
        }
      }
    }
    for (const account of this.folders(join(root, 'synced'))) {
      for (const plugin of this.folders(account)) await this.plugin(basename(plugin), plugin);
    }
  }
}

export async function findInstalled({ home, cwd, limits }: Places): Promise<Installed> {
  const parser = createParser(limits);
  try {
    const search = new Search(home, limits, parser);
    const config = join(home, '.claude');
    search.skills(join(config, 'skills'));
    await search.plugins(join(config, 'plugins'));
    const path = join(home, '.claude.json');
    const settings = await search.settings(path);
    search.servers(settings?.['mcpServers'], path, {});
    const projects = settings?.['projects'] ?? {};
    const roots = new Map([[keyOf(cwd), cwd]]);
    if (!isObject(projects)) search.findings.push(installedFinding('bad-settings', path));
    else {
      for (const [root, project] of Object.entries(projects)) {
        if (isNetworkPath(root)) search.findings.push(installedFinding('network-path', path));
        else if (!isObject(project) || !isAbsolute(root)) search.findings.push(installedFinding('bad-settings', path));
        else {
          search.servers(project['mcpServers'], path, { base: root });
          if (!roots.has(keyOf(root))) roots.set(keyOf(root), root);
        }
      }
    }
    for (const root of roots.values()) await search.project(root);
    return { items: search.items, findings: search.findings };
  } finally {
    await parser.close();
  }
}
