// What is installed for the agents and editors on this computer: skills, plugins and MCP servers (T-G6, T-G5, T-D4).
// programs.ts lists where each keeps them.
//
// - Nothing is started and nothing is sent. A path on the network is never opened, since opening it would contact
//   the host it names (T-D4); a project's .mcp.json may come from somebody else.
// - Settings hold keys and tokens. Only names, package names and local paths leave this module (T-G5).
// - A settings file that exists but is not understood is a finding, never an empty result (T-G6).
import { lstatSync, readlinkSync, realpathSync, statSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { listDir, readLocal } from '../core/extract/local.ts';
import type { Limits } from '../core/limits/index.ts';
import { createParser, parseFailureFinding, type ParseOutcome, type Parser, type SafeData } from '../core/parse/index.ts';
import { parseToml } from '../core/parse/toml.ts';
import type { Finding } from '../core/types.ts';
import { stripJsonc } from '../rules/jsonc.ts';
import { installedFinding, type InstalledIssue } from './findings.ts';
import { climbs, isNetworkPath, isObject, type LaunchContext, traceLaunch } from './launch.ts';
import {
  CLAUDE, CLAUDE_DESKTOP, CODEX_SETTINGS, DESKTOP_FOLDERS, desktopSettings, HOME_SETTINGS, HOME_SKILLS, PROJECT_SETTINGS, PROJECT_SKILLS,
  type SettingsPlace, VSCODE_FOLDERS, vscodeSettings,
} from './programs.ts';

export type InstalledKind = 'skill' | 'plugin' | 'mcp';

export interface InstalledItem {
  readonly kind: InstalledKind;
  /** Folder or server name. Scanned content: untrusted. */
  readonly untrustedName: string;
  /** Local paths, or registry targets such as "npm:name"; empty when nothing could be traced. */
  readonly targets: readonly string[];
  /** The settings file that names a server. */
  readonly source?: string;
  /** The programs it is installed for. */
  readonly programs: readonly string[];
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

/** The same key for a folder and for a link to it: installers link one skill into the folder of each agent. */
function realKeyOf(path: string): string {
  try {
    return keyOf(realpathSync.native(path));
  } catch {
    return keyOf(path);
  }
}

/** True when `folder` is `inner` or holds it. */
function holds(folder: string, inner: string): boolean {
  const rel = relative(folder, inner);
  return rel === '' || (!climbs(rel) && !isAbsolute(rel));
}

class Search {
  readonly items: InstalledItem[] = [];
  readonly findings: Finding[] = [];
  /** The programs of each item that was found, by what it is. */
  private readonly seen = new Map<string, string[]>();
  private readonly read = new Set<string>();
  private readonly home: string;
  private readonly limits: Limits;
  private readonly parser: Parser;
  private budget: number;
  /** The projects to look at. */
  readonly roots = new Map<string, string>();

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

  report(issue: InstalledIssue, path: string): void {
    const finding = installedFinding(issue, path);
    if (!this.findings.some((f) => f.code === finding.code && f.untrustedLocation === path)) this.findings.push(finding);
  }

  private add(item: Omit<InstalledItem, 'programs'>, program: string): boolean {
    const what = item.targets.length > 0 ? item.targets.map((t) => (isAbsolute(t) ? realKeyOf(t) : t)) : [item.source];
    const key = JSON.stringify([item.kind, item.kind === 'mcp' ? item.untrustedName : '', ...what]);
    const known = this.seen.get(key);
    if (known !== undefined) {
      if (!known.includes(program)) known.push(program);
      return false;
    }
    const programs = [program];
    this.seen.set(key, programs);
    this.items.push({ ...item, programs });
    return true;
  }

  /** A path below `root`, or undefined when a folder on the way to it is missing or lies on the network (T-D4). */
  private below(root: string, rel: string): string | undefined {
    const parts = rel.split('/');
    let path = root;
    for (const part of parts.slice(0, -1)) {
      path = join(path, part);
      if (this.look(path) !== 'dir') return undefined;
    }
    return join(path, parts.at(-1) as string);
  }

  /** The folders directly in `root`, or none when it does not exist. All searches share one budget (T-B2). */
  private folders(root: string, prefix = ''): string[] {
    if (this.look(root) === undefined || this.budget < 0) return [];
    const names = listDir(root, this.budget + 1);
    if (names === null) {
      this.report('bad-settings', root);
      return [];
    }
    this.budget -= names.length;
    if (this.budget < 0) this.report('too-many', root);
    return names.filter((n) => n.startsWith(prefix)).map((n) => join(root, n)).filter((p) => this.look(p) === 'dir');
  }

  skills(root: string, program: string, depth = SKILL_DEPTH): void {
    for (const path of this.folders(root)) {
      if (depth === SKILL_DEPTH && basename(path) === '.trash') continue; // skills that Claude Code deleted
      if (typeAt(join(path, 'SKILL.md')) !== undefined) this.add({ kind: 'skill', untrustedName: basename(path), targets: [path], findings: [] }, program);
      else if (depth > 1) this.skills(path, program, depth - 1);
    }
  }

  skillsIn(root: string, places: typeof HOME_SKILLS): void {
    for (const [program, rel] of places) {
      const path = this.below(root, rel);
      if (path !== undefined) this.skills(path, program);
    }
  }

  /** Settings with comments and trailing commas are read too: some of the programs accept them. An empty file names nothing. */
  private async parse(path: string, text: string): Promise<ParseOutcome> {
    if (path.endsWith('.toml')) return parseToml(text, this.limits);
    const strict = await this.parser.parseJson(text);
    if (strict.ok) return strict;
    const stripped = stripJsonc(text);
    if (stripped === undefined) return strict;
    return stripped.trim() === '' ? { ok: true, value: {} } : this.parser.parseJson(stripped);
  }

  /** A settings file; null when it does not exist, was read before, or was reported. */
  async settings(path: string): Promise<Readonly<Record<string, SafeData>> | null> {
    if (this.read.has(keyOf(path)) || this.look(path) === undefined) return null;
    this.read.add(keyOf(path));
    const { kind, files, complete } = readLocal(path, this.limits);
    const data = files[0]?.data;
    if (kind !== 'file' || !complete || data === undefined) {
      this.report('bad-settings', path);
      return null;
    }
    const parsed = await this.parse(path, new TextDecoder().decode(data));
    if (!parsed.ok) {
      this.findings.push(parseFailureFinding(parsed.reason, path));
      return null;
    }
    if (isObject(parsed.value)) return parsed.value;
    this.report('bad-settings', path);
    return null;
  }

  servers(servers: SafeData | undefined, source: string, context: LaunchContext, program = CLAUDE): void {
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
        program,
      );
    }
  }

  /** The servers that a settings file below `root` names. `project`: the root is a project, not the home folder. */
  async serversIn(root: string, place: SettingsPlace, project = false): Promise<Readonly<Record<string, SafeData>> | null> {
    const path = this.below(root, place.file);
    const settings = path === undefined ? null : await this.settings(path);
    if (path === undefined || settings === null) return null;
    const folders = { '${userHome}': this.home, ...(project ? { '${workspaceFolder}': root } : {}) };
    const context = {
      ...(place.cwd === true ? { cwd: true } : {}),
      ...(place.variables === true ? { folders } : {}),
      ...(project && place.inProject === true ? { base: root } : {}),
    };
    this.servers(settings[place.key], path, context, place.program);
    return settings;
  }

  /** Extensions of Claude Desktop: each is the folder of one MCP server. */
  private async extensions(folder: string): Promise<void> {
    const root = this.below(this.home, `${folder}/Claude Extensions`);
    for (const path of root === undefined ? [] : this.folders(root)) {
      const source = join(path, 'manifest.json');
      if (!this.add({ kind: 'mcp', untrustedName: basename(path), targets: [path], source, findings: [] }, CLAUDE_DESKTOP)) continue;
      const manifest = await this.settings(source);
      const server = manifest?.['server'];
      const config = isObject(server) ? server['mcp_config'] : undefined;
      if (!isObject(config)) {
        if (manifest !== null || typeAt(source) === undefined) this.report('bad-settings', source);
        continue;
      }
      // What it starts besides its own files, on this system or another one.
      const { platform_overrides: others = {}, ...main } = config;
      const launches = [main, ...Object.values(isObject(others) ? others : { others }).map((o) => (isObject(o) ? { ...main, ...o } : o))];
      for (const launch of launches) this.servers({ [basename(path)]: launch }, source, { plugin: true }, CLAUDE_DESKTOP);
    }
  }

  /** The other programs' settings and skills in the home folder. */
  async programs(): Promise<void> {
    this.skillsIn(this.home, HOME_SKILLS);
    for (const place of HOME_SETTINGS) {
      const projects = (await this.serversIn(this.home, place))?.['projects'];
      if (place.file !== CODEX_SETTINGS || projects === undefined) continue;
      const source = join(this.home, ...place.file.split('/'));
      if (isObject(projects)) this.addProjects(Object.keys(projects), source);
      else this.report('bad-settings', source);
    }
    for (const folder of VSCODE_FOLDERS) {
      const profiles = this.below(this.home, `${folder}/profiles`);
      for (const path of profiles === undefined ? [] : this.folders(profiles)) await this.serversIn(this.home, vscodeSettings(`${folder}/profiles/${basename(path)}`));
    }
    const desktop = [...DESKTOP_FOLDERS];
    // The Windows app from the store or the installer has its own copy of AppData.
    const packages = this.below(this.home, 'AppData/Local/Packages');
    for (const path of packages === undefined ? [] : this.folders(packages, 'Claude_')) {
      const folder = `AppData/Local/Packages/${basename(path)}/LocalCache/Roaming/Claude`;
      desktop.push(folder);
      await this.serversIn(this.home, desktopSettings(folder));
    }
    for (const folder of desktop) await this.extensions(folder);
  }

  /** Projects that a settings file names; they are looked at once, whoever names them. */
  addProjects(roots: readonly string[], source: string): void {
    for (const root of roots) {
      if (isNetworkPath(root)) this.report('network-path', source);
      else if (!isAbsolute(root)) this.report('bad-settings', source);
      else if (!this.roots.has(keyOf(root))) this.roots.set(keyOf(root), root);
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
    this.skillsIn(root, PROJECT_SKILLS);
    const path = join(root, '.mcp.json');
    this.servers((await this.settings(path))?.['mcpServers'], path, { base: root });
    for (const place of PROJECT_SETTINGS) await this.serversIn(root, place, true);
  }

  async plugin(untrustedName: string, root: string): Promise<void> {
    if (!this.add({ kind: 'plugin', untrustedName, targets: [root], findings: [] }, CLAUDE)) return;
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
    search.skills(join(config, 'skills'), CLAUDE);
    search.roots.set(keyOf(cwd), cwd);
    await search.plugins(join(config, 'plugins'));
    const path = join(home, '.claude.json');
    const settings = await search.settings(path);
    search.servers(settings?.['mcpServers'], path, {});
    const projects = settings?.['projects'] ?? {};
    if (!isObject(projects)) search.report('bad-settings', path);
    else {
      for (const [root, project] of Object.entries(projects)) {
        search.addProjects([root], path);
        if (!isObject(project)) search.report('bad-settings', path);
        else if (isAbsolute(root) && !isNetworkPath(root)) search.servers(project['mcpServers'], path, { base: root });
      }
    }
    await search.programs();
    for (const root of search.roots.values()) await search.project(root);
    return { items: search.items, findings: search.findings };
  } finally {
    await parser.close();
  }
}
