// Where the agents and editors keep their skills and the settings that name MCP servers, from their documentation in
// January 2027. A place that does not exist is passed over, so the places of every system are looked at on each.

export interface SettingsPlace {
  readonly program: string;
  /** Path below the home folder or the project, with "/". */
  readonly file: string;
  /** The key that holds the servers. */
  readonly key: 'mcpServers' | 'servers' | 'mcp_servers';
  /** The program starts a server in the folder that its `cwd` names. */
  readonly cwd?: true;
  /** The program replaces ${workspaceFolder} and ${userHome}. */
  readonly variables?: true;
  /** A server of a project starts in the folder of the project. */
  readonly inProject?: true;
}

/** Where programs keep their data: Windows, macOS, Linux. */
const APP_DATA = ['AppData/Roaming', 'Library/Application Support', '.config'] as const;

export const CLAUDE = 'Claude Code';
export const CLAUDE_DESKTOP = 'Claude Desktop';
export const CODEX = 'Codex';
const COPILOT = 'GitHub Copilot';
const CURSOR = 'Cursor';
const DEVIN = 'Devin';
const SHARED = 'several agents';
const VSCODE = 'VS Code';
const WINDSURF = 'Windsurf';

export const CODEX_SETTINGS = '.codex/config.toml';
/** Folders with one folder for each extension of Claude Desktop. */
export const DESKTOP_FOLDERS: readonly string[] = APP_DATA.map((d) => `${d}/Claude`);
/** Folders with the settings of VS Code, and with profiles/<name>/ for each further profile. */
export const VSCODE_FOLDERS: readonly string[] = APP_DATA.flatMap((d) => [`${d}/Code/User`, `${d}/Code - Insiders/User`]);

export const desktopSettings = (folder: string): SettingsPlace => ({ program: CLAUDE_DESKTOP, file: `${folder}/claude_desktop_config.json`, key: 'mcpServers' });
export const vscodeSettings = (folder: string): SettingsPlace => ({ program: VSCODE, file: `${folder}/mcp.json`, key: 'servers', cwd: true, variables: true });

export const HOME_SETTINGS: readonly SettingsPlace[] = [
  ...DESKTOP_FOLDERS.map(desktopSettings),
  { program: CODEX, file: CODEX_SETTINGS, key: 'mcp_servers', cwd: true },
  { program: CURSOR, file: '.cursor/mcp.json', key: 'mcpServers', variables: true },
  { program: COPILOT, file: '.copilot/mcp-config.json', key: 'mcpServers', cwd: true },
  ...VSCODE_FOLDERS.map(vscodeSettings),
  { program: WINDSURF, file: '.codeium/windsurf/mcp_config.json', key: 'mcpServers' },
  { program: WINDSURF, file: '.codeium/mcp_config.json', key: 'mcpServers' },
  { program: DEVIN, file: '.config/devin/mcp_config.json', key: 'mcpServers' },
  { program: DEVIN, file: 'AppData/Roaming/devin/mcp_config.json', key: 'mcpServers' },
];

export const PROJECT_SETTINGS: readonly SettingsPlace[] = [
  { program: CODEX, file: CODEX_SETTINGS, key: 'mcp_servers', cwd: true },
  { program: CURSOR, file: '.cursor/mcp.json', key: 'mcpServers', variables: true },
  { program: VSCODE, file: '.vscode/mcp.json', key: 'servers', cwd: true, variables: true, inProject: true },
  { program: DEVIN, file: '.devin/mcp_config.json', key: 'mcpServers' },
  { program: DEVIN, file: '.devin/mcp_config.local.json', key: 'mcpServers' },
];

type SkillPlace = readonly [program: string, folder: string];

export const HOME_SKILLS: readonly SkillPlace[] = [
  [SHARED, '.agents/skills'],
  [CODEX, '.codex/skills'],
  [CURSOR, '.cursor/skills'],
  [CURSOR, '.cursor/skills-cursor'],
  [COPILOT, '.copilot/skills'],
  [WINDSURF, '.codeium/windsurf/skills'],
  [DEVIN, '.config/devin/skills'],
  [DEVIN, 'AppData/Roaming/devin/skills'],
];

export const PROJECT_SKILLS: readonly SkillPlace[] = [
  [CLAUDE, '.claude/skills'],
  [SHARED, '.agents/skills'],
  [CODEX, '.codex/skills'],
  [CURSOR, '.cursor/skills'],
  [COPILOT, '.github/skills'],
  [WINDSURF, '.windsurf/skills'],
  [DEVIN, '.devin/skills'],
];
