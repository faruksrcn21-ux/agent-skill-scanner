// Findings of the search for installed skills and MCP servers. All are INCOMPLETE: each names something that was
// not analyzed (T-G6).
import type { Finding, Severity, ThreatId } from '../core/types.ts';

export const INSTALLED_ISSUES = {
  'unknown-command': ['T-G6', 'incomplete', 'Server is started in a way that could not be traced to one package or folder; it was not analyzed.'],
  'changed-source': ['T-G6', 'incomplete', 'Environment settings of the server can change which code is loaded; it was not analyzed.'],
  'remote-server': ['T-G6', 'incomplete', 'Server runs on another computer; its code cannot be analyzed.'],
  'not-downloaded': ['T-G6', 'incomplete', 'Package was not downloaded and not analyzed. Add --online to allow the download.'],
  missing: ['T-G6', 'incomplete', 'Script or folder of the server does not exist, so there was nothing to analyze.'],
  'no-folder': ['T-G6', 'incomplete', 'Script of the server lies in a general folder without a package of its own; it was not analyzed.'],
  'bad-settings': ['T-G6', 'incomplete', 'Settings file could not be read, or part of it was not understood; what it names was not analyzed.'],
  'network-path': ['T-D4', 'incomplete', 'Settings name a folder on the network; it was not opened.'],
  'too-many': ['T-B2', 'incomplete', 'More folders than the limit; the rest were not analyzed.'],
} as const satisfies Record<string, readonly [ThreatId, Severity, string]>;

export type InstalledIssue = keyof typeof INSTALLED_ISSUES;

export function installedFinding(issue: InstalledIssue, untrustedLocation?: string): Finding {
  const [threatId, severity, message] = INSTALLED_ISSUES[issue];
  const base = { code: `installed.${issue}`, threatId, severity, message };
  return Object.freeze(untrustedLocation === undefined ? base : { ...base, untrustedLocation });
}
