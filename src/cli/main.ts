// Command line entry (T-G6, T-D4, rule 5). Reads the target, runs the analysis layers, prints one report and
// returns the verdict's exit code. Any failure, including a usage error, is exit code 3: a script that checks
// for 0 never passes by accident. Error texts are fixed; they never quote exceptions, which may carry scanned
// content (T-G1). Nothing is sent over the network unless the target is a registry package (npm:, pypi:) and
// --online is given (both are needed, so a package name from an untrusted list cannot start a download alone), or
// --osv is given: then the names and versions of the package and its dependencies go to api.osv.dev (T-E13).
import { realpathSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { isAbsolute, relative, resolve, sep } from 'node:path';
import process from 'node:process';
import { parseArgs } from 'node:util';
import { DEFAULT_LIMITS, type Limits } from '../core/limits/index.ts';
import { decide } from '../core/verdict/index.ts';
import { createLock, newFindings } from '../lock/index.ts';
import { buildReport, renderJson, renderText, TOOL_NAME, TOOL_VERSION } from '../report/index.ts';
import { renderInstalled, renderInstalledDetails } from '../report/installed.ts';
import type { Transport } from '../fetch/http.ts';
import { isRegistryTarget, type PackageSpec, parseSpec } from '../fetch/spec.ts';
import { scanInstalled } from './installed.ts';
import { scan } from './scan.ts';

export interface CliIo {
  readonly out: (text: string) => void;
  readonly err: (text: string) => void;
  /** True when standard output is a terminal that accepts colors. */
  readonly color: boolean;
}

export interface CliOptions {
  readonly limits?: Limits;
  /** Replaces the HTTPS client, for tests. */
  readonly transport?: Transport;
  /** Replace the user's home folder and the current folder in --installed, for tests. */
  readonly home?: string;
  readonly cwd?: string;
}

export type ExitCode = 0 | 1 | 2 | 3;

export const USAGE = `Usage: ${TOOL_NAME} [options] <path>
       ${TOOL_NAME} --online npm:<name>[@<version>]
       ${TOOL_NAME} --online pypi:<name>[==<version>]
       ${TOOL_NAME} --installed [--online] [<name>]

Checks an agent skill or MCP server package before install. <path> is a directory, an archive
(zip, tar, tar.gz; recognized by content) or a single file. Nothing is executed or installed,
and nothing is sent over the network unless one of the two options below asks for it.

With --online, a package can be downloaded from npm or PyPI and scanned: HTTPS to the
registry, checked against the registry's published hash.

With --installed, the skills and MCP servers of Claude Code, Claude Desktop, Codex, Cursor, VS Code,
GitHub Copilot, Windsurf and Devin on this computer are found and scanned: those of your account, of
the current folder and of the projects that Claude Code and Codex know. Of plugins and extensions,
only those of Claude Code and Claude Desktop are found.
MCP servers that come from npm or PyPI are only downloaded and scanned with --online. With a name
from the list, the full report of that one is printed.

With --osv, the package and the packages it bundles or depends on (package.json,
package-lock.json, requirements files, Python package metadata) are looked up in OSV's list of
known malicious packages. Their names and versions are sent to api.osv.dev; nothing else is.

With --lock, a lock of the package is printed (a hash of every file and finding) and the report
goes to standard error: ${TOOL_NAME} --lock <path> > skill.lock.json. Later, --diff
skill.lock.json <path> reports every file and finding that is new or changed since then. Keep the
lock outside the package: whoever can change it can hide a change.

Options:
  --installed    Scan what is installed for your agents, and print a short list
  --online       Allow downloading an npm: or pypi: target
  --osv          Look up the package and its dependencies in OSV (sends their names to api.osv.dev)
  --lock         Print a lock of the package as it is now
  --diff <lock>  Report what changed since the lock was made
  --json         Print the report as JSON
  --no-color     Do not color the text report
  -h, --help     Show this help
  -v, --version  Show the version

Exit codes:
  0  NO FINDINGS (at this analysis depth)
  1  REVIEW: human review required
  2  BLOCK: high-severity findings
  3  INCOMPLETE: part of the package was not analyzed, or the scan could not run
`;

export const INTERNAL_ERROR = 'INCOMPLETE: internal error; the scan did not finish.\n';

export const LOCK_INSIDE = 'The lock is inside the scanned folder, where an update of the package could replace it. Move it elsewhere.\n';
export const NOT_INSTALLED = 'No installed skill, plugin or MCP server has this name. Run --installed without a name to list them.\n';
export const NO_LOCK = 'No lock was made: part of the package could not be read.\n';

/** T-E12: a lock inside the scanned folder proves nothing, as an update of the package can replace it. */
function isInside(path: string, folder: string): boolean {
  const within = (p: string, f: string): boolean => {
    const rel = relative(f, p);
    return rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel);
  };
  try {
    if (!statSync(folder).isDirectory()) return false;
    if (within(resolve(path), resolve(folder))) return true;
    return within(realpathSync.native(path), realpathSync.native(folder));
  } catch {
    return false; // the lock or the folder is missing: reading it reports that
  }
}

export async function main(argv: readonly string[], io: CliIo, options: CliOptions = {}): Promise<ExitCode> {
  let args;
  try {
    args = parseArgs({
      args: [...argv],
      allowPositionals: true,
      strict: true,
      options: {
        json: { type: 'boolean' },
        installed: { type: 'boolean' },
        online: { type: 'boolean' },
        osv: { type: 'boolean' },
        lock: { type: 'boolean' },
        diff: { type: 'string' },
        'no-color': { type: 'boolean' },
        help: { type: 'boolean', short: 'h' },
        version: { type: 'boolean', short: 'v' },
      },
    });
  } catch {
    io.err(`Unknown option or wrong option value.\n\n${USAGE}`);
    return 3;
  }
  const { values, positionals } = args;
  if (values.help === true) {
    io.out(USAGE);
    return 0;
  }
  if (values.version === true) {
    io.out(`${TOOL_NAME} ${TOOL_VERSION}\n`);
    return 0;
  }
  if (values.installed === true) {
    const [name] = positionals;
    if (positionals.length > 1 || name === '' || values.lock === true || values.diff !== undefined) {
      io.err(`Use --installed alone or with one name, and not together with --lock or --diff.\n\n${USAGE}`);
      return 3;
    }
    try {
      const report = await scanInstalled({
        home: options.home ?? homedir(),
        cwd: options.cwd ?? process.cwd(),
        limits: options.limits ?? DEFAULT_LIMITS,
        ...(name === undefined ? {} : { name }),
        online: values.online === true,
        osv: values.osv === true,
        ...(options.transport === undefined ? {} : { transport: options.transport }),
      });
      if (report === null) {
        io.err(NOT_INSTALLED);
        return 3;
      }
      const render = name === undefined ? renderInstalled : renderInstalledDetails;
      io.out(values.json === true ? `${JSON.stringify(report, null, 2)}\n` : render(report, { color: io.color && values['no-color'] !== true }));
      return report.exit_code;
    } catch {
      io.err(INTERNAL_ERROR);
      return 3;
    }
  }
  const [target] = positionals;
  if (target === undefined || positionals.length !== 1) {
    io.err(`Expected exactly one path to scan.\n\n${USAGE}`);
    return 3;
  }

  if (values.diff === '' || (values.lock === true && values.diff !== undefined)) {
    io.err(`Use --diff with the path of a lock, and not together with --lock.\n\n${USAGE}`);
    return 3;
  }

  let spec: PackageSpec | null = null;
  if (isRegistryTarget(target)) {
    spec = parseSpec(target);
    if (spec === null) {
      io.err(`Not a valid registry package. Use npm:<name>[@<version>] or pypi:<name>[==<version>].\n\n${USAGE}`);
      return 3;
    }
    if (values.online !== true) {
      io.err(`Scanning a registry package downloads it. Add --online to allow this network access.\n\n${USAGE}`);
      return 3;
    }
  }

  try {
    if (values.diff !== undefined && spec === null && isInside(values.diff, target)) {
      io.err(LOCK_INSIDE);
      return 3;
    }
    const limits = options.limits ?? DEFAULT_LIMITS;
    const { layers, shown, files, allRead, diff } = await scan(target, spec, values.osv === true, values.diff, limits, options);
    const decision = decide(layers);
    const report = buildReport(
      decision,
      shown,
      diff && { ...diff.changes, sameVersion: diff.lock.sameVersion, newFindings: newFindings(diff.lock, decision.findings, files ?? [], shown.kind) },
    );
    const text = values.json === true ? renderJson(report) : renderText(report, { color: io.color && values['no-color'] !== true });
    if (values.lock === true) {
      io.err(text);
      // A lock of a package that was not fully read would call the rest "added" later, or miss it.
      const lock = files !== undefined && allRead ? createLock(files, decision, shown.kind, limits) : null;
      if (lock === null) {
        io.err(NO_LOCK);
        return 3;
      }
      io.out(lock);
      return report.exit_code;
    }
    io.out(text);
    return report.exit_code;
  } catch {
    try {
      io.err(INTERNAL_ERROR);
    } catch {
      // Nothing left to report to; the exit code still says INCOMPLETE.
    }
    return 3;
  }
}
