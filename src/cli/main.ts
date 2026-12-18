// Command line entry (T-G6, T-D4, rule 5). Reads the target, runs the analysis layers, prints one report and
// returns the verdict's exit code. Any failure, including a usage error, is exit code 3: a script that checks
// for 0 never passes by accident. Error texts are fixed; they never quote exceptions, which may carry scanned
// content (T-G1). Nothing is sent over the network unless the target is a registry package (npm:, pypi:) and
// --online is given (both are needed, so a package name from an untrusted list cannot start a download alone), or
// --osv is given: then the names and versions of the package and its dependencies go to api.osv.dev (T-E13).
import { parseArgs } from 'node:util';
import { extractArchive } from '../core/extract/index.ts';
import { type LocalResult, readLocal } from '../core/extract/local.ts';
import { Deadline, DEFAULT_LIMITS, type Limits } from '../core/limits/index.ts';
import { createParser } from '../core/parse/index.ts';
import { decide, type LayerResult, runLayer } from '../core/verdict/index.ts';
import { buildReport, renderJson, renderText, TOOL_NAME, TOOL_VERSION } from '../report/index.ts';
import type { Transport } from '../fetch/http.ts';
import { checkOsv } from '../fetch/osv.ts';
import { fetchPackage } from '../fetch/registry.ts';
import { isRegistryTarget, type PackageSpec, parseSpec } from '../fetch/spec.ts';
import { collectCoordinates } from '../rules/coordinates.ts';
import { analyzeFiles } from '../rules/index.ts';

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
}

export type ExitCode = 0 | 1 | 2 | 3;

export const USAGE = `Usage: ${TOOL_NAME} [options] <path>
       ${TOOL_NAME} --online npm:<name>[@<version>]
       ${TOOL_NAME} --online pypi:<name>[==<version>]

Checks an agent skill or MCP server package before install. <path> is a directory, an archive
(zip, tar, tar.gz; recognized by content) or a single file. Nothing is executed or installed,
and nothing is sent over the network unless one of the two options below asks for it.

With --online, a package can be downloaded from npm or PyPI and scanned: HTTPS to the
registry, checked against the registry's published hash.

With --osv, the package and the packages it bundles or depends on (package.json,
package-lock.json, requirements files, Python package metadata) are looked up in OSV's list of
known malicious packages. Their names and versions are sent to api.osv.dev; nothing else is.

Options:
  --online       Allow downloading an npm: or pypi: target
  --osv          Look up the package and its dependencies in OSV (sends their names to api.osv.dev)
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

/** One request may take at most this long; the scan's own time limit still applies to the whole run. */
const FETCH_TIMEOUT_MS = 60_000;
/** The whole OSV lookup, every request included. */
const OSV_TIMEOUT_MS = 120_000;

type Target = { readonly path: string; readonly kind: ScanKind };
type ScanKind = LocalResult['kind'] | 'npm' | 'pypi';

async function scan(
  target: string,
  spec: PackageSpec | null,
  osv: boolean,
  limits: Limits,
  options: CliOptions,
): Promise<{ layers: LayerResult[]; shown: Target }> {
  const deadline = new Deadline(limits.totalTimeoutMs);
  const layers: LayerResult[] = [];
  let files: LocalResult['files'] | undefined;
  let shown: Target = { path: target, kind: null };
  if (spec === null) {
    layers.push(
      await runLayer('extract', () => {
        const local = readLocal(target, limits);
        files = local.files;
        shown = { path: target, kind: local.kind };
        return local;
      }),
    );
  } else {
    let archive: Uint8Array | null = null;
    layers.push(
      await runLayer('fetch', async () => {
        const out = await fetchPackage(spec, {
          maxArchiveBytes: limits.maxInputBytes,
          timeoutMs: Math.min(FETCH_TIMEOUT_MS, deadline.remainingMs()),
          ...(options.transport === undefined ? {} : { transport: options.transport }),
        });
        archive = out.archive;
        shown = { path: out.label, kind: spec.registry };
        return out;
      }),
    );
    const data: Uint8Array | null = archive;
    if (data !== null) {
      layers.push(
        await runLayer('extract', () => {
          const out = extractArchive(data, limits);
          files = out.files;
          return out;
        }),
      );
    }
  }
  const read: LocalResult['files'] | undefined = files;
  if (read !== undefined) {
    const parser = createParser(limits, deadline);
    try {
      layers.push(await runLayer('rules', () => analyzeFiles(read, parser, { limits, deadline })));
      if (osv) {
        layers.push(
          await runLayer('osv', async () =>
            checkOsv(await collectCoordinates(read, parser), {
              timeoutMs: Math.min(OSV_TIMEOUT_MS, deadline.remainingMs()),
              ...(options.transport === undefined ? {} : { transport: options.transport }),
            }),
          ),
        );
      }
    } finally {
      await parser.close();
    }
  }
  return { layers, shown };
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
        online: { type: 'boolean' },
        osv: { type: 'boolean' },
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
  const [target] = positionals;
  if (target === undefined || positionals.length !== 1) {
    io.err(`Expected exactly one path to scan.\n\n${USAGE}`);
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
    const { layers, shown } = await scan(target, spec, values.osv === true, options.limits ?? DEFAULT_LIMITS, options);
    const report = buildReport(decide(layers), shown);
    io.out(values.json === true ? renderJson(report) : renderText(report, { color: io.color && values['no-color'] !== true }));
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
