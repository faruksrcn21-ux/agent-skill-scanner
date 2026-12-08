// Command line entry (T-G6, T-D4, rule 5). Reads the target, runs the analysis layers, prints one report and
// returns the verdict's exit code. Any failure, including a usage error, is exit code 3: a script that checks
// for 0 never passes by accident. Error texts are fixed; they never quote exceptions, which may carry scanned
// content (T-G1). Nothing is sent over the network.
import { parseArgs } from 'node:util';
import { type LocalResult, readLocal } from '../core/extract/local.ts';
import { Deadline, DEFAULT_LIMITS, type Limits } from '../core/limits/index.ts';
import { createParser } from '../core/parse/index.ts';
import { decide, type LayerResult, runLayer } from '../core/verdict/index.ts';
import { buildReport, renderJson, renderText, TOOL_NAME, TOOL_VERSION } from '../report/index.ts';
import { analyzeFiles } from '../rules/index.ts';

export interface CliIo {
  readonly out: (text: string) => void;
  readonly err: (text: string) => void;
  /** True when standard output is a terminal that accepts colors. */
  readonly color: boolean;
}

export interface CliOptions {
  readonly limits?: Limits;
}

export type ExitCode = 0 | 1 | 2 | 3;

export const USAGE = `Usage: ${TOOL_NAME} [options] <path>

Checks an agent skill or MCP server package before install. <path> is a directory, an archive
(zip, tar, tar.gz; recognized by content) or a single file. Nothing is executed, installed or
sent over the network.

Options:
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

async function scan(target: string, limits: Limits): Promise<{ layers: LayerResult[]; local: LocalResult | undefined }> {
  const deadline = new Deadline(limits.totalTimeoutMs);
  let local: LocalResult | undefined;
  const layers = [
    await runLayer('extract', () => {
      local = readLocal(target, limits);
      return local;
    }),
  ];
  const files = local?.files;
  if (files !== undefined) {
    const parser = createParser(limits, deadline);
    try {
      layers.push(await runLayer('rules', () => analyzeFiles(files, parser, { limits, deadline })));
    } finally {
      await parser.close();
    }
  }
  return { layers, local };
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

  try {
    const { layers, local } = await scan(target, options.limits ?? DEFAULT_LIMITS);
    const report = buildReport(decide(layers), { path: target, kind: local?.kind ?? null });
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
