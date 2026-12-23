// The logic of the GitHub Action (action.yml): runs the scanner on each path and decides whether the job fails.
//
// - BLOCK, INCOMPLETE and every error fail the job, whatever the settings (T-G6, rule 4).
// - The runner obeys commands in the log ("::error::", in the old syntax "##[error]"). Reports quote scanned
//   content, so commands are switched off with a random token while a report is printed (T-G2).
// - On the summary page reports stay inside a code block that their text cannot close (T-G4).
import { main } from '../src/cli/main.ts';
import type { Verdict } from '../src/core/verdict/index.ts';
import { renderText, type ScanReport } from '../src/report/index.ts';

export interface ActionIo {
  readonly log: (text: string) => void;
  readonly summary: (text: string) => void;
  readonly output: (text: string) => void;
  /** Random for every run: scanned content must not be able to guess it. */
  readonly token: string;
}

type FailOn = 'review' | 'change' | 'block';

export interface Inputs {
  readonly paths: readonly string[];
  readonly lock: string;
  readonly online: boolean;
  readonly osv: boolean;
  readonly failOn: FailOn;
}

const RANK: Readonly<Record<Verdict, number>> = { NO_FINDINGS: 0, REVIEW: 1, INCOMPLETE: 2, BLOCK: 3 };
/** GitHub accepts 1 MiB per step; a report longer than this is cut on the summary page, never in the log. */
const SUMMARY_MAX = 100_000;

/** The inputs of action.yml, or a text that says what is wrong with them. */
export function readInputs(env: Readonly<Record<string, string | undefined>>): Inputs | string {
  const get = (name: string): string => (env[`INPUT_${name.toUpperCase()}`] ?? '').trim();
  const paths = get('path')
    .split(/\r?\n/)
    .map((p) => p.trim())
    .filter((p) => p !== '');
  const [lock, online, osv, failOn] = [get('lock'), get('online'), get('osv'), get('fail-on')];
  if (paths.length === 0) return 'The input "path" is empty.';
  for (const [name, value] of [['online', online], ['osv', osv]]) {
    if (value !== 'true' && value !== 'false') return `The input "${name}" must be true or false.`;
  }
  if (failOn !== 'review' && failOn !== 'change' && failOn !== 'block') return 'The input "fail-on" must be review, change or block.';
  if (failOn === 'change' && lock === '') return 'The input "fail-on: change" needs a lock.';
  if (lock !== '' && paths.length > 1) return 'The input "lock" works with a single path; use one step per package.';
  return { paths, lock, online: online === 'true', osv: osv === 'true', failOn };
}

/** A code block whose fence is longer than any run of backticks in the text. */
export function fence(text: string): string {
  const shown = text.length > SUMMARY_MAX ? `${text.slice(0, SUMMARY_MAX)}\n... cut here; the log has the full report.\n` : text;
  const longest = Math.max(2, ...(shown.match(/`+/g) ?? []).map((run) => run.length));
  const marks = '`'.repeat(longest + 1);
  return `${marks}text\n${shown.endsWith('\n') ? shown : `${shown}\n`}${marks}\n`;
}

function passes(report: ScanReport, failOn: FailOn): boolean {
  if (report.verdict === 'NO_FINDINGS') return true;
  if (report.verdict !== 'REVIEW') return false;
  if (failOn === 'block') return true;
  const c = report.changes;
  return failOn === 'change' && c !== undefined && c.changed + c.added + c.removed + c.new_findings === 0;
}

async function scanOne(path: string, inputs: Inputs): Promise<{ text: string; verdict: Verdict; passed: boolean }> {
  let out = '';
  let err = '';
  const args = ['--json', ...(inputs.online ? ['--online'] : []), ...(inputs.osv ? ['--osv'] : []), ...(inputs.lock === '' ? [] : [`--diff=${inputs.lock}`])];
  // After "--" a path that starts with "-" cannot turn into an option.
  await main([...args, '--', path], { out: (t) => (out += t), err: (t) => (err += t), color: false });
  // Without a report the first line says why; the rest is the usage text of the command line.
  if (out === '') return { text: `${err.split('\n', 1)[0] ?? ''}\n`, verdict: 'INCOMPLETE', passed: false };
  const report = JSON.parse(out) as ScanReport;
  return { text: renderText(report, { color: false }), verdict: report.verdict, passed: passes(report, inputs.failOn) };
}

/** Runs the action; true when the job must fail. */
export async function runAction(env: Readonly<Record<string, string | undefined>>, io: ActionIo): Promise<boolean> {
  const inputs = readInputs(env);
  if (typeof inputs === 'string') {
    io.log(`::error title=agent-skill-scanner::${inputs}\n`);
    io.output('verdict=INCOMPLETE\n');
    return true;
  }
  let worst: Verdict = 'NO_FINDINGS';
  let failed = 0;
  for (const path of inputs.paths) {
    const { text, verdict, passed } = await scanOne(path, inputs);
    io.log(`::stop-commands::${io.token}\n${text}\n::${io.token}::\n`);
    io.summary(`### agent-skill-scanner: ${verdict.replace('_', ' ')}\n\n${fence(text)}\n`);
    if (RANK[verdict] > RANK[worst]) worst = verdict;
    if (!passed) failed++;
  }
  io.output(`verdict=${worst}\n`);
  if (failed > 0) io.log(`::error title=agent-skill-scanner::${failed} of ${inputs.paths.length} did not pass; most severe verdict: ${worst.replace('_', ' ')}. See the report in the log.\n`);
  return failed > 0;
}
