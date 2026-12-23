// Entry point of the GitHub Action. GitHub starts it with its own Node 24, so the Node version that the
// workflow uses for its project does not matter and is not changed. Any failure fails the job (T-G6).
import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { appendFileSync } from 'node:fs';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));

/**
 * Installs the scanner's own three dependencies: the versions and hashes of package-lock.json, without install
 * scripts (T-H1). It runs in the folder of the action, never in the workspace, whose .npmrc or npm.cmd would
 * otherwise be used.
 */
function install(): void {
  const args = ['ci', '--omit=dev', '--ignore-scripts', '--no-audit', '--no-fund'];
  // npm is a .cmd file on Windows, which only starts through a shell; the arguments are fixed.
  const windows = process.platform === 'win32';
  const done = windows
    ? spawnSync(`npm ${args.join(' ')}`, { cwd: ROOT, encoding: 'utf8', shell: true })
    : spawnSync('npm', args, { cwd: ROOT, encoding: 'utf8' });
  if (done.status !== 0) throw new Error('install');
}

const append = (file: string | undefined, text: string): void => {
  if (file !== undefined && file !== '') appendFileSync(file, text);
};

process.exitCode = 3;
try {
  install();
  const { runAction } = await import('./run.ts'); // only now are its dependencies there
  const failed = await runAction(process.env, {
    log: (text) => process.stdout.write(text),
    summary: (text) => append(process.env['GITHUB_STEP_SUMMARY'], text),
    output: (text) => append(process.env['GITHUB_OUTPUT'], text),
    token: randomUUID(),
  });
  process.exitCode = failed ? 1 : 0;
} catch {
  process.stdout.write('::error title=agent-skill-scanner::INCOMPLETE: the scanner could not be installed or did not finish.\n');
  append(process.env['GITHUB_OUTPUT'], 'verdict=INCOMPLETE\n');
}
