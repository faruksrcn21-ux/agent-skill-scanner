// T-H5: the scanner scans its own package, exactly as it would be published (npm pack), and compares the result
// with a reviewed baseline (self-scan.baseline.json). The run fails when:
//   - a finding is not in the baseline (new code that looks like what we detect: review it),
//   - a baseline entry is no longer found (remove it, so the baseline never hides a future finding),
//   - a baseline entry has no reason yet,
//   - any finding is INCOMPLETE: our own package must always be fully analyzable,
//   - the package contains a compiled file without a matching source file (a stale build).
// Usage: npm run self-scan           check
//        npm run self-scan -- --write add new findings to the baseline with a TODO reason, for review
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const BASELINE = join(ROOT, 'self-scan.baseline.json');
const TODO = 'TODO: explain why this finding is expected';
const say = (text) => process.stdout.write(`${text}\n`);

function fail(text) {
  process.stderr.write(`self-scan: ${text}\n`);
  process.exit(1);
}

function pack(dir) {
  // npm sets npm_execpath when this runs through `npm run`; calling it with node avoids a shell.
  const npm = process.env.npm_execpath;
  if (npm === undefined) fail('run this through "npm run self-scan".');
  const out = spawnSync(process.execPath, [npm, 'pack', '--json', '--pack-destination', dir], { cwd: ROOT, encoding: 'utf8' });
  if (out.status !== 0) fail(`npm pack failed:\n${out.stderr}`);
  const [info] = JSON.parse(out.stdout);
  const stale = info.files
    .map((f) => f.path)
    .filter((p) => p.startsWith('dist/') && p.endsWith('.js'))
    .filter((p) => !existsSync(join(ROOT, 'src', `${p.slice('dist/'.length, -'.js'.length)}.ts`)));
  if (stale.length > 0) fail(`the package contains compiled files without a source file:\n${stale.join('\n')}`);
  return join(dir, info.filename);
}

function scan(tarball) {
  const bin = join(ROOT, 'dist', 'cli', 'bin.js');
  if (!existsSync(bin)) fail('dist/ is missing; run "npm run build" first.');
  const out = spawnSync(process.execPath, [bin, '--json', tarball], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  if (![0, 1, 2, 3].includes(out.status)) fail(`the scanner exited with ${out.status}:\n${out.stderr}`);
  return JSON.parse(out.stdout);
}

const keyOf = (f) => `${f.code}  ${f.location ?? ''}`;

const dir = mkdtempSync(join(tmpdir(), 'self-scan-'));
try {
  const report = scan(pack(dir));
  const found = new Map();
  for (const f of report.findings) {
    const entry = { code: f.code, location: f.location?.untrusted_path ?? '', severity: f.severity };
    found.set(keyOf(entry), entry);
  }
  say(`verdict ${report.verdict}: ${report.counts.block} block, ${report.counts.incomplete} incomplete, ${report.counts.review} review`);

  const incomplete = [...found.values()].filter((f) => f.severity === 'incomplete');
  if (incomplete.length > 0) fail(`part of our own package was not analyzed:\n${incomplete.map(keyOf).join('\n')}`);

  const baseline = existsSync(BASELINE) ? JSON.parse(readFileSync(BASELINE, 'utf8')) : { findings: [] };
  const known = new Map(baseline.findings.map((b) => [keyOf(b), b]));

  if (process.argv.includes('--write')) {
    const findings = [...found.values()]
      .map((f) => ({ code: f.code, location: f.location, reason: known.get(keyOf(f))?.reason ?? TODO }))
      .sort((a, b) => keyOf(a).localeCompare(keyOf(b)));
    writeFileSync(BASELINE, `${JSON.stringify({ ...baseline, findings }, null, 2)}\n`);
    say(`wrote ${findings.length} entries to self-scan.baseline.json; review every "${TODO}".`);
  }

  const added = [...found.keys()].filter((k) => !known.has(k));
  const gone = [...known.keys()].filter((k) => !found.has(k));
  const unreviewed = baseline.findings.filter((b) => !b.reason || b.reason === TODO).map(keyOf);
  const problems = [
    ...added.map((k) => `new finding, not in the baseline: ${k}`),
    ...(process.argv.includes('--write') ? [] : gone.map((k) => `baseline entry no longer found, remove it: ${k}`)),
    ...unreviewed.map((k) => `baseline entry without a reason: ${k}`),
  ];
  if (process.argv.includes('--write')) process.exit(0);
  if (problems.length > 0) fail(problems.join('\n'));
  say(`${found.size} findings, all in the reviewed baseline.`);
} finally {
  rmSync(dir, { recursive: true, force: true });
}
