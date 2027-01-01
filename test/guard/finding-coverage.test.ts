// Every finding the scanner can produce is exercised by at least one test (CLAUDE.md: a rule is not done
// without a positive test). A new rule or issue code without a test fails here. Negative tests (no false
// alarm on clean code) live next to the positive ones in each module's test file.
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { EXTRACT_ISSUES } from '../../src/core/extract/findings.ts';
import { FAILURE_FINDINGS } from '../../src/core/parse/index.ts';
import { OWN_FINDINGS } from '../../src/core/verdict/index.ts';
import { OSV_ISSUES } from '../../src/fetch/osv.ts';
import { INSTALLED_ISSUES } from '../../src/installed/findings.ts';
import { LOCK_ISSUES } from '../../src/lock/index.ts';
import { RULE_ISSUES } from '../../src/rules/sink.ts';

const TEST_DIR = fileURLToPath(new URL('..', import.meta.url));
const THIS_FILE = fileURLToPath(import.meta.url);

/** All test sources except this one (which names every code and would cover them all). */
function testSources(): string {
  return readdirSync(TEST_DIR, { recursive: true, encoding: 'utf8' })
    .filter((f) => /\.test\.ts$/.test(f))
    .map((f) => join(TEST_DIR, f))
    .filter((f) => f !== THIS_FILE)
    .map((f) => readFileSync(f, 'utf8'))
    .join('\n');
}

describe('every finding code has a test', () => {
  const sources = testSources();
  // Tests may name a code in full ("extract.corrupt") or by the table key it is built from ("corrupt").
  const tables: readonly [string, readonly string[]][] = [
    ['rules', Object.keys(RULE_ISSUES)],
    ['extract', Object.keys(EXTRACT_ISSUES)],
    ['parse', Object.keys(FAILURE_FINDINGS)],
    ['verdict', Object.keys(OWN_FINDINGS)],
    ['osv', Object.keys(OSV_ISSUES)],
    ['lock', Object.keys(LOCK_ISSUES)],
    ['installed', Object.keys(INSTALLED_ISSUES)],
  ];

  it.each(tables)('%s', (prefix, codes) => {
    expect(codes.length).toBeGreaterThan(0);
    const quoted = (s: string): boolean => sources.includes(`'${s}'`) || sources.includes(`"${s}"`) || sources.includes(`\`${s}\``);
    const missing = codes.filter((code) => !quoted(code) && !quoted(`${prefix}.${code}`));
    expect(missing).toEqual([]);
  });
});
