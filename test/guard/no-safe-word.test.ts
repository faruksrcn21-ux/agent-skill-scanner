// Rule 5: no text we write ever calls a package "safe" or "clean". Checks every fixed message the scanner can
// print: finding messages of every layer, verdict labels, report notes and the CLI's own texts.
import { describe, expect, it } from 'vitest';
import { INTERNAL_ERROR, LOCK_INSIDE, NO_LOCK, NOT_INSTALLED, USAGE } from '../../src/cli/main.ts';
import { EXTRACT_ISSUES } from '../../src/core/extract/findings.ts';
import { FAILURE_FINDINGS } from '../../src/core/parse/index.ts';
import { UNTRUSTED_LABEL } from '../../src/core/sanitize/index.ts';
import { decide, OWN_FINDINGS, VERDICT_LABELS } from '../../src/core/verdict/index.ts';
import { buildReport, renderJson, renderText } from '../../src/report/index.ts';
import { INSTALLED_ISSUES } from '../../src/installed/findings.ts';
import { LOCK_ISSUES } from '../../src/lock/index.ts';
import { RULE_ISSUES } from '../../src/rules/index.ts';

const FORBIDDEN = /\b(?:safe|clean)\b/i;

const texts = (): [string, string][] => [
  ...Object.entries(EXTRACT_ISSUES).map(([k, v]): [string, string] => [`extract.${k}`, v[2]]),
  ...Object.entries(FAILURE_FINDINGS).map(([k, v]): [string, string] => [`parse.${k}`, v[1]]),
  ...Object.entries(RULE_ISSUES).map(([k, v]): [string, string] => [k, v[2]]),
  ...Object.entries(LOCK_ISSUES).map(([k, v]): [string, string] => [`lock.${k}`, v[2]]),
  ...Object.entries(INSTALLED_ISSUES).map(([k, v]): [string, string] => [`installed.${k}`, v[2]]),
  ...Object.entries(OWN_FINDINGS).map(([k, v]): [string, string] => [`verdict.${k}`, v]),
  ...Object.entries(VERDICT_LABELS).map(([k, v]): [string, string] => [`label.${k}`, v]),
  ['usage', USAGE],
  ['internal error', INTERNAL_ERROR],
  ['lock inside', LOCK_INSIDE],
  ['no lock', NO_LOCK],
  ['not installed', NOT_INSTALLED],
  ['untrusted label', UNTRUSTED_LABEL],
];

describe('rule 5: never "safe"', () => {
  it('the check itself catches the words', () => {
    expect(FORBIDDEN.test('This package is safe.')).toBe(true);
    expect(FORBIDDEN.test('Looks CLEAN')).toBe(true);
    expect(FORBIDDEN.test('No findings at this analysis depth.')).toBe(false);
  });

  it.each(texts())('%s', (_, text) => {
    expect(text).not.toMatch(FORBIDDEN);
  });

  it('reports with no findings say neither word', () => {
    const report = buildReport(decide([{ layer: 'rules', findings: [], complete: true }]), { path: 'pkg', kind: 'directory' });
    expect(renderText(report, { color: false })).not.toMatch(FORBIDDEN);
    expect(renderJson(report)).not.toMatch(FORBIDDEN);
  });
});
