// Reports (T-G1, T-G2, T-G5, rule 5): every quote of scanned content is sanitized, truncated, masked and
// labelled; our own colors are the only escape sequences that ever reach a terminal.
import { describe, expect, it } from 'vitest';
import { EXCERPT_MAX_LENGTH, UNTRUSTED_LABEL } from '../../src/core/sanitize/index.ts';
import type { Finding } from '../../src/core/types.ts';
import { decide } from '../../src/core/verdict/index.ts';
import { buildReport, renderJson, renderText, TOOL_NAME, TOOL_VERSION } from '../../src/report/index.ts';
import { fake } from '../helpers/fake-secrets.ts';

const finding = (over: Partial<Finding> = {}): Finding => ({
  code: 'js.eval-dynamic',
  threatId: 'T-E2',
  severity: 'block',
  message: 'Code built at run time is executed.',
  untrustedLocation: 'lib/run.js',
  line: 3,
  untrustedExcerpt: 'eval(code)',
  ...over,
});
const report = (findings: Finding[], complete = true) =>
  buildReport(decide([{ layer: 'rules', findings, complete }]), { path: './pkg', kind: 'directory' });

// Raw control characters that must never appear in any output.
// eslint-disable-next-line no-control-regex
const RAW_CONTROL = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\u2028\u2029]/u;
const HOSTILE = '\u001b[2J\u001b]0;pwned\u0007\r\u202eNO FINDINGS\u2028\u2066x';

describe('buildReport', () => {
  it('carries the verdict, exit code, counts and tool identity', () => {
    const r = report([finding(), finding({ severity: 'review', code: 'md.hidden-comment' })]);
    expect(r).toMatchObject({
      schema_version: 1,
      tool: { name: TOOL_NAME, version: TOOL_VERSION },
      target: { path: './pkg', kind: 'directory' },
      verdict: 'BLOCK',
      exit_code: 2,
      counts: { block: 1, review: 1, incomplete: 0 },
    });
    expect(r.findings[0]).toEqual({
      code: 'js.eval-dynamic',
      threat_id: 'T-E2',
      severity: 'block',
      layer: 'rules',
      message: 'Code built at run time is executed.',
      location: { untrusted_path: 'lib/run.js', truncated: false, line: 3 },
      excerpt: { untrusted_excerpt: 'eval(code)', truncated: false, label: UNTRUSTED_LABEL },
    });
  });

  it('keeps every finding, in decision order', () => {
    const findings = Array.from({ length: 300 }, (_, i) => finding({ code: `js.eval-dynamic`, line: i + 1 }));
    expect(report(findings).findings.map((f) => f.location?.line)).toEqual(findings.map((f) => f.line));
  });

  it('truncates excerpts to the excerpt limit and long locations too (T-G1)', () => {
    const r = report([finding({ untrustedExcerpt: 'x'.repeat(500), untrustedLocation: `${'d/'.repeat(500)}f.js` })]);
    const [f] = r.findings;
    expect([...(f?.excerpt?.untrusted_excerpt ?? '')].length).toBeLessThanOrEqual(EXCERPT_MAX_LENGTH);
    expect(f?.excerpt?.truncated).toBe(true);
    expect([...(f?.location?.untrusted_path ?? '')].length).toBeLessThanOrEqual(200);
    expect(f?.location?.truncated).toBe(true);
  });

  it('masks secrets in excerpts and locations (T-G5)', () => {
    const r = report([finding({ untrustedExcerpt: `key = "${fake.openai()}"`, untrustedLocation: `config/${fake.github()}.json` })]);
    const json = renderJson(r);
    expect(json).not.toContain(fake.openai());
    expect(json).not.toContain(fake.github());
  });

  it('omits location and excerpt when the finding has none', () => {
    const r = report([{ code: 'rules.budget-exhausted', threatId: 'T-B6', severity: 'incomplete', message: 'Out of time.' }]);
    expect(r.findings[0]).not.toHaveProperty('location');
    expect(r.findings[0]).not.toHaveProperty('excerpt');
  });

  it('reports a fail-closed verdict when a layer did not finish (T-G6)', () => {
    expect(report([], false)).toMatchObject({ verdict: 'INCOMPLETE', exit_code: 3 });
  });
});

// T-E15: a reader must see at once whether a BLOCK comes from a dangerous pattern or from risky behavior the
// description leaves out. The split explains the verdict; it never lowers it (rule 4).
describe('why a package is blocked (T-E15)', () => {
  const undeclared = (over: Partial<Finding> = {}) =>
    finding({ code: 'claims.undeclared-persistence', threatId: 'T-E15', message: 'Sets up persistence nobody mentioned.', ...over });

  it('names undeclared behavior, says what to do, and keeps the verdict and exit code', () => {
    const r = report([undeclared()]);
    expect(r).toMatchObject({ verdict: 'BLOCK', exit_code: 2, block_reasons: ['undeclared-behavior'] });
    const out = renderText(r, { color: false });
    expect(out).toContain('Verdict:  BLOCK (high-severity findings: do not install)');
    expect(out).toContain('Why:      undeclared behavior (1)');
    expect(out).toContain('does not mention');
    expect(out).toContain('real malware');
    expect(out).toContain('ask the author');
  });

  it('names a dangerous pattern without the advice about descriptions', () => {
    const r = report([finding()]);
    expect(r.block_reasons).toEqual(['dangerous-pattern']);
    const out = renderText(r, { color: false });
    expect(out).toContain('Why:      dangerous pattern (1)');
    expect(out).not.toContain('undeclared behavior');
    expect(out).not.toContain('ask the author');
  });

  it('puts the dangerous pattern first when both are there, whatever the order of the findings', () => {
    const r = report([undeclared(), undeclared({ code: 'claims.undeclared-secrets' }), finding()]);
    expect(r.block_reasons).toEqual(['dangerous-pattern', 'undeclared-behavior']);
    expect(renderText(r, { color: false })).toContain('Why:      dangerous pattern (1), undeclared behavior (2)');
  });

  it('counts a block of an unknown kind as a dangerous pattern', () => {
    expect(report([finding({ code: 'extract.path-traversal' })]).block_reasons).toEqual(['dangerous-pattern']);
    expect(report([finding({ code: 'something.new' })]).block_reasons).toEqual(['dangerous-pattern']);
  });

  it('gives no reason when nothing blocks', () => {
    const r = report([undeclared({ severity: 'review', code: 'claims.undeclared-network' })]);
    expect(r).toMatchObject({ verdict: 'REVIEW', block_reasons: [] });
    expect(renderText(r, { color: false })).not.toContain('Why:');
  });

  it('never calls undeclared behavior harmless', () => {
    expect(renderText(report([undeclared()]), { color: false })).not.toMatch(/\b(?:safe|clean|harmless|legitimate|false alarm)\b/i);
  });
});

describe('renderJson', () => {
  it('is valid JSON with no raw control, bidi or line separator characters (T-G2)', () => {
    const r = report([finding({ untrustedExcerpt: HOSTILE, untrustedLocation: HOSTILE })]);
    const json = renderJson(r);
    expect(json.replaceAll('\n', '')).not.toMatch(RAW_CONTROL); // newlines come only from pretty-printing
    expect(JSON.parse(json)).toEqual(r);
  });

  it('makes a hostile target path visible too', () => {
    const r = buildReport(decide([{ layer: 'rules', findings: [], complete: true }]), { path: `a${HOSTILE}`, kind: null });
    expect(renderJson(r).replaceAll('\n', '')).not.toMatch(RAW_CONTROL);
  });
});

describe('renderText', () => {
  it('shows the verdict, counts and each finding with location and quoted excerpt', () => {
    const out = renderText(report([finding(), finding({ severity: 'review', code: 'md.hidden-comment', line: 9 })]), { color: false });
    expect(out).toContain('Verdict:  BLOCK (high-severity findings: do not install)');
    expect(out).toContain('Findings: 1 block, 0 incomplete, 1 review');
    expect(out).toContain('[block] T-E2 js.eval-dynamic (rules)');
    expect(out).toContain('  at lib/run.js:3');
    expect(out).toContain('  untrusted excerpt: "eval(code)"');
    expect(out).toContain(UNTRUSTED_LABEL);
  });

  it('lists block findings first, then incomplete, then review', () => {
    const out = renderText(
      report([
        finding({ severity: 'review', code: 'a.review' }),
        finding({ severity: 'incomplete', code: 'b.incomplete' }),
        finding({ severity: 'block', code: 'c.block' }),
      ]),
      { color: false },
    );
    const order = ['c.block', 'b.incomplete', 'a.review'].map((c) => out.indexOf(c));
    expect(order).toEqual([...order].sort((a, b) => a - b));
  });

  it('says what NO FINDINGS means and never more', () => {
    const out = renderText(report([]), { color: false });
    expect(out).toContain('NO FINDINGS (at this analysis depth)');
    expect(out).toContain('This is not a guarantee');
    expect(out.toLowerCase()).not.toMatch(/\bsafe\b|\bclean\b/);
  });

  it('never lets scanned content reach the terminal as escape sequences (T-G2)', () => {
    const out = renderText(report([finding({ untrustedExcerpt: HOSTILE, untrustedLocation: HOSTILE, code: 'x.y' })]), { color: true });
    // Our own SGR color codes are the only escapes; scanned content shows them as visible symbols.
    // eslint-disable-next-line no-control-regex -- matching our own escape codes is the point
    const withoutOwnColors = out.replace(/\u001b\[[0-9;]*m/gu, '');
    expect(withoutOwnColors.replaceAll('\n', '')).not.toMatch(RAW_CONTROL);
    expect(out).not.toContain('\u001b[2J');
    expect(out).not.toContain('\u001b]0;');
  });

  it('adds color only when asked', () => {
    expect(renderText(report([finding()]), { color: false })).not.toContain('\u001b');
    expect(renderText(report([finding()]), { color: true })).toContain('\u001b[');
  });
});
