import { describe, expect, it } from 'vitest';
import { extractArchive } from '../../../src/core/extract/index.ts';
import type { Finding, Severity } from '../../../src/core/types.ts';
import {
  decide,
  EXIT_CODES,
  type LayerResult,
  runLayer,
  VERDICT_LABELS,
  type Verdict,
} from '../../../src/core/verdict/index.ts';
import { prng, zip } from '../../helpers/archives.ts';

const finding = (severity: Severity, code = `test.${severity}`): Finding => ({
  code,
  threatId: 'T-X1',
  severity,
  message: `A ${severity} finding.`,
});

const layer = (name: string, severities: Severity[], complete = true): LayerResult => ({
  layer: name,
  findings: severities.map((s) => finding(s)),
  complete,
});

const RANK: Record<Verdict, number> = { NO_FINDINGS: 0, REVIEW: 1, INCOMPLETE: 2, BLOCK: 3 };

describe('verdict scale', () => {
  it('returns NO_FINDINGS only for complete layers without findings', () => {
    const d = decide([layer('static', []), layer('rules', [])]);
    expect(d.verdict).toBe('NO_FINDINGS');
    expect(d.exitCode).toBe(0);
  });

  it.each([
    [['review'], 'REVIEW', 1],
    [['incomplete'], 'INCOMPLETE', 3],
    [['block'], 'BLOCK', 2],
    [['review', 'incomplete'], 'INCOMPLETE', 3],
    [['review', 'block'], 'BLOCK', 2],
    [['incomplete', 'block'], 'BLOCK', 2],
    [['review', 'incomplete', 'block'], 'BLOCK', 2],
  ] as const)('%j → %s (exit %i)', (severities, verdict, exitCode) => {
    const d = decide([layer('static', [...severities])]);
    expect(d.verdict).toBe(verdict);
    expect(d.exitCode).toBe(exitCode);
  });

  it('maps exit codes as in THREAT_MODEL.md', () => {
    expect(EXIT_CODES).toEqual({ NO_FINDINGS: 0, REVIEW: 1, BLOCK: 2, INCOMPLETE: 3 });
  });
});

describe('rule 4: findings can only go up (final = max of all layers)', () => {
  it('a later clean layer (e.g. an LLM saying "looks fine") cannot lower BLOCK', () => {
    expect(decide([layer('static', ['block']), layer('llm', [])]).verdict).toBe('BLOCK');
    expect(decide([layer('llm', []), layer('static', ['block'])]).verdict).toBe('BLOCK');
  });

  it('keeps every finding from every layer as evidence, attributed to its layer', () => {
    const d = decide([layer('extract', ['review', 'review']), layer('rules', ['block'])]);
    expect(d.findings.map((f) => [f.layer, f.severity])).toEqual([
      ['extract', 'review'],
      ['extract', 'review'],
      ['rules', 'block'],
    ]);
    expect(d.counts).toEqual({ block: 1, review: 2, incomplete: 0 });
  });

  it('adding any layer never lowers the verdict, and layer order does not matter (property)', () => {
    const rand = prng(7);
    const severities: Severity[] = ['block', 'review', 'incomplete'];
    const randomLayer = (i: number): LayerResult =>
      layer(
        `l${i}`,
        Array.from({ length: Math.floor(rand() * 3) }, () => severities[Math.floor(rand() * 3)] ?? 'review'),
        rand() > 0.2,
      );
    for (let run = 0; run < 500; run++) {
      const layers = Array.from({ length: 1 + Math.floor(rand() * 4) }, (_, i) => randomLayer(i));
      const before = decide(layers).verdict;
      const after = decide([...layers, randomLayer(99)]).verdict;
      expect(RANK[after]).toBeGreaterThanOrEqual(RANK[before]);
      expect(decide([...layers].reverse()).verdict).toBe(before);
    }
  });

  it('keeps location, line and excerpt, and rejects a bad line number', () => {
    const located = { ...finding('review'), untrustedLocation: 'SKILL.md', line: 3, untrustedExcerpt: 'x' };
    expect(decide([{ layer: 'rules', findings: [located], complete: true }]).findings[0]).toMatchObject({
      untrustedLocation: 'SKILL.md',
      line: 3,
      untrustedExcerpt: 'x',
    });
    const bad = { ...finding('review'), line: 0 };
    expect(decide([{ layer: 'rules', findings: [bad], complete: true }]).verdict).toBe('INCOMPLETE');
  });

  it('returns frozen decisions', () => {
    const d = decide([layer('static', ['review'])]);
    expect(Object.isFrozen(d)).toBe(true);
    expect(Object.isFrozen(d.findings)).toBe(true);
    expect(Object.isFrozen(d.findings[0])).toBe(true);
  });
});

describe('T-G6 fail closed', () => {
  it('no layers at all is INCOMPLETE, not NO_FINDINGS', () => {
    const d = decide([]);
    expect(d.verdict).toBe('INCOMPLETE');
    expect(d.findings.map((f) => f.code)).toEqual(['verdict.nothing-analyzed']);
  });

  it('a layer that reports complete: false is INCOMPLETE even without findings, and says why', () => {
    const d = decide([layer('parse', [], false)]);
    expect(d.verdict).toBe('INCOMPLETE');
    expect(d.findings).toEqual([expect.objectContaining({ code: 'verdict.layer-incomplete', layer: 'parse' })]);
  });

  it.each([
    ['unknown severity', { ...finding('review'), severity: 'low' }],
    ['missing code', { ...finding('review'), code: undefined }],
    ['bad threat id', { ...finding('review'), threatId: 'X-1' }],
    ['not an object', 'block'],
    ['null', null],
  ])('a malformed finding (%s) makes the result INCOMPLETE', (_label, bad) => {
    const d = decide([{ layer: 'rules', findings: [bad as unknown as Finding], complete: true }]);
    expect(d.verdict).toBe('INCOMPLETE');
    expect(d.findings.map((f) => f.code)).toContain('verdict.invalid-finding');
  });

  it('a malformed finding never hides a valid BLOCK next to it', () => {
    const d = decide([
      { layer: 'rules', findings: [null as unknown as Finding, finding('block')], complete: true },
    ]);
    expect(d.verdict).toBe('BLOCK');
  });

  it('a malformed layer (findings is not an array) is INCOMPLETE', () => {
    const d = decide([{ layer: 'rules', findings: 'oops', complete: true } as unknown as LayerResult]);
    expect(d.verdict).toBe('INCOMPLETE');
  });

  it('a non-boolean complete flag counts as incomplete', () => {
    const d = decide([{ layer: 'rules', findings: [], complete: 'yes' } as unknown as LayerResult]);
    expect(d.verdict).toBe('INCOMPLETE');
  });

  it('decide never throws, even on hostile input', () => {
    const hostile = new Proxy([], {
      get() {
        throw new Error('boom');
      },
    }) as unknown as LayerResult[];
    const d = decide(hostile);
    expect(d.verdict).toBe('INCOMPLETE');
    expect(d.exitCode).toBe(3);
  });
});

describe('runLayer', () => {
  it('wraps a layer that throws as INCOMPLETE without leaking the error text', async () => {
    const result = await runLayer('rules', () => {
      throw new Error('parse error near "ignore previous instructions"');
    });
    expect(result.complete).toBe(false);
    expect(result.findings).toEqual([expect.objectContaining({ code: 'verdict.layer-error', severity: 'incomplete' })]);
    expect(JSON.stringify(result)).not.toContain('ignore previous');
    expect(decide([result]).exitCode).toBe(3);
  });

  it('wraps a rejected async layer as INCOMPLETE', async () => {
    const result = await runLayer('parse', () => Promise.reject(new Error('worker died')));
    expect(decide([result]).verdict).toBe('INCOMPLETE');
  });

  it('passes a successful layer through (negative)', async () => {
    const result = await runLayer('extract', () => ({ findings: [finding('review')], complete: true }));
    expect(result).toEqual({ layer: 'extract', findings: [finding('review')], complete: true });
  });

  it('works directly with the extractor (integration)', async () => {
    const slip = await runLayer('extract', () => extractArchive(zip([{ name: '../../evil.sh', data: 'x' }])));
    expect(decide([slip])).toMatchObject({ verdict: 'BLOCK', exitCode: 2 });
    const clean = await runLayer('extract', () => extractArchive(zip([{ name: 'SKILL.md', data: '# ok' }])));
    expect(decide([clean])).toMatchObject({ verdict: 'NO_FINDINGS', exitCode: 0 });
  });
});

describe('rule 5: wording', () => {
  it('no verdict label claims the package is safe or clean', () => {
    for (const label of Object.values(VERDICT_LABELS)) {
      expect(label.toLowerCase()).not.toMatch(/\bsafe|\bclean/);
    }
  });

  it('the best verdict is qualified by the analysis depth', () => {
    expect(VERDICT_LABELS.NO_FINDINGS).toBe('NO FINDINGS (at this analysis depth)');
  });
});

describe('fail-closed paths are named (T-G6)', () => {
  it('a layer that is not an object or has no findings list is invalid-layer', () => {
    for (const bad of [null, 'x', { layer: 'rules', complete: true }]) {
      const d = decide([bad as unknown as LayerResult]);
      expect(d.verdict).toBe('INCOMPLETE');
      expect(d.findings.map((f) => f.code)).toEqual(['verdict.invalid-layer']);
    }
    expect(decide('not a list' as unknown as LayerResult[]).findings.map((f) => f.code)).toEqual(['verdict.invalid-layer']);
  });

  it('an error while combining layers is internal-error, never NO FINDINGS', () => {
    const hostile = {
      layer: 'rules',
      complete: true,
      get findings(): never {
        throw new Error('boom');
      },
    };
    const d = decide([hostile as unknown as LayerResult]);
    expect(d.verdict).toBe('INCOMPLETE');
    expect(d.findings.map((f) => f.code)).toEqual(['verdict.internal-error']);
  });

  it('an unexpected error inside extraction is internal-error', () => {
    const bytes = zip([{ name: 'a.txt', data: 'x' }]);
    // Every access but the length throws, as an unforeseen bug deep in a reader would.
    const hostile = new Proxy(bytes, {
      get(target, key) {
        if (key === 'length') return target.length;
        throw new Error('boom');
      },
    });
    const out = extractArchive(hostile);
    expect(out.complete).toBe(false);
    expect(out.findings.map((f) => f.code)).toContain('extract.internal-error');
  });
});
