// T-E13: known malicious packages from OSV, over a fake transport that plays api.osv.dev. No test reaches the
// network; package names are made up.
import { describe, expect, it } from 'vitest';
import type { Transport, TransportResponse } from '../../src/fetch/http.ts';
import { checkOsv, OSV_BATCH_SIZE, OSV_ISSUES, OSV_MAX_DETAILS, OSV_MAX_QUERIES, type OsvOptions } from '../../src/fetch/osv.ts';
import type { Coordinate } from '../../src/rules/coordinates.ts';

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
async function* chunks(data: Uint8Array): AsyncIterable<Uint8Array> {
  yield data;
}
const reply = (status: number, doc?: unknown): TransportResponse => ({
  status,
  location: undefined,
  body: chunks(enc(doc === undefined ? '' : typeof doc === 'string' ? doc : JSON.stringify(doc))),
});

interface Query {
  readonly package: { readonly name: string; readonly ecosystem: string };
  readonly version?: string;
}

/** api.osv.dev: answers each query from `vulns` (by "ecosystem name@version" or "ecosystem name"), details from `details`. */
function osv(
  vulns: Record<string, string[]>,
  details: Record<string, unknown> = {},
): { transport: Transport; batches: Query[][]; detailsAsked: string[]; urls: string[] } {
  const batches: Query[][] = [];
  const detailsAsked: string[] = [];
  const urls: string[] = [];
  const transport: Transport = async (url, _signal, body) => {
    urls.push(url.href);
    if (url.href === 'https://api.osv.dev/v1/querybatch' && body !== undefined) {
      const { queries } = JSON.parse(new TextDecoder().decode(body)) as { queries: Query[] };
      batches.push(queries);
      const results = queries.map((q) => {
        const key = `${q.package.ecosystem} ${q.package.name}${q.version === undefined ? '' : `@${q.version}`}`;
        const ids = vulns[key] ?? [];
        return ids.length === 0 ? {} : { vulns: ids.map((id) => ({ id, modified: '2026-01-01T00:00:00Z' })) };
      });
      return reply(200, { results });
    }
    const m = /^https:\/\/api\.osv\.dev\/v1\/vulns\/(.+)$/.exec(url.href);
    if (m !== null && body === undefined) {
      detailsAsked.push(m[1] ?? '');
      const doc = details[m[1] ?? ''];
      return doc === undefined ? reply(404) : reply(200, doc);
    }
    return reply(500);
  };
  return { transport, batches, detailsAsked, urls };
}

const opts = (transport: Transport): OsvOptions => ({ timeoutMs: 5_000, transport });
const npm = (name: string, version?: string, path = 'package.json'): Coordinate =>
  version === undefined ? { ecosystem: 'npm', name, path } : { ecosystem: 'npm', name, version, path };
const pypi = (name: string, version?: string, path = 'requirements.txt'): Coordinate =>
  version === undefined ? { ecosystem: 'PyPI', name, path } : { ecosystem: 'PyPI', name, version, path };
const codes = (r: { findings: readonly { code: string }[] }): string[] => r.findings.map((f) => f.code);

/** A MAL advisory for every version of one package. */
const wholePackage = (id: string, ecosystem: string, name: string) => ({
  id,
  affected: [{ package: { ecosystem, name }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] }],
});

describe('checkOsv', () => {
  it('sends nothing once the time is up', async () => {
    const { transport, urls } = osv({});
    const r = await checkOsv([npm('a', '1.0.0')], { timeoutMs: 0, transport });
    expect(codes(r)).toEqual(['osv.failed']);
    expect(urls).toEqual([]);
  });

  it('shows a PyPI version with == and keeps the npm and PyPI advisories apart', async () => {
    const { transport } = osv(
      { 'PyPI py-lib@1.0': ['MAL-2026-111'], 'npm same-name': ['MAL-2026-112'] },
      { 'MAL-2026-112': wholePackage('MAL-2026-112', 'PyPI', 'same-name') },
    );
    const r = await checkOsv([pypi('py-lib', '1.0'), npm('same-name')], opts(transport));
    expect(r.findings.map((f) => f.untrustedExcerpt)).toEqual(['py-lib==1.0 (MAL-2026-111)']);
  });

  it('sends nothing when there is nothing to look up', async () => {
    const { transport, urls } = osv({});
    expect(await checkOsv([], opts(transport))).toEqual({ findings: [], complete: true });
    expect(urls).toEqual([]);
  });

  it('blocks a package whose exact version has a MAL advisory', async () => {
    const { transport, batches, detailsAsked } = osv({ 'npm evil-dep@1.0.1': ['MAL-2026-101'] });
    const r = await checkOsv([npm('evil-dep', '1.0.1', 'pkg/package-lock.json'), npm('fine-dep', '2.0.0')], opts(transport));
    expect(r.complete).toBe(true);
    expect(r.findings).toEqual([
      expect.objectContaining({
        code: 'osv.malicious-package',
        severity: 'block',
        threatId: 'T-E13',
        untrustedLocation: 'pkg/package-lock.json',
        untrustedExcerpt: 'evil-dep@1.0.1 (MAL-2026-101)',
      }),
    ]);
    expect(batches).toEqual([
      [
        { package: { name: 'evil-dep', ecosystem: 'npm' }, version: '1.0.1' },
        { package: { name: 'fine-dep', ecosystem: 'npm' }, version: '2.0.0' },
      ],
    ]);
    expect(detailsAsked).toEqual([]);
  });

  it('ignores advisories that are not MAL: a known vulnerability is not malware', async () => {
    const { transport } = osv({ 'PyPI old-lib@1.0': ['GHSA-xxxx-xxxx-xxxx', 'PYSEC-2020-1'] });
    expect(await checkOsv([pypi('old-lib', '1.0')], opts(transport))).toEqual({ findings: [], complete: true });
  });

  it('blocks a package read without a version only when every version of it is malicious', async () => {
    const { transport, batches, detailsAsked } = osv(
      { 'npm all-bad': ['MAL-2026-201'], 'npm hijacked': ['MAL-2026-202'], 'PyPI py-bad': ['MAL-2026-203'] },
      {
        'MAL-2026-201': wholePackage('MAL-2026-201', 'npm', 'all-bad'),
        // A popular package of which a few versions were hijacked: a range does not say they are installed.
        'MAL-2026-202': { id: 'MAL-2026-202', affected: [{ package: { ecosystem: 'npm', name: 'hijacked' }, versions: ['4.4.2'] }] },
        'MAL-2026-203': wholePackage('MAL-2026-203', 'PyPI', 'py_bad'),
      },
    );
    const r = await checkOsv([npm('all-bad'), npm('hijacked'), pypi('py-bad')], opts(transport));
    expect(r.findings.map((f) => f.untrustedExcerpt)).toEqual(['all-bad (MAL-2026-201)', 'py-bad (MAL-2026-203)']);
    expect(codes(r)).toEqual(['osv.malicious-package', 'osv.malicious-package']);
    expect(batches[0]).toEqual([
      { package: { name: 'all-bad', ecosystem: 'npm' } },
      { package: { name: 'hijacked', ecosystem: 'npm' } },
      { package: { name: 'py-bad', ecosystem: 'PyPI' } },
    ]);
    expect(detailsAsked).toEqual(['MAL-2026-201', 'MAL-2026-202', 'MAL-2026-203']);
  });

  it.each([
    ['a fixed version', { introduced: '0' }, { fixed: '1.0.1' }],
    ['a last affected version', { introduced: '0' }, { last_affected: '1.0.0' }],
    ['a later start', { introduced: '2.0.0' }, undefined],
  ])('does not take a range with %s for every version', async (_name, first, second) => {
    const events = second === undefined ? [first] : [first, second];
    const { transport } = osv(
      { 'npm partly': ['MAL-2026-301'] },
      { 'MAL-2026-301': { id: 'MAL-2026-301', affected: [{ package: { ecosystem: 'npm', name: 'partly' }, ranges: [{ type: 'SEMVER', events }] }] } },
    );
    expect((await checkOsv([npm('partly')], opts(transport))).findings).toEqual([]);
  });

  it('skips a withdrawn advisory and one about another package', async () => {
    const { transport } = osv(
      { 'npm a-dep': ['MAL-2026-401', 'MAL-2026-402'] },
      {
        'MAL-2026-401': { ...wholePackage('MAL-2026-401', 'npm', 'a-dep'), withdrawn: '2026-02-01T00:00:00Z' },
        'MAL-2026-402': wholePackage('MAL-2026-402', 'npm', 'other-dep'),
      },
    );
    expect(await checkOsv([npm('a-dep')], opts(transport))).toEqual({ findings: [], complete: true });
  });

  it('asks for the details of one advisory once', async () => {
    const { transport, detailsAsked } = osv(
      { 'npm twin-a': ['MAL-2026-501'], 'npm twin-b': ['MAL-2026-501'] },
      {
        'MAL-2026-501': {
          id: 'MAL-2026-501',
          affected: ['twin-a', 'twin-b'].map((name) => ({ package: { ecosystem: 'npm', name }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] })),
        },
      },
    );
    expect((await checkOsv([npm('twin-a'), npm('twin-b')], opts(transport))).findings).toHaveLength(2);
    expect(detailsAsked).toEqual(['MAL-2026-501']);
  });

  it(`sends at most ${OSV_BATCH_SIZE} queries in one request`, async () => {
    const { transport, batches } = osv({});
    const many = Array.from({ length: OSV_BATCH_SIZE + 1 }, (_, i) => npm(`dep-${i}`, '1.0.0'));
    expect(await checkOsv(many, opts(transport))).toEqual({ findings: [], complete: true });
    expect(batches.map((b) => b.length)).toEqual([OSV_BATCH_SIZE, 1]);
  });

  it(`looks up at most ${OSV_MAX_QUERIES} packages and says the rest were not checked`, async () => {
    const { transport, batches } = osv({});
    const many = Array.from({ length: OSV_MAX_QUERIES + 1 }, (_, i) => npm(`dep-${i}`, '1.0.0'));
    const r = await checkOsv(many, opts(transport));
    expect(codes(r)).toEqual(['osv.too-many']);
    expect(r.complete).toBe(false);
    expect(batches.flat()).toHaveLength(OSV_MAX_QUERIES);
  });

  it(`asks for at most ${OSV_MAX_DETAILS} advisories and says the rest were not checked`, async () => {
    const vulns: Record<string, string[]> = {};
    const details: Record<string, unknown> = {};
    const coords: Coordinate[] = [];
    for (let i = 0; i <= OSV_MAX_DETAILS; i++) {
      const id = `MAL-2026-${1000 + i}`;
      vulns[`npm d-${i}`] = [id];
      details[id] = { id, affected: [{ package: { ecosystem: 'npm', name: `d-${i}` }, versions: ['1.0.0'] }] };
      coords.push(npm(`d-${i}`));
    }
    const { transport, detailsAsked } = osv(vulns, details);
    const r = await checkOsv(coords, opts(transport));
    expect(codes(r)).toEqual(['osv.too-many']);
    expect(detailsAsked).toHaveLength(OSV_MAX_DETAILS);
  });

  it('says not every advisory was read when OSV pages an answer', async () => {
    const transport: Transport = async () => reply(200, { results: [{ vulns: [{ id: 'GHSA-a' }], next_page_token: 'x' }] });
    const r = await checkOsv([npm('paged', '1.0.0')], opts(transport));
    expect(codes(r)).toEqual(['osv.too-many']);
    expect(r.complete).toBe(false);
  });

  it.each([
    ['an HTTP error', () => reply(503)],
    ['a network error', () => Promise.reject(new Error('reset'))],
  ])('is INCOMPLETE on %s, never NO FINDINGS (T-G6)', async (_name, answer) => {
    const r = await checkOsv([npm('a', '1.0.0')], opts(async () => answer()));
    expect(codes(r)).toEqual(['osv.failed']);
    expect(r.complete).toBe(false);
  });

  it.each([
    ['not JSON', 'not json'],
    ['no results', {}],
    ['too few results', { results: [] }],
    ['more results than queries', { results: [{}, {}] }],
    ['a result that is not an object', { results: [1] }],
    ['vulns that are not a list', { results: [{ vulns: 'MAL-2026-1' }] }],
    ['an advisory without an id', { results: [{ vulns: [{}] }] }],
    ['a MAL id that is not one', { results: [{ vulns: [{ id: 'MAL-../../x' }] }] }],
  ])('is INCOMPLETE on an answer with %s', async (_name, doc) => {
    const r = await checkOsv([npm('a')], opts(async () => reply(200, doc)));
    expect(codes(r)).toEqual(['osv.bad-response']);
    expect(r.complete).toBe(false);
  });

  it('puts no advisory id into a URL before checking it', async () => {
    const urls: string[] = [];
    const transport: Transport = async (url) => {
      urls.push(url.href);
      return reply(200, { results: [{ vulns: [{ id: 'MAL-2026-1/../../x' }] }] });
    };
    expect(codes(await checkOsv([npm('a')], opts(transport)))).toEqual(['osv.bad-response']);
    expect(urls).toEqual(['https://api.osv.dev/v1/querybatch']);
  });

  it.each([
    ['missing', undefined],
    ['about another advisory', wholePackage('MAL-2026-999', 'npm', 'a')],
    ['without a list of affected packages', { id: 'MAL-2026-601' }],
  ])('is INCOMPLETE when the details of an advisory are %s', async (_name, doc) => {
    const { transport } = osv({ 'npm a': ['MAL-2026-601'] }, doc === undefined ? {} : { 'MAL-2026-601': doc });
    const r = await checkOsv([npm('a')], opts(transport));
    expect(codes(r)[0]).toMatch(/^osv\.(?:failed|bad-response)$/);
    expect(r.complete).toBe(false);
  });

  it('talks only to api.osv.dev over HTTPS', async () => {
    const { transport, urls } = osv({ 'npm all-bad': ['MAL-2026-201'] }, { 'MAL-2026-201': wholePackage('MAL-2026-201', 'npm', 'all-bad') });
    await checkOsv([npm('all-bad')], opts(transport));
    expect(urls).toEqual(['https://api.osv.dev/v1/querybatch', 'https://api.osv.dev/v1/vulns/MAL-2026-201']);
  });

  it('has a fixed message and threat for every issue', () => {
    for (const [code, [threat, severity, message]] of Object.entries(OSV_ISSUES)) {
      expect(threat, code).toMatch(/^T-/);
      expect(['block', 'review', 'incomplete']).toContain(severity);
      expect(message.toLowerCase()).not.toContain('safe');
    }
    expect(Object.keys(OSV_ISSUES).sort()).toEqual(['bad-response', 'failed', 'malicious-package', 'too-many']);
  });
});
