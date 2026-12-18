// Known malicious packages from OSV (T-E13), only with --osv. The names and versions of the coordinates read from the
// scanned manifests go to api.osv.dev: that is all that leaves the machine (T-D4). Only MAL advisories count (the
// OpenSSF malicious-packages data): a known vulnerability is not malware.
//
// - A coordinate with a version is looked up with it: any MAL advisory for it is BLOCK.
// - One without a version (a range in package.json) is BLOCK only when the advisory covers every version of the
//   package. Popular packages had a few versions hijacked; a range does not say those get installed.
// - The answer is untrusted: only the fields named here are read, an id is checked before it goes into a URL, and
//   anything unexpected, a failed request or a limit reached is INCOMPLETE, never NO FINDINGS (T-G6). Requests go
//   through http.ts: HTTPS to api.osv.dev only, public addresses only, bounded size and time (T-D2, T-D3, T-B1).
import type { Finding, Severity, ThreatId } from '../core/types.ts';
import type { LayerOutput } from '../core/verdict/index.ts';
import type { Coordinate } from '../rules/coordinates.ts';
import { getBytes, type Transport } from './http.ts';
import { normalizePypiName } from './spec.ts';

export const OSV_HOSTS: ReadonlySet<string> = new Set(['api.osv.dev']);
const BATCH_URL = 'https://api.osv.dev/v1/querybatch';
const VULN_URL = 'https://api.osv.dev/v1/vulns/';

/** OSV takes at most 1000 queries in one request. */
export const OSV_BATCH_SIZE = 1000;
export const OSV_MAX_QUERIES = 5000;
/** Advisories whose details are read, for coordinates without a version. */
export const OSV_MAX_DETAILS = 100;
const MAX_BATCH_BYTES = 32 * 1024 * 1024;
const MAX_DETAIL_BYTES = 4 * 1024 * 1024;
const MAL_ID = /^MAL-\d{4}-\d{1,10}$/;

export const OSV_ISSUES = {
  'malicious-package': [
    'T-E13',
    'block',
    'The package, a package it bundles or one of its dependencies is listed as malicious in OSV (a MAL advisory from the OpenSSF malicious-packages data).',
  ],
  failed: ['T-G6', 'incomplete', 'The OSV lookup failed (network error, timeout, refused address, HTTP error or an answer over the size limit); known malicious packages were not checked.'],
  'bad-response': ['T-G6', 'incomplete', 'OSV answered with something other than the expected result; known malicious packages were not checked.'],
  'too-many': ['T-B1', 'incomplete', 'More packages or advisories than the OSV lookup limits allow; not every package was checked.'],
} as const satisfies Record<string, readonly [ThreatId, Severity, string]>;

export type OsvIssue = keyof typeof OSV_ISSUES;

export interface OsvOptions {
  /** For the whole lookup, every request included. */
  readonly timeoutMs: number;
  readonly transport?: Transport;
}

type Json = Record<string, unknown>;
const isObject = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v);
const field = (o: Json, key: string): unknown => (Object.hasOwn(o, key) ? o[key] : undefined);

class Stop {
  readonly issue: OsvIssue;
  constructor(issue: OsvIssue) {
    this.issue = issue;
  }
}

function osvFinding(issue: OsvIssue, location?: string, excerpt?: string): Finding {
  const [threatId, severity, message] = OSV_ISSUES[issue];
  return Object.freeze({
    code: `osv.${issue}`,
    threatId,
    severity,
    message,
    ...(location === undefined ? {} : { untrustedLocation: location }),
    ...(excerpt === undefined ? {} : { untrustedExcerpt: excerpt }),
  });
}

function malicious(c: Coordinate, id: string): Finding {
  const version = c.version === undefined ? '' : `${c.ecosystem === 'npm' ? '@' : '=='}${c.version}`;
  return osvFinding('malicious-package', c.path, `${c.name}${version} (${id})`);
}

const query = (c: Coordinate): Json =>
  c.version === undefined ? { package: { name: c.name, ecosystem: c.ecosystem } } : { package: { name: c.name, ecosystem: c.ecosystem }, version: c.version };

const sameName = (c: Coordinate, name: unknown): boolean =>
  typeof name === 'string' && (c.ecosystem === 'PyPI' ? normalizePypiName(name) === c.name : name === c.name);

/** The advisory covers every version of the package: a range that starts at 0 and never ends. */
function everyVersion(doc: Json, c: Coordinate): boolean {
  if (typeof field(doc, 'withdrawn') === 'string') return false;
  const affected = field(doc, 'affected');
  if (!Array.isArray(affected)) throw new Stop('bad-response');
  return affected.some((a) => {
    if (!isObject(a)) return false;
    const pkg = field(a, 'package');
    const ranges = field(a, 'ranges');
    if (!isObject(pkg) || field(pkg, 'ecosystem') !== c.ecosystem || !sameName(c, field(pkg, 'name')) || !Array.isArray(ranges)) return false;
    return ranges.some((r) => {
      const events = isObject(r) ? field(r, 'events') : undefined;
      if (!Array.isArray(events)) return false;
      const starts = events.some((e) => isObject(e) && field(e, 'introduced') === '0');
      const ends = events.some((e) => isObject(e) && ['fixed', 'last_affected', 'limit'].some((k) => Object.hasOwn(e, k)));
      return starts && !ends;
    });
  });
}

/** Known malicious packages among `coords`, from OSV. Never throws for a network or answer problem. */
export async function checkOsv(coords: readonly Coordinate[], options: OsvOptions): Promise<LayerOutput> {
  const start = Date.now();
  const findings: Finding[] = [];
  const notChecked = new Set<OsvIssue>();
  if (coords.length > OSV_MAX_QUERIES) notChecked.add('too-many');

  const request = async (url: string, maxBytes: number, body?: unknown): Promise<unknown> => {
    const timeoutMs = options.timeoutMs - (Date.now() - start);
    if (timeoutMs <= 0) throw new Stop('failed');
    const sent = body === undefined ? undefined : new TextEncoder().encode(JSON.stringify(body));
    const out = await getBytes(url, { hosts: OSV_HOSTS, maxBytes, timeoutMs }, options.transport, sent);
    if (!(out instanceof Uint8Array)) throw new Stop('failed');
    try {
      return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(out)) as unknown;
    } catch {
      throw new Stop('bad-response');
    }
  };

  try {
    const hits: [Coordinate, string][] = [];
    const asked = coords.slice(0, OSV_MAX_QUERIES);
    for (let i = 0; i < asked.length; i += OSV_BATCH_SIZE) {
      const batch = asked.slice(i, i + OSV_BATCH_SIZE);
      const doc = await request(BATCH_URL, MAX_BATCH_BYTES, { queries: batch.map(query) });
      const results = isObject(doc) ? field(doc, 'results') : undefined;
      if (!Array.isArray(results) || results.length !== batch.length) throw new Stop('bad-response');
      batch.forEach((c, j) => {
        const result: unknown = results[j];
        if (!isObject(result)) throw new Stop('bad-response');
        // More advisories than one answer holds: the ones left out may be the MAL one.
        if (field(result, 'next_page_token') !== undefined) notChecked.add('too-many');
        const vulns = field(result, 'vulns');
        if (vulns === undefined) return;
        if (!Array.isArray(vulns)) throw new Stop('bad-response');
        for (const v of vulns) {
          const id = isObject(v) ? field(v, 'id') : undefined;
          if (typeof id !== 'string') throw new Stop('bad-response');
          if (!id.startsWith('MAL-')) continue;
          if (!MAL_ID.test(id)) throw new Stop('bad-response');
          hits.push([c, id]);
        }
      });
    }

    const details = new Map<string, Json>();
    for (const [c, id] of hits) {
      if (c.version !== undefined) {
        findings.push(malicious(c, id));
        continue;
      }
      let doc = details.get(id);
      if (doc === undefined) {
        if (details.size >= OSV_MAX_DETAILS) {
          notChecked.add('too-many');
          continue;
        }
        const answer = await request(`${VULN_URL}${id}`, MAX_DETAIL_BYTES);
        if (!isObject(answer) || field(answer, 'id') !== id) throw new Stop('bad-response');
        doc = answer;
        details.set(id, doc);
      }
      if (everyVersion(doc, c)) findings.push(malicious(c, id));
    }
  } catch (e) {
    if (!(e instanceof Stop)) throw e;
    notChecked.add(e.issue);
  }
  for (const issue of notChecked) findings.push(osvFinding(issue));
  return { findings, complete: notChecked.size === 0 };
}
