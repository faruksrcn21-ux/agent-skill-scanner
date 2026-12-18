// HTTPS requests for registry downloads and OSV lookups (T-D1–D3, T-B1, T-G6). The only place in src/ that may
// open a network connection, and only when the user asked for it: a registry target with --online, or --osv (T-D4).
//
// - Every URL, the first and every redirect, must be https: on the default port, on one of the registry's
//   known hosts, without user name or password (T-D2, T-D3). At most MAX_REDIRECTS redirects.
// - Names resolve through a lookup that refuses any non-public address (address.ts); the connection uses the
//   address that was checked, so DNS rebinding cannot swap it afterwards (T-D3).
// - TLS 1.2 or newer with the default certificate checks; no proxy, no cookies, no compression.
// - A request with a body is a POST of JSON. Its redirects are never followed: they would resend the body.
// - The body is read up to maxBytes, then the request is aborted (T-B1). One timeout covers the whole call.
// - Nothing throws out: every failure is a FetchIssue. Error texts are dropped (they may quote the response).
import dns, { type LookupAddress } from 'node:dns';
import { request } from 'node:https';
import type { LookupFunction } from 'node:net';
import { TOOL_NAME, TOOL_VERSION } from '../report/index.ts';
import { isPublicAddress } from './address.ts';
import type { FetchIssue } from './findings.ts';

export const MAX_REDIRECTS = 3;

export interface FetchPolicy {
  /** Host names the request may go to, the first URL and every redirect. */
  readonly hosts: ReadonlySet<string>;
  readonly maxBytes: number;
  readonly timeoutMs: number;
}

export interface TransportResponse {
  readonly status: number;
  /** The Location header, when there is one. */
  readonly location: string | undefined;
  readonly body: AsyncIterable<Uint8Array>;
}

/** Sends one GET, or a POST of `body` as JSON, and resolves once the response headers arrived. Rejects on any network error. */
export type Transport = (url: URL, signal: AbortSignal, body?: Uint8Array) => Promise<TransportResponse>;

export type FetchFailure = { readonly issue: FetchIssue; readonly status?: number };

/** The lookup refused the name: it resolved to an address the scanner does not connect to. */
export class AddressRefusedError extends Error {
  override readonly name = 'AddressRefusedError';
}

type Resolver = (hostname: string, options: { all: true; verbatim: true }, callback: (err: Error | null, addresses: LookupAddress[]) => void) => void;

const systemResolver: Resolver = (hostname, options, callback) => dns.lookup(hostname, options, callback);

/** T-D3: a lookup for the HTTPS agent that answers only when every address of the name is public. */
export function guardedLookup(resolve: Resolver = systemResolver): LookupFunction {
  return (hostname, options, callback) => {
    resolve(hostname, { all: true, verbatim: true }, (err, addresses) => {
      if (err !== null) return callback(err, '', 4);
      const list = Array.isArray(addresses) ? addresses : [];
      // A name with any non-public address is refused entirely: a mix is a sign of a hostile resolver.
      if (list.length === 0 || !list.every((a) => isPublicAddress(a.address))) {
        return callback(new AddressRefusedError('refused address'), '', 4);
      }
      const usable = list.filter((a) => options.family === undefined || options.family === 0 || a.family === options.family);
      const first = usable[0];
      if (first === undefined) return callback(new AddressRefusedError('no address of the requested family'), '', 4);
      if (options.all === true) return (callback as unknown as (e: null, a: LookupAddress[]) => void)(null, usable);
      return callback(null, first.address, first.family);
    });
  };
}

/** The real transport: Node's HTTPS client with the guarded lookup. */
export function httpsTransport(resolve?: Resolver): Transport {
  const lookup = guardedLookup(resolve);
  return (url, signal, body) =>
    new Promise((resolveResponse, reject) => {
      const headers: Record<string, string> = { 'user-agent': `${TOOL_NAME}/${TOOL_VERSION}`, accept: '*/*', 'accept-encoding': 'identity' };
      if (body !== undefined) {
        headers['content-type'] = 'application/json';
        headers['content-length'] = String(body.length);
      }
      const req = request(
        {
          protocol: 'https:',
          hostname: url.hostname,
          port: 443,
          path: `${url.pathname}${url.search}`,
          method: body === undefined ? 'GET' : 'POST',
          headers,
          agent: false,
          lookup,
          minVersion: 'TLSv1.2',
          signal,
        },
        (res) => {
          const location = res.headers.location;
          resolveResponse({ status: res.statusCode ?? 0, location: typeof location === 'string' ? location : undefined, body: res });
        },
      );
      req.on('error', reject);
      req.end(body);
    });
}

/** T-D2, T-D3: https on the default port, a known host, no credentials. */
export function allowedUrl(raw: string, hosts: ReadonlySet<string>, base?: URL): URL | null {
  let url: URL;
  try {
    url = new URL(raw, base);
  } catch {
    return null;
  }
  if (url.protocol !== 'https:' || url.port !== '' || url.username !== '' || url.password !== '') return null;
  if (!hosts.has(url.hostname)) return null;
  url.hash = '';
  return url;
}

const REDIRECTS = new Set([301, 302, 303, 307, 308]);

async function readBody(body: AsyncIterable<Uint8Array>, maxBytes: number): Promise<Uint8Array | null> {
  const chunks: Uint8Array[] = [];
  let total = 0;
  for await (const chunk of body) {
    total += chunk.length;
    if (total > maxBytes) return null; // leaving the loop destroys the stream
    chunks.push(chunk);
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.length;
  }
  return out;
}

/** Downloads one URL under `policy`, or POSTs `body` to it. Never throws. */
export async function getBytes(
  raw: string,
  policy: FetchPolicy,
  transport: Transport = httpsTransport(),
  body?: Uint8Array,
): Promise<Uint8Array | FetchFailure> {
  const first = allowedUrl(raw, policy.hosts);
  if (first === null) return { issue: 'url-refused' };
  let url: URL = first;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), policy.timeoutMs);
  try {
    for (let redirects = 0; ; redirects++) {
      const res = await transport(url, controller.signal, body);
      if (REDIRECTS.has(res.status)) {
        const next: URL | null = res.location === undefined || body !== undefined ? null : allowedUrl(res.location, policy.hosts, url);
        if (next === null || redirects >= MAX_REDIRECTS) return { issue: 'redirect-refused' };
        url = next;
        continue;
      }
      if (res.status === 404) return { issue: 'not-found', status: res.status };
      if (res.status !== 200) return { issue: 'failed', status: res.status };
      const data = await readBody(res.body, policy.maxBytes);
      return data ?? { issue: 'too-large' };
    }
  } catch (err) {
    return { issue: err instanceof AddressRefusedError || (err as { cause?: unknown }).cause instanceof AddressRefusedError ? 'address-refused' : 'failed' };
  } finally {
    clearTimeout(timer);
    controller.abort(); // closes any connection still open: a redirect or a refused body
  }
}
