// HTTPS downloads (T-D1–D3, T-B1, T-G6). No test reaches the network: the policy is tested over a fake
// transport, the real transport only with a fake resolver whose answers are refused before any connection.
import type { LookupAddress } from 'node:dns';
import dns from 'node:dns';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  AddressRefusedError,
  allowedUrl,
  type FetchPolicy,
  getBytes,
  guardedLookup,
  httpsTransport,
  MAX_REDIRECTS,
  type Transport,
  type TransportResponse,
} from '../../src/fetch/http.ts';

const HOSTS = new Set(['registry.example.invalid', 'files.example.invalid']);
const POLICY: FetchPolicy = { hosts: HOSTS, maxBytes: 100, timeoutMs: 5_000 };
const enc = (s: string): Uint8Array => new TextEncoder().encode(s);

async function* chunks(...parts: string[]): AsyncIterable<Uint8Array> {
  for (const p of parts) yield enc(p);
}

const reply = (status: number, body: AsyncIterable<Uint8Array> = chunks(), location?: string): TransportResponse => ({ status, location, body });

/** A transport that answers from a table and records every URL it was asked for. */
function fake(routes: Record<string, () => TransportResponse | Promise<TransportResponse>>): { transport: Transport; asked: string[] } {
  const asked: string[] = [];
  const transport: Transport = async (url) => {
    asked.push(url.href);
    const route = routes[url.href];
    if (route === undefined) throw new Error('no route');
    return route();
  };
  return { transport, asked };
}

const text = (out: Uint8Array | object): string | object => (out instanceof Uint8Array ? new TextDecoder().decode(out) : out);

describe('allowedUrl (T-D2, T-D3)', () => {
  it('accepts https on a known host and drops the fragment', () => {
    expect(allowedUrl('https://registry.example.invalid/pkg#x', HOSTS)?.href).toBe('https://registry.example.invalid/pkg');
  });

  it('resolves a relative redirect against the current URL', () => {
    expect(allowedUrl('/other', HOSTS, new URL('https://registry.example.invalid/pkg'))?.href).toBe('https://registry.example.invalid/other');
  });

  it.each([
    'http://registry.example.invalid/pkg',
    'https://registry.example.invalid:8443/pkg',
    'https://user:pw@registry.example.invalid/pkg',
    'https://evil.example.invalid/pkg',
    'https://registry.example.invalid.evil.example.invalid/pkg',
    'https://127.0.0.1/pkg',
    'https://[::1]/pkg',
    'file:///etc/passwd',
    'ftp://registry.example.invalid/pkg',
    'not a url',
  ])('refuses %s', (raw) => {
    expect(allowedUrl(raw, HOSTS)).toBeNull();
  });
});

describe('getBytes over a fake transport', () => {
  it('returns the body of a 200 response', async () => {
    const { transport } = fake({ 'https://registry.example.invalid/a': () => reply(200, chunks('he', 'llo')) });
    expect(text(await getBytes('https://registry.example.invalid/a', POLICY, transport))).toBe('hello');
  });

  it('refuses a URL outside the policy without asking the transport', async () => {
    const { transport, asked } = fake({});
    expect(await getBytes('http://registry.example.invalid/a', POLICY, transport)).toEqual({ issue: 'url-refused' });
    expect(asked).toEqual([]);
  });

  it('follows a redirect to a known host', async () => {
    const { transport, asked } = fake({
      'https://registry.example.invalid/a': () => reply(302, chunks(), 'https://files.example.invalid/b'),
      'https://files.example.invalid/b': () => reply(200, chunks('ok')),
    });
    expect(text(await getBytes('https://registry.example.invalid/a', POLICY, transport))).toBe('ok');
    expect(asked).toEqual(['https://registry.example.invalid/a', 'https://files.example.invalid/b']);
  });

  it.each([
    ['another host', 'https://evil.example.invalid/b'],
    ['plain http', 'http://files.example.invalid/b'],
    ['a private address', 'https://169.254.169.254/latest/meta-data'],
  ])('refuses a redirect to %s (T-D2)', async (_name, location) => {
    const { transport, asked } = fake({ 'https://registry.example.invalid/a': () => reply(301, chunks(), location) });
    expect(await getBytes('https://registry.example.invalid/a', POLICY, transport)).toEqual({ issue: 'redirect-refused' });
    expect(asked).toHaveLength(1);
  });

  it('refuses a redirect without a location', async () => {
    const { transport } = fake({ 'https://registry.example.invalid/a': () => reply(307) });
    expect(await getBytes('https://registry.example.invalid/a', POLICY, transport)).toEqual({ issue: 'redirect-refused' });
  });

  it(`stops after ${MAX_REDIRECTS} redirects`, async () => {
    const { transport, asked } = fake({ 'https://registry.example.invalid/loop': () => reply(308, chunks(), '/loop') });
    expect(await getBytes('https://registry.example.invalid/loop', POLICY, transport)).toEqual({ issue: 'redirect-refused' });
    expect(asked).toHaveLength(MAX_REDIRECTS + 1);
  });

  it('sends a body as a POST and returns the answer', async () => {
    const sent: (string | undefined)[] = [];
    const transport: Transport = async (_url, _signal, body) => {
      sent.push(body === undefined ? undefined : new TextDecoder().decode(body));
      return reply(200, chunks('{"results":[]}'));
    };
    expect(text(await getBytes('https://registry.example.invalid/q', POLICY, transport, enc('{"queries":[]}')))).toBe('{"results":[]}');
    expect(text(await getBytes('https://registry.example.invalid/q', POLICY, transport))).toBe('{"results":[]}');
    expect(sent).toEqual(['{"queries":[]}', undefined]);
  });

  it('does not follow a redirect of a POST, even to a known host (T-D2)', async () => {
    const { transport, asked } = fake({ 'https://registry.example.invalid/q': () => reply(307, chunks(), 'https://files.example.invalid/q') });
    expect(await getBytes('https://registry.example.invalid/q', POLICY, transport, enc('{}'))).toEqual({ issue: 'redirect-refused' });
    expect(asked).toEqual(['https://registry.example.invalid/q']);
  });

  it('refuses a POST to a URL outside the policy without asking the transport', async () => {
    const { transport, asked } = fake({});
    expect(await getBytes('https://evil.example.invalid/q', POLICY, transport, enc('{}'))).toEqual({ issue: 'url-refused' });
    expect(asked).toEqual([]);
  });

  it('reports 404 as not found and other statuses as failed', async () => {
    const { transport } = fake({
      'https://registry.example.invalid/missing': () => reply(404),
      'https://registry.example.invalid/error': () => reply(503),
      'https://registry.example.invalid/partial': () => reply(206, chunks('x')),
    });
    expect(await getBytes('https://registry.example.invalid/missing', POLICY, transport)).toEqual({ issue: 'not-found', status: 404 });
    expect(await getBytes('https://registry.example.invalid/error', POLICY, transport)).toEqual({ issue: 'failed', status: 503 });
    expect(await getBytes('https://registry.example.invalid/partial', POLICY, transport)).toEqual({ issue: 'failed', status: 206 });
  });

  it('stops reading a body above the limit (T-B1)', async () => {
    let produced = 0;
    async function* endless(): AsyncIterable<Uint8Array> {
      for (;;) {
        produced++;
        yield new Uint8Array(40);
      }
    }
    const { transport } = fake({ 'https://registry.example.invalid/big': () => reply(200, endless()) });
    expect(await getBytes('https://registry.example.invalid/big', POLICY, transport)).toEqual({ issue: 'too-large' });
    expect(produced).toBe(3);
  });

  it('accepts a body of exactly the limit', async () => {
    const { transport } = fake({ 'https://registry.example.invalid/a': () => reply(200, chunks('x'.repeat(100))) });
    expect(await getBytes('https://registry.example.invalid/a', POLICY, transport)).toBeInstanceOf(Uint8Array);
  });

  it('reports a network error as failed and a refused address as address-refused', async () => {
    const { transport } = fake({
      'https://registry.example.invalid/err': () => Promise.reject(new Error('ECONNRESET')),
      'https://registry.example.invalid/addr': () => Promise.reject(new AddressRefusedError('x')),
      'https://registry.example.invalid/wrapped': () => Promise.reject(new Error('x', { cause: new AddressRefusedError('x') })),
    });
    expect(await getBytes('https://registry.example.invalid/err', POLICY, transport)).toEqual({ issue: 'failed' });
    expect(await getBytes('https://registry.example.invalid/addr', POLICY, transport)).toEqual({ issue: 'address-refused' });
    expect(await getBytes('https://registry.example.invalid/wrapped', POLICY, transport)).toEqual({ issue: 'address-refused' });
  });

  it('times out a response that never ends, and aborts the request', async () => {
    let signal: AbortSignal | undefined;
    const transport: Transport = async (_url, s) => {
      signal = s;
      async function* stalled(): AsyncIterable<Uint8Array> {
        yield enc('a');
        await new Promise((_resolve, reject) => s.addEventListener('abort', () => reject(new Error('aborted'))));
      }
      return reply(200, stalled());
    };
    expect(await getBytes('https://registry.example.invalid/slow', { ...POLICY, timeoutMs: 50 }, transport)).toEqual({ issue: 'failed' });
    expect(signal?.aborted).toBe(true);
  });
});

describe('guardedLookup (T-D3)', () => {
  type Answer = { address: string; family: 4 | 6 }[];
  const resolver =
    (answer: Answer | Error) =>
    (_host: string, _opts: unknown, cb: (err: Error | null, addresses: LookupAddress[]) => void): void => {
      if (answer instanceof Error) cb(answer, []);
      else cb(null, answer);
    };
  const lookup = (answer: Answer | Error, options: { all?: boolean; family?: number } = {}) =>
    new Promise<{ err: Error | null; address: unknown; family: number | undefined }>((resolve) => {
      guardedLookup(resolver(answer))('registry.example.invalid', options as never, (err: Error | null, address: unknown, family?: number) =>
        resolve({ err, address, family }),
      );
    });

  it('answers with a public address (negative)', async () => {
    expect(await lookup([{ address: '104.16.1.1', family: 4 }])).toEqual({ err: null, address: '104.16.1.1', family: 4 });
  });

  it('answers every public address when asked for all', async () => {
    const all = [
      { address: '104.16.1.1', family: 4 as const },
      { address: '2606:4700::6810:1', family: 6 as const },
    ];
    expect((await lookup(all, { all: true })).address).toEqual(all);
  });

  it('keeps only the requested family', async () => {
    const out = await lookup(
      [
        { address: '104.16.1.1', family: 4 },
        { address: '2606:4700::6810:1', family: 6 },
      ],
      { family: 6 },
    );
    expect(out).toEqual({ err: null, address: '2606:4700::6810:1', family: 6 });
  });

  it.each([
    ['a loopback address', [{ address: '127.0.0.1', family: 4 }]],
    ['a metadata address', [{ address: '169.254.169.254', family: 4 }]],
    ['a private address among public ones', [{ address: '104.16.1.1', family: 4 }, { address: '10.0.0.5', family: 4 }]],
    ['an IPv6 unique local address', [{ address: 'fd00::1', family: 6 }]],
    ['no address', []],
  ] as [string, Answer][])('refuses %s', async (_name, answer) => {
    expect((await lookup(answer)).err).toBeInstanceOf(AddressRefusedError);
  });

  it('refuses when no address has the requested family', async () => {
    expect((await lookup([{ address: '104.16.1.1', family: 4 }], { family: 6 })).err).toBeInstanceOf(AddressRefusedError);
  });

  it('passes a resolver error on', async () => {
    const err = new Error('ENOTFOUND');
    expect((await lookup(err)).err).toBe(err);
  });
});

describe('httpsTransport with a hostile resolver (T-D3)', () => {
  afterEach(() => vi.restoreAllMocks());

  it('asks only the guarded resolver and refuses its private answer', async () => {
    // System DNS fails: if the guard were not wired in, the request would fail differently (and never leave).
    const system: string[] = [];
    vi.spyOn(dns, 'lookup').mockImplementation(((host: string) => {
      system.push(host);
      throw new Error('system DNS during the test');
    }) as never);
    const asked: string[] = [];
    const transport = httpsTransport((host, _opts, cb) => {
      asked.push(host);
      cb(null, [{ address: '127.0.0.1', family: 4 }]);
    });
    const policy = { hosts: new Set(['registry.npmjs.org']), maxBytes: 100, timeoutMs: 5_000 };
    expect(await getBytes('https://registry.npmjs.org/x', policy, transport)).toEqual({ issue: 'address-refused' });
    expect(asked).toEqual(['registry.npmjs.org']);
    expect(system).toEqual([]);
  });

  it('refuses a private answer for a POST too', async () => {
    vi.spyOn(dns, 'lookup').mockImplementation((() => {
      throw new Error('system DNS during the test');
    }) as never);
    const transport = httpsTransport((_host, _opts, cb) => cb(null, [{ address: '10.0.0.1', family: 4 }]));
    const policy = { hosts: new Set(['api.osv.dev']), maxBytes: 100, timeoutMs: 5_000 };
    expect(await getBytes('https://api.osv.dev/v1/querybatch', policy, transport, enc('{"queries":[]}'))).toEqual({ issue: 'address-refused' });
  });
});
