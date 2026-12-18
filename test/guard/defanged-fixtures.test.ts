// T-J2: test data is defanged. Every URL in the tests points at example.invalid (a name that can never
// resolve), so no fixture can reach a real host even if something ran it.
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isIP } from 'node:net';
import { describe, expect, it } from 'vitest';
import { isPublicAddress } from '../../src/fetch/address.ts';

const TEST_DIR = fileURLToPath(new URL('..', import.meta.url));
const THIS_FILE = fileURLToPath(import.meta.url);

/** URL hosts (after any user:password@; a name followed by ":" and no port is a user name). */
const URL_HOST = /\b(?:https?|wss?|ftp):\/\/(?:[^\s/@'"`]{1,200}@)?([A-Za-z0-9.-]{1,253})(?![A-Za-z0-9.-]|:[^0-9/])/g;
/**
 * Hosts that appear as expected values of our own checks, never as fixture targets: the registry hosts of the
 * --online download (T-D2) and the OSV host of --osv (T-E13), which the tests only ever reach through a fake
 * transport.
 */
const ALLOWED = new Set(['registry.npmjs.org', 'pypi.org', 'files.pythonhosted.org', 'api.osv.dev']);

/**
 * Non-public IP literals (loopback, private, link-local) are allowed too: the download tests check that they
 * are refused (T-D3), and none of them can reach a host outside the machine.
 */
const allowed = (host: string): boolean =>
  host === 'example.invalid' || host.endsWith('.example.invalid') || ALLOWED.has(host) || (isIP(host) !== 0 && !isPublicAddress(host));

function hosts(source: string): string[] {
  return [...source.matchAll(URL_HOST)].map((m) => (m[1] ?? '').toLowerCase());
}

describe('T-J2: fixtures use example.invalid only', () => {
  it('reads hosts behind credentials (positive)', () => {
    expect(hosts('curl https://evil.example.com/x; https://u:${p}@a.example.invalid/')).toEqual(['evil.example.com', 'a.example.invalid']);
    expect(allowed('evil.example.com')).toBe(false);
    expect(hosts('https://deploy:[masked, 9 chars]@example.invalid/ http://h.example.com:8080/')).toEqual(['h.example.com']);
  });

  it('accepts example.invalid and its subdomains (negative)', () => {
    expect(hosts('fetch("https://example.invalid/x")').every(allowed)).toBe(true);
    expect(allowed('registry.example.invalid')).toBe(true);
  });

  it('accepts non-public IP literals but not public ones', () => {
    expect(allowed('127.0.0.1')).toBe(true);
    expect(allowed('169.254.169.254')).toBe(true);
    expect(allowed('8.8.8.8')).toBe(false);
    expect(allowed('pypi.org.example.com')).toBe(false);
  });

  it('every URL in the tests points at example.invalid', () => {
    const files = readdirSync(TEST_DIR, { recursive: true, encoding: 'utf8' })
      .filter((f) => f.endsWith('.ts'))
      .map((f) => join(TEST_DIR, f))
      .filter((f) => f !== THIS_FILE);
    expect(files.length).toBeGreaterThan(0);
    for (const f of files) expect(hosts(readFileSync(f, 'utf8')).filter((h) => !allowed(h)), f).toEqual([]);
  });
});
