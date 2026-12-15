// Findings of the registry download (T-D1–D3, T-B1, T-G6). Every failure is INCOMPLETE: a package that was
// not downloaded and checked is never reported as NO FINDINGS. A hash mismatch is BLOCK (T-D1).
import type { Finding, Severity, ThreatId } from '../core/types.ts';

export const FETCH_ISSUES = {
  'integrity-mismatch': ['T-D1', 'block', 'Downloaded package does not match the hash the registry published; it was not analyzed.'],
  'no-integrity': ['T-D1', 'incomplete', 'Registry published no SHA-512 (npm) or SHA-256 (PyPI) hash for the package; it was not analyzed.'],
  'url-refused': ['T-D3', 'incomplete', 'A URL is not HTTPS on a known registry host; it was not requested.'],
  'redirect-refused': ['T-D2', 'incomplete', 'Registry redirected to a URL that is not HTTPS on a known registry host, or too often; it was not followed.'],
  'address-refused': ['T-D3', 'incomplete', 'Registry host resolved to a private, local or reserved address; no connection was made.'],
  'too-large': ['T-B1', 'incomplete', 'Registry response exceeds the size limit; the download was stopped.'],
  'not-found': ['T-G6', 'incomplete', 'Package or version was not found in the registry.'],
  failed: ['T-G6', 'incomplete', 'Download failed (network error, timeout or HTTP error); the package was not analyzed.'],
  'bad-metadata': ['T-G6', 'incomplete', 'Registry response is not the expected package metadata; the package was not analyzed.'],
  'no-artifact': ['T-G6', 'incomplete', 'Release has no pure-Python wheel and no source package; nothing was analyzed.'],
} as const satisfies Record<string, readonly [ThreatId, Severity, string]>;

export type FetchIssue = keyof typeof FETCH_ISSUES;

export function fetchFinding(issue: FetchIssue, untrustedLocation?: string): Finding {
  const [threatId, severity, message] = FETCH_ISSUES[issue];
  const base = { code: `fetch.${issue}`, threatId, severity, message };
  return Object.freeze(untrustedLocation === undefined ? base : { ...base, untrustedLocation });
}
