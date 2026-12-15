// Downloads one package from npm or PyPI and checks it against the hash the registry published (T-D1–D3).
// The metadata comes from the registry over HTTPS; the archive must match its SHA-512 (npm dist.integrity) or
// SHA-256 (PyPI digests), else it is not analyzed and the result is BLOCK. Only the fields named here are read
// from the metadata; nothing else in it (README, descriptions) changes what the scanner does.
import { createHash } from 'node:crypto';
import type { Finding } from '../core/types.ts';
import { fetchFinding, type FetchIssue } from './findings.ts';
import { type FetchPolicy, getBytes, type Transport } from './http.ts';
import { describeSpec, normalizePypiName, type PackageSpec } from './spec.ts';

export const NPM_HOSTS: ReadonlySet<string> = new Set(['registry.npmjs.org']);
export const PYPI_HOSTS: ReadonlySet<string> = new Set(['pypi.org', 'files.pythonhosted.org']);
/** Metadata documents of one version: a few KiB for npm, the README included for PyPI. */
export const MAX_METADATA_BYTES = 8 * 1024 * 1024;

export interface FetchedPackage {
  /** The downloaded archive, checked against its published hash; null when nothing may be analyzed. */
  readonly archive: Uint8Array | null;
  /** The spec with the version that was resolved, for the report. */
  readonly label: string;
  readonly findings: readonly Finding[];
  readonly complete: boolean;
}

export interface FetchOptions {
  readonly maxArchiveBytes: number;
  readonly timeoutMs: number;
  readonly transport?: Transport;
}

type Json = Record<string, unknown>;

const isObject = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v);
const field = (o: Json, key: string): unknown => (Object.hasOwn(o, key) ? o[key] : undefined);
const text = (o: Json, key: string): string | undefined => {
  const v = field(o, key);
  return typeof v === 'string' ? v : undefined;
};

class Failed {
  readonly issue: FetchIssue;
  readonly location: string | undefined;
  constructor(issue: FetchIssue, location?: string) {
    this.issue = issue;
    this.location = location;
  }
}

async function download(url: string, policy: FetchPolicy, transport: Transport | undefined): Promise<Uint8Array> {
  const out = await getBytes(url, policy, transport);
  if (out instanceof Uint8Array) return out;
  throw new Failed(out.issue, out.status === undefined ? undefined : `HTTP ${out.status}`);
}

async function metadata(url: string, hosts: ReadonlySet<string>, options: FetchOptions): Promise<Json> {
  const bytes = await download(url, { hosts, maxBytes: MAX_METADATA_BYTES, timeoutMs: options.timeoutMs }, options.transport);
  let doc: unknown;
  try {
    doc = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    throw new Failed('bad-metadata');
  }
  if (!isObject(doc)) throw new Failed('bad-metadata');
  return doc;
}

interface Artifact {
  readonly url: string;
  readonly algorithm: 'sha512' | 'sha256';
  /** Expected digest: base64 for SHA-512 (npm), lower-case hex for SHA-256 (PyPI). */
  readonly digest: string;
  readonly version: string;
}

async function npmArtifact(spec: PackageSpec, options: FetchOptions): Promise<Artifact> {
  const doc = await metadata(`https://registry.npmjs.org/${spec.name}/${encodeURIComponent(spec.version ?? 'latest')}`, NPM_HOSTS, options);
  const version = text(doc, 'version');
  const dist = field(doc, 'dist');
  if (text(doc, 'name') !== spec.name || version === undefined || !isObject(dist)) throw new Failed('bad-metadata');
  if (spec.version !== null && /^\d/.test(spec.version) && version !== spec.version) throw new Failed('bad-metadata');
  const tarball = text(dist, 'tarball');
  if (tarball === undefined) throw new Failed('bad-metadata');
  // dist.integrity is Subresource Integrity: space-separated "<algorithm>-<base64>" entries.
  const sha512 = (text(dist, 'integrity') ?? '')
    .split(/\s+/)
    .filter((entry) => entry.startsWith('sha512-'))
    .map((entry) => entry.slice('sha512-'.length).split('?')[0] ?? '');
  const digest = sha512.find((d) => /^[A-Za-z0-9+/]{86}==$/.test(d));
  if (digest === undefined) throw new Failed('no-integrity');
  return { url: tarball, algorithm: 'sha512', digest, version };
}

/** pip and uvx install a pure-Python wheel when there is one; the source package otherwise. */
const PURE_WHEEL = /-(?:py3|py2\.py3)-none-any\.whl$/i;

async function pypiArtifact(spec: PackageSpec, options: FetchOptions): Promise<Artifact> {
  const path = spec.version === null ? `${spec.name}/json` : `${spec.name}/${encodeURIComponent(spec.version)}/json`;
  const doc = await metadata(`https://pypi.org/pypi/${path}`, PYPI_HOSTS, options);
  const info = field(doc, 'info');
  const urls = field(doc, 'urls');
  if (!isObject(info) || !Array.isArray(urls)) throw new Failed('bad-metadata');
  const name = text(info, 'name');
  const version = text(info, 'version');
  if (name === undefined || normalizePypiName(name) !== normalizePypiName(spec.name) || version === undefined) throw new Failed('bad-metadata');
  if (spec.version !== null && version !== spec.version) throw new Failed('bad-metadata');
  const files = urls.filter(isObject);
  const pick =
    files.find((f) => text(f, 'packagetype') === 'bdist_wheel' && PURE_WHEEL.test(text(f, 'filename') ?? '')) ??
    files.find((f) => text(f, 'packagetype') === 'sdist');
  if (pick === undefined) throw new Failed('no-artifact');
  const url = text(pick, 'url');
  const digests = field(pick, 'digests');
  if (url === undefined) throw new Failed('bad-metadata');
  const digest = isObject(digests) ? text(digests, 'sha256') : undefined;
  if (digest === undefined || !/^[0-9a-f]{64}$/.test(digest)) throw new Failed('no-integrity');
  return { url, algorithm: 'sha256', digest, version };
}

/** Downloads `spec` and checks it. Never throws: every failure is a finding (fail closed, T-G6). */
export async function fetchPackage(spec: PackageSpec, options: FetchOptions): Promise<FetchedPackage> {
  let label = describeSpec(spec);
  try {
    const artifact = spec.registry === 'npm' ? await npmArtifact(spec, options) : await pypiArtifact(spec, options);
    label = describeSpec(spec, artifact.version);
    const hosts = spec.registry === 'npm' ? NPM_HOSTS : PYPI_HOSTS;
    const archive = await download(artifact.url, { hosts, maxBytes: options.maxArchiveBytes, timeoutMs: options.timeoutMs }, options.transport);
    const actual = createHash(artifact.algorithm).update(archive).digest(artifact.algorithm === 'sha512' ? 'base64' : 'hex');
    if (actual !== artifact.digest) {
      // T-D1: changed on the way, or on the registry. Never analyzed: it is not what the registry published.
      return Object.freeze({ archive: null, label, findings: Object.freeze([fetchFinding('integrity-mismatch')]), complete: false });
    }
    return Object.freeze({ archive, label, findings: Object.freeze([]), complete: true });
  } catch (err) {
    const finding = err instanceof Failed ? fetchFinding(err.issue, err.location) : fetchFinding('failed');
    return Object.freeze({ archive: null, label, findings: Object.freeze([finding]), complete: false });
  }
}
