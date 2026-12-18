// The packages a scanned package is, bundles or depends on (T-E13), read from its own manifests for the OSV lookup
// (src/fetch/osv.ts). Nothing is downloaded or installed here. A coordinate has a version only when the manifest
// fixes one (a lockfile, `==`, an exact npm version): a range says nothing about which version gets installed.
// Names are checked against each registry's name rules before they can be sent anywhere.
// T-B5: every pattern is linear: no two adjacent quantifiers can match the same characters.
import type { ExtractedFile } from '../core/extract/context.ts';
import type { Parser, SafeData } from '../core/parse/index.ts';
import { normalizePypiName } from '../fetch/spec.ts';
import { manifestKind } from './claims/claims.ts';
import { coreMetadataHeaders } from './claims/core-metadata.ts';
import { isRequirementsFile, npmSpecIssue, PIP_DIRECT, requirementLines } from './deps.ts';

export type Ecosystem = 'npm' | 'PyPI';

export interface Coordinate {
  readonly ecosystem: Ecosystem;
  /** As the registry names it: npm names as written, PyPI names normalized (PEP 503). */
  readonly name: string;
  readonly version?: string;
  /** The manifest it was read from. Scanned content: untrusted. */
  readonly path: string;
}

type Obj = Readonly<Record<string, SafeData>>;
const isObject = (v: SafeData | undefined): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);
const field = (o: Obj, key: string): SafeData | undefined => (Object.hasOwn(o, key) ? o[key] : undefined);
const text = (o: Obj, key: string): string | undefined => {
  const v = field(o, key);
  return typeof v === 'string' ? v.trim() : undefined;
};

/** npm's rules for new package names, upper case allowed for old ones. */
const NPM_NAME = /^(?:@[a-z0-9~][\w.~-]{0,213}\/)?[a-z0-9~][\w.~-]{0,213}$/i;
/** One exact npm version, with the "=" or "v" npm accepts in front. */
const NPM_EXACT = /^(?:=|v)?(\d{1,15}\.\d{1,15}\.\d{1,15}(?:-[0-9a-z.-]{1,100})?(?:\+[0-9a-z.-]{1,100})?)$/i;
const PYPI_NAME = /^[a-z0-9](?:[a-z0-9._-]{0,200}[a-z0-9])?$/i;
/** A requirement: name, extras, then whatever follows (version specifiers, a marker). */
const REQUIREMENT = /^([a-z0-9][a-z0-9._-]{0,200})\s{0,10}(?:\[[^\]]{0,200}\])?(.*)$/i;
/** `==1.0` or `===1.0`, and nothing more: `==1.*` and `==1.0,<2` are not one version. */
const PYPI_EXACT = /^===?\s{0,10}([0-9a-z.!+_-]{1,100})$/i;

const INSTALLED = ['dependencies', 'optionalDependencies', 'peerDependencies', 'devDependencies'] as const;

function npmCoordinate(name: string, spec: string | undefined, path: string): Coordinate | undefined {
  if (!NPM_NAME.test(name)) return undefined;
  const version = spec === undefined ? undefined : NPM_EXACT.exec(spec)?.[1];
  return version === undefined ? { ecosystem: 'npm', name, path } : { ecosystem: 'npm', name, version, path };
}

/**
 * A parsed package.json: the package itself when it names its version, and its dependencies, devDependencies
 * included (a repository is installed with them). Git, URL and path dependencies are not in the registry. A Unity
 * package (one with a `unity` field) is not an npm package: Unity resolves its dependencies from its own registry,
 * and npm names like theirs are a known dependency confusion bait.
 */
export function packageCoordinates(value: SafeData | undefined, path: string): Coordinate[] {
  if (!isObject(value) || field(value, 'unity') !== undefined) return [];
  const out: Coordinate[] = [];
  const name = text(value, 'name');
  const version = text(value, 'version');
  if (name !== undefined && version !== undefined && NPM_EXACT.test(version)) {
    const self = npmCoordinate(name, version, path);
    if (self !== undefined) out.push(self);
  }
  for (const kind of INSTALLED) {
    const deps = field(value, kind);
    if (!isObject(deps)) continue;
    for (const [key, raw] of Object.entries(deps)) {
      if (typeof raw !== 'string' || npmSpecIssue(raw) === 'deps.remote-source') continue;
      let dep = key;
      let spec: string | undefined = raw.trim();
      if (spec.startsWith('npm:')) {
        // An alias installs another package: npm:<name>[@<spec>].
        const rest = spec.slice('npm:'.length);
        const at = rest.indexOf('@', 1);
        dep = at < 0 ? rest : rest.slice(0, at);
        spec = at < 0 ? undefined : rest.slice(at + 1).trim();
      }
      const c = npmCoordinate(dep, spec, path);
      if (c !== undefined) out.push(c);
    }
  }
  return out;
}

/** A parsed package-lock.json or npm-shrinkwrap.json (lockfile version 2 or 3): every installed package and version. */
export function lockCoordinates(value: SafeData | undefined, path: string): Coordinate[] {
  if (!isObject(value)) return [];
  const packages = field(value, 'packages');
  if (!isObject(packages)) return [];
  const out: Coordinate[] = [];
  for (const [key, entry] of Object.entries(packages)) {
    // A link entry has no version: the package it points to has its own entry.
    if (key === '' || !isObject(entry)) continue;
    const version = text(entry, 'version');
    if (version === undefined || !NPM_EXACT.test(version)) continue;
    const at = key.lastIndexOf('node_modules/');
    const name = text(entry, 'name') ?? (at < 0 ? undefined : key.slice(at + 'node_modules/'.length));
    const c = name === undefined ? undefined : npmCoordinate(name, version, path);
    if (c !== undefined) out.push(c);
  }
  return out;
}

/** One PEP 508 requirement, without a direct reference: `name[extras] specifiers ; marker`. */
function pypiCoordinate(requirement: string, path: string): Coordinate | undefined {
  const m = REQUIREMENT.exec(requirement);
  if (m === null || !PYPI_NAME.test(m[1] ?? '')) return undefined;
  const name = normalizePypiName(m[1] ?? '');
  // pip options after the requirement (--hash=...) and the marker are not part of the version.
  const specifiers = (m[2] ?? '').split(/;|\s-/)[0]?.replace(/[()]/g, '').trim() ?? '';
  const version = PYPI_EXACT.exec(specifiers)?.[1];
  return version === undefined ? { ecosystem: 'PyPI', name, path } : { ecosystem: 'PyPI', name, version, path };
}

/** A requirements file: each requirement from the index. Options, includes, URLs and paths are left out. */
export function requirementsCoordinates(content: string, path: string): Coordinate[] {
  const out: Coordinate[] = [];
  for (const { text: line } of requirementLines(content)) {
    // Options (-r, -e, --index-url) do not start like a requirement and are left out by pypiCoordinate.
    if (PIP_DIRECT.test(line)) continue;
    const c = pypiCoordinate(line, path);
    if (c !== undefined) out.push(c);
  }
  return out;
}

/** PKG-INFO or a wheel's METADATA: the package itself, and each Requires-Dist. */
export function coreMetadataCoordinates(content: string, path: string): Coordinate[] {
  const out: Coordinate[] = [];
  const headers = coreMetadataHeaders(content);
  const name = headers.find(([k]) => k === 'name')?.[1];
  const version = headers.find(([k]) => k === 'version')?.[1];
  if (name !== undefined && version !== undefined) {
    const self = pypiCoordinate(`${name}==${version}`, path);
    if (self !== undefined) out.push(self);
  }
  for (const [key, value] of headers) {
    if (key !== 'requires-dist' || PIP_DIRECT.test(value)) continue;
    const c = pypiCoordinate(value, path);
    if (c !== undefined) out.push(c);
  }
  return out;
}

const LOCKFILES = new Set(['package-lock.json', 'npm-shrinkwrap.json']);
const baseName = (path: string): string => path.slice(path.lastIndexOf('/') + 1).toLowerCase();

/**
 * Every coordinate of the scanned files, once per package and version. A package read without a version is left out
 * when the scan also knows its exact version: the lockfile says what gets installed.
 */
export async function collectCoordinates(files: readonly ExtractedFile[], parser: Pick<Parser, 'parseJson'>): Promise<Coordinate[]> {
  const found: Coordinate[] = [];
  const decoder = new TextDecoder('utf-8');
  for (const { path, data } of files) {
    const kind = manifestKind(path);
    const lock = LOCKFILES.has(baseName(path));
    if (kind === 'package' || lock) {
      // A file that does not parse is already INCOMPLETE in the rules layer.
      const parsed = await parser.parseJson(decoder.decode(data));
      if (parsed.ok) found.push(...(lock ? lockCoordinates(parsed.value, path) : packageCoordinates(parsed.value, path)));
    } else if (kind === 'core-metadata') found.push(...coreMetadataCoordinates(decoder.decode(data), path));
    else if (isRequirementsFile(path)) found.push(...requirementsCoordinates(decoder.decode(data), path));
  }
  const exact = new Set(found.filter((c) => c.version !== undefined).map((c) => `${c.ecosystem} ${c.name}`));
  const seen = new Set<string>();
  return found.filter((c) => {
    const key = `${c.ecosystem} ${c.name} ${c.version ?? ''}`;
    if (seen.has(key) || (c.version === undefined && exact.has(`${c.ecosystem} ${c.name}`))) return false;
    seen.add(key);
    return true;
  });
}
