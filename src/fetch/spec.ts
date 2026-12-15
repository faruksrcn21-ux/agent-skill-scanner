// Registry targets: npm:<name>[@<version|tag>] and pypi:<name>[==<version>] (T-D3). Only names and versions
// in the registries' own character sets are accepted: never a URL, a path, a git reference or a range, so a
// target cannot point the request anywhere but the registry's package endpoint.

export type Registry = 'npm' | 'pypi';

export interface PackageSpec {
  readonly registry: Registry;
  readonly name: string;
  /** Exact version, or an npm dist-tag; null for the latest release. */
  readonly version: string | null;
}

/** npm: optional scope, at most 214 characters; upper case only for legacy names such as "JSONStream". */
const NPM_PART = '[A-Za-z0-9~-][A-Za-z0-9._~-]{0,213}';
const NPM_NAME = new RegExp(`^(?:@${NPM_PART}/)?${NPM_PART}$`);
/** An exact semantic version, or a dist-tag such as "latest" or "next". No ranges. */
const NPM_VERSION = /^(?:\d{1,10}\.\d{1,10}\.\d{1,10}(?:-[0-9A-Za-z.-]{1,64})?(?:\+[0-9A-Za-z.-]{1,64})?|[A-Za-z][A-Za-z0-9._-]{0,63})$/;
/** PEP 508 names. */
const PYPI_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?$/;
/** PEP 440 characters, starting with a digit (an epoch "1!" included). */
const PYPI_VERSION = /^[0-9][0-9A-Za-z.!+_-]{0,63}$/;

/** True when the target names a registry, valid or not: such a target is never read as a local path. */
export const isRegistryTarget = (target: string): boolean => /^(?:npm|pypi):/i.test(target);

export function parseSpec(target: string): PackageSpec | null {
  if (target.startsWith('npm:')) {
    const rest = target.slice('npm:'.length);
    const at = rest.lastIndexOf('@');
    const [name, version] = at > 0 ? [rest.slice(0, at), rest.slice(at + 1)] : [rest, null];
    if (!NPM_NAME.test(name) || name.length > 214) return null;
    if (version !== null && !NPM_VERSION.test(version)) return null;
    return Object.freeze({ registry: 'npm', name, version });
  }
  if (target.startsWith('pypi:')) {
    const rest = target.slice('pypi:'.length);
    const eq = rest.indexOf('==');
    const [name, version] = eq >= 0 ? [rest.slice(0, eq), rest.slice(eq + 2)] : [rest, null];
    if (!PYPI_NAME.test(name)) return null;
    if (version !== null && !PYPI_VERSION.test(version)) return null;
    return Object.freeze({ registry: 'pypi', name, version });
  }
  return null;
}

/** PEP 503 normalized name: lower case, runs of "-", "_" and "." as one "-". */
export const normalizePypiName = (name: string): string => name.toLowerCase().replace(/[-_.]+/g, '-');

/** The spec as shown in the report, with the version that was actually resolved. */
export function describeSpec(spec: PackageSpec, version: string | null = spec.version): string {
  if (spec.registry === 'npm') return `npm:${spec.name}${version === null ? '' : `@${version}`}`;
  return `pypi:${spec.name}${version === null ? '' : `==${version}`}`;
}
