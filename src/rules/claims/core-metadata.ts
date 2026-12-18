// Python core metadata (PKG-INFO in an sdist or .egg-info, METADATA in a wheel's .dist-info) as a manifest
// (T-E15). Built packages often carry no pyproject.toml: without this the code of an uploaded sdist or wheel is
// compared with nothing. Only the header block is read: email-style `Key: value` lines up to the first empty
// line, with folded lines (starting with a space or tab) joined to the line above. The body is the long
// description, not a claim.
import type { SafeData } from '../../core/parse/index.ts';

/** Header fields read as manifest data, by their key in the manifest. */
const FIELDS = new Map([
  ['name', 'name'],
  ['summary', 'description'],
]);

/** Old setuptools writes UNKNOWN for a field that was not given. */
const MISSING = /^(?:unknown)?$/i;

/** A header line: a field name, a colon, the value. */
const HEADER = /^([A-Za-z0-9-]{1,100}):(.*)$/;

/**
 * The header block as [lowercased field name, value] pairs, in order. Repeated fields (Requires-Dist) stay
 * separate; a line that is not a header is skipped.
 */
export function coreMetadataHeaders(text: string): [string, string][] {
  const out: [string, string][] = [];
  let current: [string, string] | undefined; // the field being read, until the next header line
  for (const raw of text.split('\n')) {
    const line = raw.endsWith('\r') ? raw.slice(0, -1) : raw;
    if (line.trim() === '') break;
    if (line.startsWith(' ') || line.startsWith('\t')) {
      if (current !== undefined) current[1] = `${current[1]} ${line.trim()}`;
      continue;
    }
    const m = HEADER.exec(line);
    current = m === null ? undefined : [(m[1] ?? '').toLowerCase(), (m[2] ?? '').trim()];
    if (current !== undefined) out.push(current);
  }
  return out;
}

/**
 * Name and Summary of a PKG-INFO or METADATA file as manifest data. An empty object when there are none: it
 * still counts as a manifest, one that claims nothing.
 */
export function coreMetadataManifest(text: string): SafeData {
  const out: Record<string, string> = {};
  const values = new Map<string, string>();
  for (const [field, value] of coreMetadataHeaders(text)) {
    const key = FIELDS.get(field);
    // The first of repeated fields counts: a later one is not read.
    if (key !== undefined && !values.has(key)) values.set(key, value);
  }
  for (const [key, value] of values) {
    const v = value.trim();
    if (!MISSING.test(v)) out[key] = v;
  }
  return out;
}
