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
 * Name and Summary of a PKG-INFO or METADATA file as manifest data. An empty object when there are none: it
 * still counts as a manifest, one that claims nothing.
 */
export function coreMetadataManifest(text: string): SafeData {
  const out: Record<string, string> = {};
  let current: string | undefined; // manifest key of the field being read, until the next header line
  const values = new Map<string, string>();
  for (const raw of text.split('\n')) {
    const line = raw.endsWith('\r') ? raw.slice(0, -1) : raw;
    if (line.trim() === '') break;
    if (line.startsWith(' ') || line.startsWith('\t')) {
      if (current !== undefined) values.set(current, `${values.get(current) ?? ''} ${line.trim()}`);
      continue;
    }
    const m = HEADER.exec(line);
    if (m === null) {
      current = undefined;
      continue;
    }
    const key = FIELDS.get((m[1] ?? '').toLowerCase());
    // The first of repeated fields counts: a later one is not read.
    current = key !== undefined && !values.has(key) ? key : undefined;
    if (current !== undefined) values.set(current, (m[2] ?? '').trim());
  }
  for (const [key, value] of values) {
    const v = value.trim();
    if (!MISSING.test(v)) out[key] = v;
  }
  return out;
}
