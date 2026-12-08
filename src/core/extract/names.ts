// Entry name decoding. Path checks only depend on ASCII characters, which decode identically
// in UTF-8, CP437 and Latin-1, so a wrong guess here cannot hide a traversal (T-C1, T-C2).
import type { Report } from './findings.ts';

// ignoreBOM keeps a leading BOM in the name instead of silently dropping it.
const utf8Strict = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const utf8Lenient = new TextDecoder('utf-8', { ignoreBOM: true });
// WHATWG "latin1" is windows-1252; only its ASCII range matters for path checks.
const latin1 = new TextDecoder('latin1');

const isAscii = (bytes: Uint8Array): boolean => bytes.every((b) => b < 0x80);

export function tryUtf8(bytes: Uint8Array): string | null {
  try {
    return utf8Strict.decode(bytes);
  } catch {
    return null;
  }
}

/** Decodes bytes that must be UTF-8 (zip names with the UTF-8 flag, pax records). */
export function decodeDeclaredUtf8(bytes: Uint8Array, report: Report): string {
  const strict = tryUtf8(bytes);
  if (strict !== null) return strict;
  const lenient = utf8Lenient.decode(bytes);
  report.add('corrupt', lenient);
  return lenient;
}

/**
 * Decodes a name whose encoding is not declared.
 * `utf8Expected`: modern tools write UTF-8 (tar). Otherwise the format default is a legacy code page (zip),
 * so any non-ASCII name is ambiguous.
 */
export function decodeUndeclared(bytes: Uint8Array, utf8Expected: boolean, report: Report): string {
  if (isAscii(bytes)) return latin1.decode(bytes);
  const utf8 = tryUtf8(bytes);
  const name = utf8 ?? latin1.decode(bytes);
  if (utf8 === null || !utf8Expected) report.add('ambiguous-name-encoding', name);
  return name;
}

/** Bytes up to the first NUL. */
export function cString(bytes: Uint8Array): Uint8Array {
  const nul = bytes.indexOf(0);
  return nul === -1 ? bytes : bytes.subarray(0, nul);
}
