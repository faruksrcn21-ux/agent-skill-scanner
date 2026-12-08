// Low-level tar header helpers, shared by format detection and the tar reader.

export const BLOCK = 512;

export function isAllZero(bytes: Uint8Array): boolean {
  for (const b of bytes) if (b !== 0) return false;
  return true;
}

/**
 * Parses a tar numeric field: octal digits with optional leading spaces and trailing NUL / space.
 * Returns 'base256' for the GNU binary encoding (high bit set), or null for an invalid field.
 */
export function parseNumeric(header: Uint8Array, offset: number, length: number): number | 'base256' | null {
  const field = header.subarray(offset, offset + length);
  if (field.length !== length) return null;
  if (((field[0] ?? 0) & 0x80) !== 0) return 'base256';
  let i = 0;
  while (i < length && field[i] === 0x20) i++;
  let value = 0;
  while (i < length) {
    const c = field[i] ?? 0;
    if (c < 0x30 || c > 0x37) break;
    value = value * 8 + (c - 0x30);
    i++;
  }
  while (i < length && (field[i] === 0x20 || field[i] === 0)) i++;
  return i === length ? value : null;
}

/** Verifies the header checksum (unsigned, or the historic signed variant). */
export function checksumOk(header: Uint8Array): boolean {
  if (header.length < BLOCK) return false;
  const stored = parseNumeric(header, 148, 8);
  if (typeof stored !== 'number') return false;
  let unsigned = 0;
  let signed = 0;
  for (let i = 0; i < BLOCK; i++) {
    const b = i >= 148 && i < 156 ? 0x20 : (header[i] ?? 0);
    unsigned += b;
    signed += b > 127 ? b - 256 : b;
  }
  return stored === unsigned || stored === signed;
}

/** A tar stream: a valid first header or, when `acceptEmpty`, an empty archive (two zero blocks). */
export function looksLikeTar(bytes: Uint8Array, acceptEmpty = true): boolean {
  if (bytes.length < BLOCK) return false;
  const first = bytes.subarray(0, BLOCK);
  if (isAllZero(first)) return acceptEmpty && bytes.length >= 2 * BLOCK && isAllZero(bytes.subarray(BLOCK, 2 * BLOCK));
  return checksumOk(first);
}
