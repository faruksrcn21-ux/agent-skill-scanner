// Format detection from magic bytes, never from file extensions (T-E3).
import { looksLikeTar } from './tar-header.js';

export type Sniffed = 'zip' | 'gzip' | 'tar' | 'other-archive';

export const ZIP_EOCD_SIGNATURE = 0x06054b50;
export const ZIP_EOCD_SIZE = 22;

const startsWith = (b: Uint8Array, magic: readonly number[]): boolean =>
  b.length >= magic.length && magic.every((m, i) => b[i] === m);

const OTHER_ARCHIVES: readonly (readonly number[])[] = [
  [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c], // 7z
  [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07], // rar
  [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00], // xz
  [0x28, 0xb5, 0x2f, 0xfd], // zstd
  [0x42, 0x5a, 0x68], // bzip2
];

/**
 * Offset of the zip end-of-central-directory record, or -1. The record must end exactly at the end
 * of the input (its comment length included), which also finds zips behind a prefix (self-extracting stubs).
 */
export function findZipEnd(bytes: Uint8Array): number {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const lowest = Math.max(0, bytes.length - ZIP_EOCD_SIZE - 0xffff);
  let i = bytes.length - ZIP_EOCD_SIZE;
  while (i >= lowest) {
    i = bytes.lastIndexOf(0x50, i); // jump between 'P' bytes, the first byte of the signature
    if (i < lowest) return -1;
    if (view.getUint32(i, true) === ZIP_EOCD_SIGNATURE && i + ZIP_EOCD_SIZE + view.getUint16(i + 20, true) === bytes.length) {
      return i;
    }
    i--;
  }
  return -1;
}

/**
 * `acceptEmptyTar`: treat leading zero blocks as an empty tar. True for the top-level input; false when
 * looking for nested archives, where a zero-filled file is just data and an empty tar hides nothing.
 */
export function sniff(bytes: Uint8Array, acceptEmptyTar = true): Sniffed | null {
  if (startsWith(bytes, [0x50, 0x4b, 0x03, 0x04]) || startsWith(bytes, [0x50, 0x4b, 0x05, 0x06])) return 'zip';
  if (startsWith(bytes, [0x1f, 0x8b, 0x08])) return 'gzip';
  if (looksLikeTar(bytes, acceptEmptyTar)) return 'tar';
  if (findZipEnd(bytes) !== -1) return 'zip';
  if (OTHER_ARCHIVES.some((m) => startsWith(bytes, m))) return 'other-archive';
  return null;
}
