// Tar reader (ustar, pax, GNU long names) over an in-memory buffer.
import type { EntryKind, ExtractContext } from './context.ts';
import { cString, decodeUndeclared, tryUtf8 } from './names.ts';
import { BLOCK, checksumOk, isAllZero, parseNumeric } from './tar-header.ts';

const roundUp = (n: number): number => Math.ceil(n / BLOCK) * BLOCK;
const USTAR_POSIX = [0x75, 0x73, 0x74, 0x61, 0x72, 0x00]; // "ustar\0"
const META_TYPES = new Set(['x', 'g', 'L', 'K']);

/** Metadata that applies to the next real entry. */
interface Pending {
  paxPath?: string;
  paxSize?: number;
  longName?: string;
  /** Symlink target from pax "linkpath" or a GNU 'K' header (T-C3). */
  linkPath?: Uint8Array;
}

const hasPending = (p: Pending): boolean =>
  p.paxPath !== undefined || p.paxSize !== undefined || p.longName !== undefined || p.linkPath !== undefined;

function kindOf(type: string, name: string): EntryKind {
  switch (type) {
    case '0':
    case '\0':
    case '7':
      return name.endsWith('/') ? 'dir' : 'file';
    case '5':
      return 'dir';
    case '1':
    case '2':
      return 'link';
    case '3':
    case '4':
    case '6':
      return 'special';
    default:
      return 'unsupported';
  }
}

function headerName(header: Uint8Array): Uint8Array {
  const name = cString(header.subarray(0, 100));
  const magic = header.subarray(257, 263);
  // Only POSIX ustar has a prefix field; GNU tar stores timestamps in the same bytes.
  if (!USTAR_POSIX.every((b, i) => magic[i] === b)) return name;
  const prefix = cString(header.subarray(345, 500));
  if (prefix.length === 0) return name;
  const joined = new Uint8Array(prefix.length + 1 + name.length);
  joined.set(prefix, 0);
  joined[prefix.length] = 0x2f;
  joined.set(name, prefix.length + 1);
  return joined;
}

/** Parses pax records ("<len> <key>=<value>\n"). Returns null when malformed. */
function parsePax(data: Uint8Array): Map<string, string> | null {
  const records = new Map<string, string>();
  let i = 0;
  while (i < data.length) {
    let j = i;
    let length = 0;
    while (j < data.length && j - i < 15) {
      const c = data[j] ?? 0;
      if (c < 0x30 || c > 0x39) break;
      length = length * 10 + (c - 0x30);
      j++;
    }
    const end = i + length;
    if (j === i || data[j] !== 0x20 || length <= j - i + 1 || end > data.length || data[end - 1] !== 0x0a) return null;
    const record = tryUtf8(data.subarray(j + 1, end - 1));
    if (record === null) return null;
    const eq = record.indexOf('=');
    if (eq <= 0) return null;
    records.set(record.slice(0, eq), record.slice(eq + 1));
    i = end;
  }
  return records;
}

/** Applies one metadata header. Returns false when extraction must stop (already reported). */
function applyMeta(type: string, data: Uint8Array, pending: Pending, ctx: ExtractContext): boolean {
  const { report } = ctx;
  if (type === 'L') {
    pending.longName = decodeUndeclared(cString(data), true, report);
    return true;
  }
  if (type === 'K') {
    if (pending.linkPath === undefined) pending.linkPath = cString(data); // a pax linkpath wins (T-C3)
    return true;
  }
  const records = parsePax(data);
  if (records === null) {
    report.add('corrupt');
    return false;
  }
  for (const key of records.keys()) {
    if (key.startsWith('GNU.sparse')) {
      report.add('unsupported-tar-feature');
      return false;
    }
  }
  if (type === 'g') {
    if (records.has('path') || records.has('size')) {
      report.add('unsupported-tar-feature');
      return false;
    }
    return true;
  }
  const path = records.get('path');
  if (path !== undefined) pending.paxPath = path;
  const linkPath = records.get('linkpath');
  if (linkPath !== undefined) pending.linkPath = new TextEncoder().encode(linkPath);
  const size = records.get('size');
  if (size !== undefined) {
    if (!/^\d{1,15}$/.test(size)) {
      report.add('corrupt');
      return false;
    }
    pending.paxSize = Number(size);
  }
  return true;
}

function readEnd(buf: Uint8Array, pos: number, pending: Pending, ctx: ExtractContext): void {
  if (hasPending(pending)) ctx.report.add('corrupt'); // metadata with no entry after it
  if (pos + 2 * BLOCK > buf.length) {
    ctx.report.add('corrupt'); // the end marker is two zero blocks
    return;
  }
  // T-E3: anything after the first zero block is invisible to most extractors but read by some (--ignore-zeros).
  if (!isAllZero(buf.subarray(pos + BLOCK))) ctx.report.add('trailing-data');
}

export function readTar(buf: Uint8Array, ctx: ExtractContext): void {
  const { report, limits } = ctx;
  let pos = 0;
  let pending: Pending = {};
  while (!ctx.stopped) {
    if (pos + BLOCK > buf.length) {
      report.add('corrupt'); // truncated, or no end marker
      return;
    }
    const header = buf.subarray(pos, pos + BLOCK);
    if (isAllZero(header)) {
      readEnd(buf, pos, pending, ctx);
      return;
    }
    if (!checksumOk(header)) {
      report.add('checksum-mismatch');
      return;
    }
    const headerSize = parseNumeric(header, 124, 12);
    if (headerSize === null) {
      report.add('corrupt');
      return;
    }
    if (headerSize === 'base256') {
      report.add('unsupported-tar-feature');
      return;
    }
    const type = String.fromCharCode(header[156] ?? 0);
    const dataStart = pos + BLOCK;

    if (META_TYPES.has(type)) {
      if (headerSize > limits.maxMetadataBytes) {
        report.add('metadata-too-large');
        return;
      }
      if (dataStart + headerSize > buf.length) {
        report.add('corrupt');
        return;
      }
      if (!applyMeta(type, buf.subarray(dataStart, dataStart + headerSize), pending, ctx)) return;
      pos = dataStart + roundUp(headerSize);
      continue;
    }

    // pax path wins over a GNU long name, which wins over the header name.
    const raw = pending.paxPath ?? pending.longName ?? decodeUndeclared(headerName(header), true, report);
    const size = pending.paxSize ?? headerSize;
    const linkPath = pending.linkPath ?? cString(header.subarray(157, 257));
    pending = {};
    const kind = kindOf(type, raw);
    if (kind !== 'file' && kind !== 'unsupported' && size !== 0) {
      // Extractors disagree on whether such data is skipped or read as the next header.
      report.add('corrupt', raw);
      return;
    }
    if (dataStart + size > buf.length) {
      report.add('corrupt', raw);
      return;
    }
    // T-C3: only a symlink, type 2, gets its target read; a hardlink, type 1, always blocks.
    const target = type === '2' ? () => linkPath : undefined;
    ctx.entry(
      raw,
      kind,
      () => {
        if (size > limits.maxFileBytes) {
          report.add('file-too-large', raw); // T-B1
          return null;
        }
        return buf.subarray(dataStart, dataStart + size);
      },
      target,
    );
    pos = dataStart + roundUp(size);
  }
}
