// Zip reader over an in-memory buffer. The central directory is the index; every local header is
// cross-checked against it, because extractors that stream local headers would see something else.
import { crc32, inflateRawSync } from 'node:zlib';
import { type EntryKind, type ExtractContext, isOutputTooLarge, zlibCap } from './context.ts';
import { findZipEnd } from './format.ts';
import { decodeDeclaredUtf8, decodeUndeclared } from './names.ts';
import { MAX_LINK_TARGET, normalizeEntryPath } from './path.ts';

const SIG_LOCAL = 0x04034b50;
const SIG_CENTRAL = 0x02014b50;
const SIG_ZIP64_LOCATOR = 0x07064b50;
const CENTRAL_SIZE = 46;
const LOCAL_SIZE = 30;
const FLAG_ENCRYPTED = 0x0001;
const FLAG_STRONG_ENCRYPTION = 0x0040;
const FLAG_UTF8 = 0x0800;
const HOST_UNIX = 3;
const EXTRA_UNICODE_PATH = 0x7075;
const S_IFMT = 0o170000;
const S_IFLNK = 0o120000;
const SPECIAL_TYPES = new Set([0o010000, 0o020000, 0o060000, 0o140000]); // FIFO, char, block, socket

interface Entry {
  readonly raw: string;
  readonly kind: EntryKind;
  readonly flags: number;
  readonly method: number;
  readonly crc: number;
  readonly compSize: number;
  readonly size: number;
  readonly localOffset: number;
  readonly dataStart: number;
}

const bytesEqual = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((v, i) => v === b[i]);

export function readZip(buf: Uint8Array, ctx: ExtractContext): void {
  const { report, limits } = ctx;
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const u16 = (o: number): number => view.getUint16(o, true);
  const u32 = (o: number): number => view.getUint32(o, true);

  const eocd = findZipEnd(buf);
  if (eocd === -1) {
    report.add('corrupt');
    return;
  }
  const countOnDisk = u16(eocd + 8);
  const count = u16(eocd + 10);
  const cdSize = u32(eocd + 12);
  const cdOffset = u32(eocd + 16);
  const zip64 =
    count === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff ||
    (eocd >= 20 && u32(eocd - 20) === SIG_ZIP64_LOCATOR);
  const multiDisk = u16(eocd + 4) !== 0 || u16(eocd + 6) !== 0 || countOnDisk !== count;
  if (zip64 || multiDisk) {
    report.add('unsupported-zip-feature');
    return;
  }
  const cdEnd = cdOffset + cdSize;
  if (cdEnd > eocd) {
    report.add('corrupt');
    return;
  }
  if (cdEnd < eocd) report.add('trailing-data'); // T-E3: bytes between the central directory and its end record

  /** Returns the data offset of a local record, or null (reported) when it is inconsistent. */
  const readLocal = (offset: number, cdName: Uint8Array, method: number, flags: number, compSize: number, raw: string) => {
    if (offset + LOCAL_SIZE > cdOffset || u32(offset) !== SIG_LOCAL) {
      report.add('corrupt', raw);
      return null;
    }
    const nameLength = u16(offset + 26);
    const localName = buf.subarray(offset + LOCAL_SIZE, offset + LOCAL_SIZE + nameLength);
    if (!bytesEqual(localName, cdName)) report.add('conflicting-entry-names', raw);
    if (u16(offset + 8) !== method || (u16(offset + 6) & FLAG_ENCRYPTED) !== (flags & FLAG_ENCRYPTED)) {
      report.add('corrupt', raw);
      return null;
    }
    const dataStart = offset + LOCAL_SIZE + nameLength + u16(offset + 28);
    if (dataStart + compSize > cdOffset) {
      report.add('corrupt', raw);
      return null;
    }
    return dataStart;
  };

  /** Info-ZIP Unicode path field: some extractors use it instead of the header name. */
  const checkExtra = (start: number, end: number, raw: string): void => {
    let i = start;
    while (i + 4 <= end) {
      const id = u16(i);
      const next = i + 4 + u16(i + 2);
      if (next > end) {
        report.add('corrupt', raw);
        return;
      }
      if (id === EXTRA_UNICODE_PATH && next - i >= 9 && buf[i + 4] === 1) {
        const alternative = decodeDeclaredUtf8(buf.subarray(i + 9, next), report);
        if (alternative !== raw) {
          report.add('conflicting-entry-names', raw);
          normalizeEntryPath(alternative, report);
        }
      }
      i = next;
    }
  };

  // Pass 1: read and validate every central directory record.
  const entries: Entry[] = [];
  let p = cdOffset;
  for (let n = 0; n < count; n++) {
    if (p + CENTRAL_SIZE > cdEnd || u32(p) !== SIG_CENTRAL) {
      report.add('corrupt');
      return;
    }
    const madeBy = u16(p + 4);
    const flags = u16(p + 8);
    const method = u16(p + 10);
    const crc = u32(p + 16);
    const compSize = u32(p + 20);
    const size = u32(p + 24);
    const nameEnd = p + CENTRAL_SIZE + u16(p + 28);
    const extraEnd = nameEnd + u16(p + 30);
    const next = extraEnd + u16(p + 32);
    const localOffset = u32(p + 42);
    if (next > cdEnd) {
      report.add('corrupt');
      return;
    }
    if (compSize === 0xffffffff || size === 0xffffffff || localOffset === 0xffffffff || u16(p + 34) !== 0) {
      report.add('unsupported-zip-feature');
      return;
    }
    const nameBytes = buf.subarray(p + CENTRAL_SIZE, nameEnd);
    const raw = (flags & FLAG_UTF8) !== 0 ? decodeDeclaredUtf8(nameBytes, report) : decodeUndeclared(nameBytes, false, report);
    const dataStart = readLocal(localOffset, nameBytes, method, flags, compSize, raw);
    if (dataStart === null) return;
    checkExtra(nameEnd, extraEnd, raw);

    const mode = madeBy >>> 8 === HOST_UNIX ? u32(p + 38) >>> 16 : 0;
    let kind: EntryKind;
    if ((mode & S_IFMT) === S_IFLNK) kind = 'link';
    else if (SPECIAL_TYPES.has(mode & S_IFMT)) kind = 'special';
    else if (raw.endsWith('/') || raw.endsWith('\\')) {
      kind = 'dir';
      if (size !== 0) report.add('corrupt', raw); // extractors do not write a directory's data: hidden content
    } else {
      // A directory mode bit without a trailing slash is still extracted as a file by common tools.
      kind = 'file';
    }
    entries.push({ raw, kind, flags, method, crc, compSize, size, localOffset, dataStart });
    p = next;
  }
  if (p !== cdEnd) {
    report.add('corrupt');
    return;
  }

  // Pass 2: T-B3 overlapping records (non-recursive zip bombs) and data hidden before the first record.
  const ranges = entries.map((e) => [e.localOffset, e.dataStart + e.compSize] as const).sort((a, b) => a[0] - b[0]);
  for (let i = 1; i < ranges.length; i++) {
    const [start] = ranges[i] ?? [0];
    const [, previousEnd] = ranges[i - 1] ?? [0, 0];
    if (start < previousEnd) {
      ctx.stop('overlapping-entries');
      return;
    }
  }
  if ((ranges[0]?.[0] ?? cdOffset) > 0) report.add('trailing-data'); // T-E3: prefix (stub, polyglot)

  // Pass 3: decompress accepted entries.
  const load = (e: Entry): Uint8Array | null => {
    if ((e.flags & (FLAG_ENCRYPTED | FLAG_STRONG_ENCRYPTION)) !== 0) {
      report.add('encrypted-entry', e.raw);
      return null;
    }
    const compressed = buf.subarray(e.dataStart, e.dataStart + e.compSize);
    let data: Uint8Array;
    if (e.method === 0) {
      if (compressed.length > limits.maxFileBytes) {
        report.add('file-too-large', e.raw); // T-B1
        return null;
      }
      data = compressed;
    } else if (e.method === 8) {
      if (e.size > limits.maxFileBytes) {
        report.add('file-too-large', e.raw); // T-B1, declared size
        return null;
      }
      if (ctx.remainingBytes <= 0) {
        ctx.stop('total-size-exceeded');
        return null;
      }
      // T-B3: inflate with a hard output cap; the smallest bound decides which limit was hit.
      const bounds = [
        ['compression-ratio-exceeded', Math.max(limits.ratioFloorBytes, compressed.length * limits.maxCompressionRatio)],
        ['file-too-large', limits.maxFileBytes],
        ['total-size-exceeded', ctx.remainingBytes],
      ] as const;
      let hit: (typeof bounds)[number][0] = bounds[0][0];
      let cap: number = bounds[0][1];
      for (const [issue, bound] of bounds) {
        if (bound < cap) [hit, cap] = [issue, bound];
      }
      try {
        data = inflateRawSync(compressed, { maxOutputLength: zlibCap(cap) });
      } catch (err) {
        if (!isOutputTooLarge(err)) report.add('corrupt', e.raw);
        else if (hit === 'file-too-large') report.add('file-too-large', e.raw);
        else ctx.stop(hit);
        return null;
      }
    } else {
      report.add('unsupported-compression', e.raw);
      return null;
    }
    if (data.length !== e.size) report.add('size-mismatch', e.raw);
    if (crc32(data) >>> 0 !== e.crc) report.add('checksum-mismatch', e.raw);
    return data;
  };

  for (const e of entries) {
    if (ctx.stopped) return;
    // T-C3: a symlink's data is its target; a declared size above the cap is never inflated.
    const target = e.kind === 'link' ? () => (e.size <= MAX_LINK_TARGET && e.compSize <= MAX_LINK_TARGET * 2 ? load(e) : null) : undefined;
    ctx.entry(e.raw, e.kind, () => load(e), target);
  }
}
