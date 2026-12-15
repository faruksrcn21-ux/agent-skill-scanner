// In-memory archive builders for tests. No binary fixtures are committed (T-J2):
// every malformed archive is generated here, and file contents are inert text.
import { crc32, deflateRawSync, gzipSync } from 'node:zlib';

export const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const toBytes = (d: Uint8Array | string | undefined): Uint8Array =>
  d === undefined ? new Uint8Array(0) : typeof d === 'string' ? enc(d) : d;

function concat(parts: readonly Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export const gzip = (data: Uint8Array): Uint8Array => gzipSync(data);

// ---------------------------------------------------------------- tar

export interface TarEntry {
  name: string;
  data?: Uint8Array | string;
  /** Typeflag character; default '0' (or '5' when the name ends in '/'). */
  type?: string;
  linkname?: string;
  /** ustar prefix field. */
  prefix?: string;
  /** Overrides the size written in the header (data is still written as-is). */
  headerSize?: number;
  /** Raw name bytes, overriding `name`. */
  nameBytes?: Uint8Array;
  /** pax records emitted in an 'x' header before this entry. */
  pax?: Record<string, string>;
  /** Emits a GNU 'L' long-name header before this entry. */
  gnuLongName?: string;
  /** Emits a GNU 'K' long-link-name header before this entry. */
  gnuLongLink?: string;
  corruptChecksum?: boolean;
}

function writeField(h: Uint8Array, off: number, len: number, bytes: Uint8Array): void {
  h.set(bytes.subarray(0, len), off);
}
const octal = (n: number, len: number): Uint8Array => enc(n.toString(8).padStart(len - 1, '0') + '\0');

function tarHeader(e: TarEntry, size: number, type: string): Uint8Array {
  const h = new Uint8Array(512);
  writeField(h, 0, 100, e.nameBytes ?? enc(e.name));
  writeField(h, 100, 8, octal(0o644, 8));
  writeField(h, 108, 8, octal(0, 8));
  writeField(h, 116, 8, octal(0, 8));
  writeField(h, 124, 12, octal(size, 12));
  writeField(h, 136, 12, octal(0, 12));
  h[156] = type.charCodeAt(0);
  writeField(h, 157, 100, enc(e.linkname ?? ''));
  writeField(h, 257, 6, enc('ustar\0'));
  writeField(h, 263, 2, enc('00'));
  writeField(h, 345, 155, enc(e.prefix ?? ''));
  h.fill(0x20, 148, 156);
  let sum = 0;
  for (const b of h) sum += b;
  if (e.corruptChecksum) sum += 1;
  writeField(h, 148, 8, enc(sum.toString(8).padStart(6, '0') + '\0 '));
  return h;
}

const pad512 = (n: number): Uint8Array => new Uint8Array((512 - (n % 512)) % 512);

export function paxRecord(key: string, value: string): string {
  const body = ` ${key}=${value}\n`;
  const bodyLen = enc(body).length;
  for (let n = bodyLen + 1; ; n++) if (n === bodyLen + String(n).length) return `${n}${body}`;
}

function tarRecord(e: TarEntry, size: number, type: string, data: Uint8Array): Uint8Array[] {
  return [tarHeader(e, size, type), data, pad512(data.length)];
}

export function tar(entries: readonly TarEntry[], opts: { omitEnd?: boolean; trailer?: Uint8Array } = {}): Uint8Array {
  const parts: Uint8Array[] = [];
  for (const e of entries) {
    if (e.gnuLongName !== undefined) {
      const d = enc(`${e.gnuLongName}\0`);
      parts.push(...tarRecord({ name: '././@LongLink' }, d.length, 'L', d));
    }
    if (e.gnuLongLink !== undefined) {
      const d = enc(`${e.gnuLongLink}\0`);
      parts.push(...tarRecord({ name: '././@LongLink' }, d.length, 'K', d));
    }
    if (e.pax !== undefined) {
      const d = enc(Object.entries(e.pax).map(([k, v]) => paxRecord(k, v)).join(''));
      parts.push(...tarRecord({ name: 'PaxHeader' }, d.length, 'x', d));
    }
    const data = toBytes(e.data);
    const type = e.type ?? (e.name.endsWith('/') ? '5' : '0');
    parts.push(...tarRecord(e, e.headerSize ?? data.length, type, data));
  }
  if (!opts.omitEnd) parts.push(new Uint8Array(1024));
  if (opts.trailer) parts.push(opts.trailer);
  return concat(parts);
}

// ---------------------------------------------------------------- zip

export interface ZipEntry {
  name: string;
  data?: Uint8Array | string;
  /** 0 = stored, 8 = deflate, anything else is written as-is. */
  method?: number;
  /** Full st_mode (e.g. 0o120777 for a symlink); host is Unix when set. */
  unixMode?: number;
  flags?: number;
  /** Different name in the local header (central header uses `name`). */
  localName?: string;
  /** Raw central-directory name bytes, overriding `name`. */
  nameBytes?: Uint8Array;
  /** Overrides the uncompressed size in both headers. */
  declaredSize?: number;
  /** Overrides the CRC in both headers. */
  crc?: number;
  /** Central-directory extra field. */
  extra?: Uint8Array;
  /** Point this central entry at the local record of another entry (overlap). */
  aliasOf?: number;
}

interface LocalInfo {
  offset: number;
  method: number;
  crc: number;
  compSize: number;
  size: number;
}

function u16(n: number): Uint8Array {
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, n, true);
  return b;
}
function u32(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0, true);
  return b;
}

export function unicodePathExtra(name: string, forName: string): Uint8Array {
  const n = enc(name);
  return concat([u16(0x7075), u16(5 + n.length), new Uint8Array([1]), u32(crc32(enc(forName))), n]);
}

export function zip(
  entries: readonly ZipEntry[],
  opts: { prefix?: Uint8Array; comment?: string; betweenCdAndEocd?: Uint8Array } = {},
): Uint8Array {
  const prefix = opts.prefix ?? new Uint8Array(0);
  const locals: Uint8Array[] = [];
  const infos: (LocalInfo | undefined)[] = [];
  let offset = prefix.length;
  for (const e of entries) {
    if (e.aliasOf !== undefined) {
      infos.push(undefined);
      continue;
    }
    const data = toBytes(e.data);
    const method = e.method ?? 8;
    const comp = method === 8 ? deflateRawSync(data) : data;
    const info: LocalInfo = {
      offset,
      method,
      crc: e.crc ?? crc32(data),
      compSize: comp.length,
      size: e.declaredSize ?? data.length,
    };
    const name = e.localName !== undefined ? enc(e.localName) : (e.nameBytes ?? enc(e.name));
    const header = concat([
      u32(0x04034b50), u16(20), u16(e.flags ?? 0x800), u16(method), u16(0), u16(0x21),
      u32(info.crc), u32(info.compSize), u32(info.size), u16(name.length), u16(0), name,
    ]);
    locals.push(header, comp);
    offset += header.length + comp.length;
    infos.push(info);
  }
  const cdOffset = offset;
  const central: Uint8Array[] = [];
  entries.forEach((e, i) => {
    const info = infos[e.aliasOf ?? i];
    if (info === undefined) throw new Error('bad aliasOf');
    const name = e.nameBytes ?? enc(e.name);
    const extra = e.extra ?? new Uint8Array(0);
    const mode = e.unixMode ?? (e.name.endsWith('/') ? 0o040755 : 0o100644);
    central.push(concat([
      u32(0x02014b50), u16((3 << 8) | 20), u16(20), u16(e.flags ?? 0x800), u16(info.method), u16(0), u16(0x21),
      u32(info.crc), u32(info.compSize), u32(info.size), u16(name.length), u16(extra.length), u16(0),
      u16(0), u16(0), u32(mode << 16), u32(info.offset), name, extra,
    ]));
  });
  const cd = concat(central);
  const between = opts.betweenCdAndEocd ?? new Uint8Array(0);
  const comment = enc(opts.comment ?? '');
  const eocd = concat([
    u32(0x06054b50), u16(0), u16(0), u16(entries.length), u16(entries.length),
    u32(cd.length), u32(cdOffset), u16(comment.length), comment,
  ]);
  return concat([prefix, ...locals, cd, between, eocd]);
}

/** Deterministic PRNG (mulberry32) for robustness tests. */
export function prng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Bytes that do not compress (ratio ≈ 1). */
export function noise(length: number, seed = 1): Uint8Array {
  const r = prng(seed);
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i++) out[i] = Math.floor(r() * 256);
  return out;
}
