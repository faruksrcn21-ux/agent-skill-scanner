// Reads a package from the local disk into memory: a directory, an archive file or one plain file
// (T-B1–B3, T-C3, T-C4, T-E3, T-G6).
//
// - Links inside a directory are never followed; they are reported (T-C3). Only the target the user named
//   may itself be a link.
// - Devices, FIFOs and sockets are never opened (T-C4): opening a FIFO would block the scan.
// - Every file is opened, then checked again on the open handle: a file swapped for a link or another file
//   between the check and the read is refused (T-C3, time-of-check / time-of-use).
// - The walk is iterative and stops listing once the entry count limit is passed (T-B2), so a huge tree
//   costs no more than the limit.
// - Scanned content never throws out of this module: every error becomes an INCOMPLETE finding (T-G6).
import { type BigIntStats, closeSync, constants, fstatSync, lstatSync, opendirSync, openSync, readSync, statSync } from 'node:fs';
import { basename, join } from 'node:path';
import { DEFAULT_LIMITS, type Limits } from '../limits/index.ts';
import type { Finding } from '../types.ts';
import { type EntryKind, ExtractContext, type ExtractedFile } from './context.ts';
import { sniff } from './format.ts';
import { extractArchive } from './index.ts';

export type LocalKind = 'directory' | 'archive' | 'file';

export interface LocalResult {
  /** What the target turned out to be; null when it could not be read or is not a file or directory. */
  readonly kind: LocalKind | null;
  readonly files: readonly ExtractedFile[];
  readonly findings: readonly Finding[];
  /** False when any part of the target was not analyzed (fail closed, T-G6). */
  readonly complete: boolean;
}

type StatsLike = Pick<
  BigIntStats,
  'isFile' | 'isDirectory' | 'isSymbolicLink' | 'isFIFO' | 'isSocket' | 'isBlockDevice' | 'isCharacterDevice'
>;

/** Entry kind of a stat result taken without following links. */
export function kindOf(st: StatsLike): EntryKind {
  if (st.isSymbolicLink()) return 'link';
  if (st.isFile()) return 'file';
  if (st.isDirectory()) return 'dir';
  if (st.isFIFO() || st.isSocket() || st.isBlockDevice() || st.isCharacterDevice()) return 'special';
  return 'unsupported';
}

export type ReadFailure = 'too-large' | 'changed' | 'unreadable';

/** O_NOFOLLOW where the platform has it (not on Windows, where lstat + handle checks do the work). */
const NO_FOLLOW = (constants as { O_NOFOLLOW?: number }).O_NOFOLLOW ?? 0;
/**
 * O_NONBLOCK where the platform has it: a FIFO swapped in after the check must not block the open (T-C4);
 * the handle check below then refuses it. No effect on regular files.
 */
const NON_BLOCK = (constants as { O_NONBLOCK?: number }).O_NONBLOCK ?? 0;

/**
 * Reads a regular file that was checked with `expected`. The open handle must still be a regular file with
 * the same device and inode; at most `maxBytes` are accepted, however much the file grew meanwhile.
 */
export function readRegularFile(path: string, expected: BigIntStats, maxBytes: number, followLink = false): Uint8Array | ReadFailure {
  let fd: number;
  try {
    fd = openSync(path, constants.O_RDONLY | NON_BLOCK | (followLink ? 0 : NO_FOLLOW));
  } catch (err) {
    return (err as { code?: unknown }).code === 'ELOOP' ? 'changed' : 'unreadable';
  }
  try {
    const st = fstatSync(fd, { bigint: true });
    if (!st.isFile() || st.ino !== expected.ino || st.dev !== expected.dev) return 'changed';
    const capacity = Math.min(Number(st.size), maxBytes) + 1; // one extra byte detects growth past the limit
    const buf = new Uint8Array(capacity);
    let total = 0;
    while (total < capacity) {
      const n = readSync(fd, buf, total, capacity - total, null);
      if (n === 0) break;
      total += n;
    }
    return total > maxBytes ? 'too-large' : buf.subarray(0, total);
  } catch {
    return 'unreadable';
  } finally {
    closeSync(fd);
  }
}

const FAILURE_ISSUE = { 'too-large': 'file-too-large', changed: 'changed-during-read', unreadable: 'unreadable' } as const;

/** Lists one directory, sorted, taking at most `budget` names. */
function listDir(full: string, budget: number): string[] | null {
  let dir;
  try {
    dir = opendirSync(full);
  } catch {
    return null;
  }
  try {
    const names: string[] = [];
    for (let e = dir.readSync(); e !== null && names.length < budget; e = dir.readSync()) names.push(e.name);
    return names.sort();
  } catch {
    return null;
  } finally {
    dir.closeSync();
  }
}

function walk(root: string, ctx: ExtractContext): void {
  // Each entry is listed at most once; listing stops one past the count limit, which ExtractContext then
  // reports. The stack therefore never holds more than maxFileCount + 1 names.
  let budget = ctx.limits.maxFileCount + 1;
  const push = (stack: string[], rel: string): boolean => {
    const names = listDir(rel === '' ? root : join(root, ...rel.split('/')), budget);
    if (names === null) return false;
    budget -= names.length;
    for (let i = names.length - 1; i >= 0; i--) stack.push(rel === '' ? (names[i] as string) : `${rel}/${names[i] as string}`);
    return true;
  };

  const stack: string[] = [];
  if (!push(stack, '')) {
    ctx.report.add('unreadable');
    return;
  }
  while (!ctx.stopped) {
    const rel = stack.pop();
    if (rel === undefined) return;
    const full = join(root, ...rel.split('/'));
    let st: BigIntStats;
    try {
      st = lstatSync(full, { bigint: true });
    } catch {
      ctx.report.add('unreadable', rel);
      continue;
    }
    const kind = kindOf(st);
    ctx.entry(rel, kind, () => {
      if (st.size > BigInt(ctx.limits.maxFileBytes)) {
        ctx.report.add('file-too-large', rel); // T-B1: refused before reading
        return null;
      }
      const data = readRegularFile(full, st, ctx.limits.maxFileBytes);
      if (data instanceof Uint8Array) return data;
      ctx.report.add(FAILURE_ISSUE[data], rel);
      return null;
    });
    if (kind === 'dir' && !ctx.stopped && !push(stack, rel)) ctx.report.add('unreadable', rel);
  }
}

/** The target the user named is a file: an archive (by magic bytes, T-E3) or one plain file. */
function readFileTarget(target: string, st: BigIntStats, ctx: ExtractContext): LocalResult | LocalKind | null {
  if (st.size > BigInt(ctx.limits.maxInputBytes)) {
    ctx.report.add('input-too-large'); // T-B1: refused before reading
    return null;
  }
  const data = readRegularFile(target, st, ctx.limits.maxInputBytes, true);
  if (!(data instanceof Uint8Array)) {
    ctx.report.add(data === 'too-large' ? 'input-too-large' : FAILURE_ISSUE[data]);
    return null;
  }
  if (sniff(data) !== null) {
    const r = extractArchive(data, ctx.limits);
    return { kind: 'archive', files: r.files, findings: r.findings, complete: r.complete };
  }
  const name = basename(target);
  ctx.entry(name, 'file', () => {
    if (data.length <= ctx.limits.maxFileBytes) return data;
    ctx.report.add('file-too-large', name);
    return null;
  });
  return 'file';
}

export function readLocal(target: string, limits: Limits = DEFAULT_LIMITS): LocalResult {
  // No compression on disk: the ratio check (T-B3) does not apply, the total size limit still does.
  const ctx = new ExtractContext(limits, Number.MAX_SAFE_INTEGER);
  let kind: LocalKind | null = null;
  try {
    let st: BigIntStats | undefined;
    try {
      st = statSync(target, { bigint: true }); // the named target may be a link; nothing below it is followed
    } catch {
      ctx.report.add('unreadable');
    }
    if (st?.isDirectory()) {
      kind = 'directory';
      walk(target, ctx);
    } else if (st?.isFile()) {
      const out = readFileTarget(target, st, ctx);
      if (out !== null && typeof out === 'object') return Object.freeze(out);
      kind = out;
    } else if (st !== undefined) {
      ctx.report.add(kindOf(st) === 'special' ? 'special-file' : 'unsupported-entry-type', basename(target)); // T-C4
    }
  } catch {
    ctx.report.add('internal-error'); // T-G6
    ctx.stopped = true;
  }
  return Object.freeze({
    kind,
    files: Object.freeze([...ctx.files]),
    findings: Object.freeze([...ctx.report.findings]),
    complete: ctx.report.noIncomplete && !ctx.stopped,
  });
}
