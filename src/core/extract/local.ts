// Reads a package from the local disk into memory: a directory, an archive file or one plain file
// (T-B1–B3, T-C3, T-C4, T-C7, T-E3, T-G6).
//
// - Links inside a directory are never followed; they are reported (T-C3). Only the target the user named
//   may itself be a link.
// - Devices, FIFOs and sockets are never opened (T-C4): opening a FIFO would block the scan.
// - Every file is opened once and read from that one handle; analysis runs on the in-memory copy (T-C7).
//   The handle must still be the checked file (device, inode, size, change times) before and after the
//   read: a file swapped for a link or another file, or rewritten, between the check and the read is
//   refused (T-C3, T-C7).
// - Node has no openat, so paths are resolved again for every file. After each check, read and listing,
//   the parent directory must still be the checked one (device and inode) and reached without links (its
//   real path is the expected one); a directory swapped for a link during the walk stops it (T-C7).
//   A swap that is undone before the next check cannot be seen this way; the file itself is still checked.
// - The walk is iterative and stops listing once the entry count limit is passed (T-B2), so a huge tree
//   costs no more than the limit.
// - Scanned content never throws out of this module: every error becomes an INCOMPLETE finding (T-G6).
import {
  type BigIntStats,
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  opendirSync,
  openSync,
  readSync,
  realpathSync,
  statSync,
} from 'node:fs';
import { basename, join } from 'node:path';
import { DEFAULT_LIMITS, type Limits } from '../limits/index.ts';
import type { Finding } from '../types.ts';
import { type EntryKind, ExtractContext, type ExtractedFile } from './context.ts';
import { sniff } from './format.ts';
import { extractArchive, openArchive } from './index.ts';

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

type Version = Pick<BigIntStats, 'size' | 'mtimeNs' | 'ctimeNs'>;

/** T-C7: same size and the same modification and change times (a write, or a reset of the time, moves ctime). */
export function unchangedSince(before: Version, after: Version): boolean {
  return before.size === after.size && before.mtimeNs === after.mtimeNs && before.ctimeNs === after.ctimeNs;
}

/**
 * Reads a regular file that was checked with `expected`, from one handle. The handle must still be a regular
 * file with the same device and inode, unchanged since the check (T-C3, T-C7); the read must return exactly
 * its size and leave it unchanged. Files above `maxBytes` are refused. `whileOpen` is a test hook, called
 * between the check of the handle and the read.
 */
export function readRegularFile(
  path: string,
  expected: BigIntStats,
  maxBytes: number,
  followLink = false,
  whileOpen?: () => void,
): Uint8Array | ReadFailure {
  let fd: number;
  try {
    fd = openSync(path, constants.O_RDONLY | NON_BLOCK | (followLink ? 0 : NO_FOLLOW));
  } catch (err) {
    return (err as { code?: unknown }).code === 'ELOOP' ? 'changed' : 'unreadable';
  }
  try {
    const st = fstatSync(fd, { bigint: true });
    if (!st.isFile() || st.ino !== expected.ino || st.dev !== expected.dev || !unchangedSince(expected, st)) return 'changed';
    if (st.size > BigInt(maxBytes)) return 'too-large';
    whileOpen?.();
    const size = Number(st.size);
    const buf = new Uint8Array(size + 1); // one extra byte detects growth during the read
    let total = 0;
    while (total < buf.length) {
      const n = readSync(fd, buf, total, buf.length - total, null);
      if (n === 0) break;
      total += n;
    }
    if (total !== size || !unchangedSince(st, fstatSync(fd, { bigint: true }))) return 'changed';
    return buf.subarray(0, total);
  } catch {
    return 'unreadable';
  } finally {
    closeSync(fd);
  }
}

const FAILURE_ISSUE = { 'too-large': 'file-too-large', changed: 'changed-during-read', unreadable: 'unreadable' } as const;

/** Lists one directory, sorted, taking at most `budget` names; null when it cannot be read. */
export function listDir(full: string, budget: number): string[] | null {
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

/** Test hook: called before an entry is checked and before it is read or listed, to change the tree meanwhile. */
export type Probe = (rel: string, stage: 'check' | 'read') => void;

const parentOf = (rel: string): string => rel.slice(0, Math.max(0, rel.lastIndexOf('/')));

function walk(root: string, rootStat: BigIntStats, ctx: ExtractContext, probe?: Probe): void {
  let rootReal: string;
  try {
    rootReal = realpathSync.native(root);
  } catch {
    ctx.report.add('unreadable');
    return;
  }
  const local = (base: string, rel: string): string => (rel === '' ? base : join(base, ...rel.split('/')));
  const dirs = new Map<string, BigIntStats>([['', rootStat]]); // every checked directory, by relative path
  /** T-C7: the directory is still the checked one, and no link leads to it. */
  const intact = (rel: string): boolean => {
    const checked = dirs.get(rel);
    try {
      const st = statSync(local(root, rel), { bigint: true });
      return (
        checked !== undefined &&
        st.isDirectory() &&
        st.dev === checked.dev &&
        st.ino === checked.ino &&
        realpathSync.native(local(root, rel)) === local(rootReal, rel)
      );
    } catch {
      return false;
    }
  };
  const changed = (rel: string): void => {
    if (rel === '') ctx.report.add('changed-during-read');
    else ctx.report.add('changed-during-read', rel);
    ctx.stopped = true; // the tree is being changed: nothing read through it from now on is trusted
  };

  // Each entry is listed at most once; listing stops one past the count limit, which ExtractContext then
  // reports. The stack therefore never holds more than maxFileCount + 1 names.
  let budget = ctx.limits.maxFileCount + 1;
  const stack: string[] = [];
  const push = (rel: string): void => {
    probe?.(rel, 'read');
    const names = listDir(local(root, rel), budget);
    if (names === null) {
      if (rel === '') ctx.report.add('unreadable');
      else ctx.report.add('unreadable', rel);
      return;
    }
    if (!intact(rel)) return changed(rel);
    budget -= names.length;
    for (let i = names.length - 1; i >= 0; i--) stack.push(rel === '' ? (names[i] as string) : `${rel}/${names[i] as string}`);
  };

  push('');
  while (!ctx.stopped) {
    const rel = stack.pop();
    if (rel === undefined) return;
    const full = local(root, rel);
    const parent = parentOf(rel);
    probe?.(rel, 'check');
    let st: BigIntStats;
    try {
      st = lstatSync(full, { bigint: true });
    } catch {
      ctx.report.add('unreadable', rel);
      continue;
    }
    if (!intact(parent)) return changed(parent);
    const kind = kindOf(st);
    ctx.entry(rel, kind, () => {
      if (st.size > BigInt(ctx.limits.maxFileBytes)) {
        ctx.report.add('file-too-large', rel); // T-B1: refused before reading
        return null;
      }
      probe?.(rel, 'read');
      const data = readRegularFile(full, st, ctx.limits.maxFileBytes);
      if (!intact(parent)) {
        changed(parent);
        return null;
      }
      if (data instanceof Uint8Array) return data;
      ctx.report.add(FAILURE_ISSUE[data], rel);
      return null;
    });
    if (kind === 'dir' && !ctx.stopped) {
      dirs.set(rel, st);
      push(rel);
    }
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

export function readLocal(target: string, limits: Limits = DEFAULT_LIMITS, probe?: Probe): LocalResult {
  // No compression on disk: the ratio check (T-B3) does not apply, the total size limit still does.
  const ctx = new ExtractContext(limits, Number.MAX_SAFE_INTEGER, openArchive);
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
      walk(target, st, ctx, probe);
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
  ctx.finish(); // local links have no target read and already blocked; this only keeps the contract
  return Object.freeze({
    kind,
    files: Object.freeze([...ctx.files]),
    findings: Object.freeze([...ctx.report.findings]),
    complete: ctx.report.noIncomplete && !ctx.stopped,
  });
}
