// Safe archive extraction into memory (T-B1–B3, T-C1–C5, T-E3, T-G6).
//
// Nothing is written to disk: zip slip and link tricks cannot touch the file system, and later
// analysis reads the same bytes that were checked here (T-C7). Scanned content never throws out
// of this module: every error becomes an INCOMPLETE finding.
import { gunzipSync } from 'node:zlib';
import type { Limits } from '../limits/index.ts';
import { DEFAULT_LIMITS } from '../limits/index.ts';
import type { Finding } from '../types.ts';
import { ExtractContext, type ExtractedFile, isOutputTooLarge, zlibCap } from './context.ts';
import { sniff } from './format.ts';
import { looksLikeTar } from './tar-header.ts';
import { readTar } from './tar.ts';
import { readZip } from './zip.ts';

export type { ExtractedFile } from './context.ts';

/** `gzip`: one gzipped file inside a package, read as that file (never the outer input). */
export type ArchiveFormat = 'zip' | 'tar' | 'tar+gzip' | 'gzip';

export interface ExtractResult {
  /** Detected from magic bytes; null when the input was not recognized or could not be opened. */
  readonly format: ArchiveFormat | null;
  /** Extracted regular files, in archive order. Duplicates are kept: every copy is analyzed. */
  readonly files: readonly ExtractedFile[];
  readonly findings: readonly Finding[];
  /** False when any part of the input was not analyzed (fail closed, T-G6). */
  readonly complete: boolean;
}

/** T-B3: gunzip with a hard output cap derived from the ratio and total-size limits. */
function gunzipBounded(input: Uint8Array, ctx: ExtractContext): Uint8Array | null {
  const { limits } = ctx;
  const ratioCap = Math.max(limits.ratioFloorBytes, input.length * limits.maxCompressionRatio);
  // What earlier files left of the total (T-E3); at 0, zlibCap still asks for one byte and the cap is hit.
  const sizeCap = ctx.remainingBytes;
  try {
    return gunzipSync(input, { maxOutputLength: zlibCap(Math.min(ratioCap, sizeCap)) });
  } catch (err) {
    if (!isOutputTooLarge(err)) ctx.report.add('corrupt');
    else ctx.stop(ratioCap < sizeCap ? 'compression-ratio-exceeded' : 'total-size-exceeded');
    return null;
  }
}

/**
 * Name of the file inside a gzipped one: its file name without a final ".gz" or ".gzip" (any case), or the
 * whole file name when nothing but dots would be left. Never from the gzip header, which the packer chose.
 */
export function gunzippedName(path: string): string {
  const name = path.slice(path.lastIndexOf('/') + 1);
  const stem = name.replace(/\.gz(?:ip)?$/i, '');
  return /^\.*$/.test(stem) ? name : stem;
}

/** Reads an archive into a context; also opens archives nested in it (T-E3). */
export function openArchive(input: Uint8Array, ctx: ExtractContext): ArchiveFormat | null {
  if (input.length > ctx.limits.maxInputBytes) {
    ctx.report.add('input-too-large'); // T-B1
    return null;
  }
  switch (sniff(input)) {
    case 'zip':
      readZip(input, ctx);
      return 'zip';
    case 'tar':
      readTar(input, ctx);
      return 'tar';
    case 'gzip': {
      const inner = gunzipBounded(input, ctx);
      if (inner === null) return null;
      if (!looksLikeTar(inner)) {
        // T-E3: inside a package, one gzipped file (types.d.ts.gz, data.csv.gz) is read as that file, through
        // the same entry checks and budgets as any other. The outer input has no name to give it.
        if (ctx.nestedPath === undefined) {
          ctx.report.add('unknown-format');
          return null;
        }
        ctx.entry(gunzippedName(ctx.nestedPath), 'file', () => inner);
        return 'gzip';
      }
      readTar(inner, ctx);
      return 'tar+gzip';
    }
    default:
      ctx.report.add('unknown-format'); // T-E3
      return null;
  }
}

export function extractArchive(input: Uint8Array, limits: Limits = DEFAULT_LIMITS): ExtractResult {
  const ctx = new ExtractContext(limits, input.length, openArchive);
  let format: ArchiveFormat | null = null;
  try {
    format = openArchive(input, ctx);
  } catch {
    // T-G6: an unexpected error is never a clean result.
    ctx.report.add('internal-error');
    ctx.stopped = true;
  }
  try {
    ctx.finish(); // T-C3: judges symlinks once every entry is known
  } catch {
    ctx.report.add('internal-error');
    ctx.stopped = true;
  }
  return Object.freeze({
    format,
    files: Object.freeze([...ctx.files]),
    findings: Object.freeze([...ctx.report.findings]),
    complete: ctx.report.noIncomplete && !ctx.stopped,
  });
}
