// Shared state of one extraction: findings, budgets and the in-memory output.
import { constants as bufferConstants } from 'node:buffer';
import type { Limits } from '../limits/index.ts';
import { Report } from './findings.ts';
import { sniff } from './format.ts';
import { normalizeEntryPath, PathRegistry } from './path.ts';

/** zlib refuses output caps above the maximum buffer size. */
export const zlibCap = (cap: number): number => Math.max(1, Math.min(cap, bufferConstants.MAX_LENGTH));

/** zlib's error when `maxOutputLength` would be exceeded (T-B3). */
export function isOutputTooLarge(err: unknown): boolean {
  return err instanceof RangeError && (err as { code?: unknown }).code === 'ERR_BUFFER_TOO_LARGE';
}

export type EntryKind ='file' | 'dir' | 'link' | 'special' | 'unsupported';

export interface ExtractedFile {
  /** Normalized path inside the archive, e.g. "pkg/SKILL.md". Scanned content: untrusted. */
  readonly path: string;
  readonly data: Uint8Array;
}

export class ExtractContext {
  readonly report = new Report();
  readonly files: ExtractedFile[] = [];
  private readonly registry = new PathRegistry();
  private entryCount = 0;
  private totalBytes = 0;
  /** Set when extraction had to stop early; the rest of the input was not analyzed. */
  stopped = false;

  readonly limits: Limits;
  /** Size of the original (compressed) input, for the overall ratio check (T-B3). */
  private readonly inputLength: number;

  constructor(limits: Limits, inputLength: number) {
    this.limits = limits;
    this.inputLength = inputLength;
  }

  get remainingBytes(): number {
    return this.limits.maxTotalBytes - this.totalBytes;
  }

  stop(issue: 'total-size-exceeded' | 'compression-ratio-exceeded' | 'overlapping-entries' | 'file-count-exceeded'): void {
    this.report.add(issue);
    this.stopped = true;
  }

  /**
   * Records one archive entry. Content is loaded only after the path is accepted, so rejected entries
   * cost no decompression. `load` returns null when the content cannot be read (too large, encrypted,
   * unsupported, corrupt); it reports the reason itself.
   */
  entry(raw: string, kind: EntryKind, load?: () => Uint8Array | null): void {
    if (this.stopped) return;
    this.entryCount++;
    if (this.entryCount > this.limits.maxFileCount) {
      this.stop('file-count-exceeded'); // T-B2
      return;
    }
    if (kind === 'link') this.report.add('link-entry', raw); // T-C3
    if (kind === 'special') this.report.add('special-file', raw); // T-C4
    if (kind === 'unsupported') this.report.add('unsupported-entry-type', raw);

    const path = normalizeEntryPath(raw, this.report);
    if (path === null) return;
    if (path === '') {
      if (kind !== 'dir') this.report.add('corrupt', raw);
      return;
    }
    this.registry.add(path, kind === 'dir', raw, this.report);
    if (kind !== 'file' || load === undefined) return;

    const data = load();
    if (data === null || this.stopped || !this.account(data.length)) return;
    if (sniff(data, false) !== null) this.report.add('nested-archive', raw); // T-E3
    this.files.push(Object.freeze({ path, data }));
  }

  /** Adds extracted bytes to the total budget and the overall ratio check (T-B3). */
  private account(bytes: number): boolean {
    const next = this.totalBytes + bytes;
    if (next > this.limits.maxTotalBytes) {
      this.stop('total-size-exceeded');
      return false;
    }
    if (next > this.limits.ratioFloorBytes && next > this.inputLength * this.limits.maxCompressionRatio) {
      this.stop('compression-ratio-exceeded');
      return false;
    }
    this.totalBytes = next;
    return true;
  }
}
