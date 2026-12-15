// Shared state of one extraction: findings, budgets and the in-memory output.
import { constants as bufferConstants } from 'node:buffer';
import type { Limits } from '../limits/index.ts';
import { Report } from './findings.ts';
import { sniff } from './format.ts';
import { tryUtf8 } from './names.ts';
import { crossesLink, internalLinkTarget, linkKey, MAX_LINK_TARGET, normalizeEntryPath, PathRegistry } from './path.ts';

/** A symlink whose target was read; judged once every entry is known (T-C3). */
interface PendingLink {
  readonly raw: string;
  readonly path: string | null;
  readonly target: string | null;
}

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
  private readonly links: PendingLink[] = [];
  /** An entry path had ".." segments: through a link it could land anywhere (T-C3). */
  private dotDotEntry = false;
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
  entry(raw: string, kind: EntryKind, load?: () => Uint8Array | null, linkTarget?: () => Uint8Array | null): void {
    if (this.stopped) return;
    this.entryCount++;
    if (this.entryCount > this.limits.maxFileCount) {
      this.stop('file-count-exceeded'); // T-B2
      return;
    }
    // T-C3: a link without a readable target (hardlink, local link) blocks at once; a symlink waits for finish().
    if (kind === 'link' && linkTarget === undefined) this.report.add('link-entry', raw);
    if (kind === 'special') this.report.add('special-file', raw); // T-C4
    if (kind === 'unsupported') this.report.add('unsupported-entry-type', raw);
    if (raw.split(/[\\/]/).includes('..')) this.dotDotEntry = true;

    const path = normalizeEntryPath(raw, this.report);
    if (kind === 'link' && linkTarget !== undefined) {
      const bytes = linkTarget();
      const target = bytes !== null && bytes.length <= MAX_LINK_TARGET && this.account(bytes.length) ? tryUtf8(bytes) : null;
      this.links.push({ raw, path: path === '' ? null : path, target });
    }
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

  /**
   * T-C3: judges the symlinks once every entry is known. A link counts as internal only when its target
   * stays inside the package and no link resolves through another one (in any letter case or Unicode
   * form), no entry path has ".." segments and extraction finished; every other link blocks.
   */
  finish(): void {
    const keys = new Set<string>();
    for (const l of this.links) if (l.path !== null) keys.add(linkKey(l.path));
    let internal: string | undefined;
    for (const l of this.links) {
      const resolved =
        l.path === null || l.target === null || this.stopped || this.dotDotEntry ? null : internalLinkTarget(l.path, l.target);
      if (resolved === null || l.path === null || crossesLink(l.path, keys, false) || crossesLink(resolved, keys, true)) {
        this.report.add('link-entry', l.raw);
      } else {
        internal ??= l.raw;
      }
    }
    this.links.length = 0;
    if (internal !== undefined) this.report.add('internal-link', internal);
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
