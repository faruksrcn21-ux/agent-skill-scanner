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

/** Opens an archive into a context (index.ts passes its reader here, so this module imports no reader). */
export type Opener = (input: Uint8Array, ctx: ExtractContext) => unknown;

/** Budgets of one whole extraction, shared by every nested archive in it (T-B2, T-B3). */
interface Budget {
  entries: number;
  bytes: number;
  stopped: boolean;
}

export class ExtractContext {
  readonly report: Report;
  /** Shared with nested contexts: one list for the whole package. */
  readonly files: ExtractedFile[];
  private readonly registry = new PathRegistry();
  private readonly links: PendingLink[] = [];
  /** An entry path had ".." segments: through a link it could land anywhere (T-C3). */
  private dotDotEntry = false;
  private readonly budget: Budget;

  readonly limits: Limits;
  /** Size of the original (compressed) input, for the overall ratio check (T-B3). */
  private readonly inputLength: number;
  private readonly opener: Opener | undefined;
  /** Archive level: 1 for the outer archive (T-E3). */
  private readonly depth: number;
  /** Prefix of every path in this archive: "" outside, "<archive path>!/" inside a nested one. */
  private readonly base: string;
  /** Path of this archive inside its parent, as normalized there; undefined for the outer input. */
  readonly nestedPath: string | undefined;

  constructor(limits: Limits, inputLength: number, opener?: Opener, parent?: { readonly ctx: ExtractContext; readonly path: string }) {
    this.limits = limits;
    this.inputLength = inputLength;
    this.opener = opener;
    if (parent === undefined) {
      this.report = new Report();
      this.files = [];
      this.budget = { entries: 0, bytes: 0, stopped: false };
      this.depth = 1;
      this.base = '';
      this.nestedPath = undefined;
    } else {
      const archive = parent.ctx.base + parent.path;
      this.report = new Report(parent.ctx.report.findings, archive);
      this.files = parent.ctx.files;
      this.budget = parent.ctx.budget;
      this.depth = parent.ctx.depth + 1;
      this.base = `${archive}!/`;
      this.nestedPath = parent.path;
    }
  }

  /** Set when extraction had to stop early; the rest of the input (every level) was not analyzed. */
  get stopped(): boolean {
    return this.budget.stopped;
  }

  set stopped(value: boolean) {
    this.budget.stopped = value;
  }

  get remainingBytes(): number {
    return this.limits.maxTotalBytes - this.budget.bytes;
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
    this.budget.entries++;
    if (this.budget.entries > this.limits.maxFileCount) {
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
    this.files.push(Object.freeze({ path: this.base + path, data }));
    const format = sniff(data, false);
    if (format !== null) this.nested(path, raw, data, format === 'other-archive'); // T-E3
  }

  /**
   * T-E3: opens an archive found inside this one, in memory, under the same budgets (T-B2, T-B3). Beyond
   * maxArchiveDepth, or in a format that cannot be read, it is reported as not analyzed.
   */
  private nested(path: string, raw: string, data: Uint8Array, unreadable: boolean): void {
    if (unreadable || this.opener === undefined || this.depth >= this.limits.maxArchiveDepth) {
      this.report.add('nested-archive', raw);
      return;
    }
    const child = new ExtractContext(this.limits, this.inputLength, this.opener, { ctx: this, path });
    try {
      this.opener(data, child);
      child.finish();
    } catch {
      child.report.add('internal-error'); // T-G6
      child.stopped = true;
    }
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
    const next = this.budget.bytes + bytes;
    if (next > this.limits.maxTotalBytes) {
      this.stop('total-size-exceeded');
      return false;
    }
    if (next > this.limits.ratioFloorBytes && next > this.inputLength * this.limits.maxCompressionRatio) {
      this.stop('compression-ratio-exceeded');
      return false;
    }
    this.budget.bytes = next;
    return true;
  }
}
