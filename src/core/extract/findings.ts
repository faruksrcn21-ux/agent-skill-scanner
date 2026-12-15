// Every finding the extractor can produce, with its threat ID and severity in one place.
import type { Finding, Severity, ThreatId } from '../types.ts';

export const EXTRACT_ISSUES = {
  // Input and structure (T-G6: anything that cannot be analyzed is INCOMPLETE).
  'input-too-large': ['T-B1', 'incomplete', 'Input archive exceeds the size limit; it was not analyzed.'],
  'unknown-format': ['T-E3', 'incomplete', 'Input is not a supported archive format (zip, tar, tar.gz); it was not analyzed.'],
  corrupt: ['T-G6', 'incomplete', 'Archive structure is malformed or truncated; analysis is incomplete.'],
  'checksum-mismatch': ['T-G6', 'incomplete', 'Header checksum or CRC does not match; the archive is corrupt or tampered with.'],
  'encrypted-entry': ['T-G6', 'incomplete', 'Entry is encrypted and cannot be analyzed.'],
  'unsupported-compression': ['T-G6', 'incomplete', 'Entry uses an unsupported compression method and cannot be analyzed.'],
  'unsupported-entry-type': ['T-G6', 'incomplete', 'Entry has an unsupported type and cannot be analyzed.'],
  'unsupported-zip-feature': ['T-G6', 'incomplete', 'Archive uses ZIP64 or multi-disk features, which are not supported.'],
  'unsupported-tar-feature': ['T-G6', 'incomplete', 'Archive uses an unsupported tar feature (sparse files, base-256 numbers, global path or size).'],
  'internal-error': ['T-G6', 'incomplete', 'Internal extractor error; analysis is incomplete.'],
  unreadable: ['T-G6', 'incomplete', 'File or directory could not be read; it was not analyzed.'],
  'changed-during-read': ['T-C3', 'incomplete', 'File changed while it was read (possibly swapped for a link); it was not analyzed.'],

  // Resource limits.
  'file-too-large': ['T-B1', 'incomplete', 'File exceeds the per-file size limit and was not analyzed.'],
  'metadata-too-large': ['T-B1', 'incomplete', 'Tar metadata record exceeds the size limit.'],
  'file-count-exceeded': ['T-B2', 'incomplete', 'Package exceeds the entry count limit; remaining entries were not analyzed.'],
  'total-size-exceeded': ['T-B3', 'incomplete', 'Package exceeds the total size limit; reading stopped.'],
  'size-mismatch': ['T-B3', 'incomplete', 'Declared entry size does not match the actual data.'],
  'compression-ratio-exceeded': ['T-B3', 'block', 'Compression ratio exceeds the limit (possible decompression bomb); extraction stopped.'],
  'overlapping-entries': ['T-B3', 'block', 'Zip entries overlap each other (decompression bomb technique); extraction stopped.'],

  // Paths and entry types.
  'path-traversal': ['T-C1', 'block', 'Entry path escapes the extraction root (zip slip).'],
  'non-canonical-path': ['T-C1', 'review', 'Entry path contains ".." segments.'],
  'absolute-path': ['T-C2', 'block', 'Entry path is absolute.'],
  'link-entry': ['T-C3', 'block', 'Package contains a hardlink, or a symlink that may point outside the package; it was not followed or extracted.'],
  'internal-link': ['T-C3', 'review', 'Package contains symlinks to paths inside the package; they were not followed (their targets are scanned as ordinary files).'],
  'special-file': ['T-C4', 'block', 'Package contains a device file, FIFO or socket; it was not opened.'],
  'windows-reserved-name': ['T-C5', 'review', 'Entry path uses a reserved Windows device name.'],
  'backslash-separator': ['T-C5', 'review', 'Entry path uses backslash separators.'],
  'invalid-path-character': ['T-C5', 'review', 'Entry path contains control characters, characters invalid on Windows, or a trailing dot or space.'],
  'duplicate-entry': ['T-C5', 'review', 'Archive contains the same path more than once; extractors disagree on which copy wins.'],
  'path-collision': ['T-C5', 'review', 'Entry paths collide on case-insensitive or Unicode-normalizing file systems.'],
  'ambiguous-name-encoding': ['T-C5', 'review', 'Entry name encoding is ambiguous; extractors may decode it differently.'],
  'conflicting-entry-names': ['T-C5', 'block', 'Archive stores conflicting names for one entry; different extractors would see different files.'],

  // Content the extractor will not analyze further.
  'trailing-data': ['T-E3', 'review', 'Archive contains data outside its regular structure (before, between or after records).'],
  'nested-archive': ['T-E3', 'incomplete', 'File is itself an archive; its contents were not analyzed.'],
} as const satisfies Record<string, readonly [ThreatId, Severity, string]>;

export type ExtractIssue = keyof typeof EXTRACT_ISSUES;

export class Report {
  readonly findings: Finding[];
  /** Path of the nested archive this report is for (T-E3): locations become "<archive>!/<entry>". */
  private readonly archive: string | undefined;

  constructor(findings: Finding[] = [], archive?: string) {
    this.findings = findings;
    this.archive = archive;
  }

  add(issue: ExtractIssue, entry?: string): void {
    const [threatId, severity, message] = EXTRACT_ISSUES[issue];
    const untrustedLocation = this.archive === undefined ? entry : entry === undefined ? this.archive : `${this.archive}!/${entry}`;
    const base = { code: `extract.${issue}`, threatId, severity, message };
    this.findings.push(Object.freeze(untrustedLocation === undefined ? base : { ...base, untrustedLocation }));
  }

  /** True when no finding says that part of the input went unanalyzed. */
  get noIncomplete(): boolean {
    return !this.findings.some((f) => f.severity === 'incomplete');
  }
}
