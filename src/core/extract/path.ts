// Entry path validation (T-C1, T-C2, T-C5).
import type { Report } from './findings.ts';

const RESERVED = /^(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³]|conin\$|conout\$)$/i;
// C0 controls, DEL, and characters Windows refuses in file names. ':' also covers drive and ADS tricks.
// eslint-disable-next-line no-control-regex
const INVALID_CHAR = /[\u0000-\u001f\u007f<>:"|?*]/;

function isReserved(segment: string): boolean {
  const dot = segment.indexOf('.');
  const base = (dot === -1 ? segment : segment.slice(0, dot)).trimEnd();
  return RESERVED.test(base);
}

/**
 * Validates an archive entry name and returns its normalized form ("a/b/c", no "." or ".." segments),
 * or null when the entry must not be extracted (path traversal, absolute path, empty name).
 * Returns "" for the archive root itself (e.g. "./").
 */
export function normalizeEntryPath(raw: string, report: Report): string | null {
  if (raw.length === 0) {
    report.add('corrupt', raw);
    return null;
  }
  let acceptable = true;
  if (raw.includes('\\')) report.add('backslash-separator', raw);
  // T-C2: '/x', '\x', '//host', '\\host', 'C:...' (drive-absolute and drive-relative).
  if (/^[\\/]/.test(raw) || /^[A-Za-z]:/.test(raw)) {
    report.add('absolute-path', raw);
    acceptable = false;
  }

  const out: string[] = [];
  let escapes = false;
  let dotDot = false;
  let invalid = false;
  let reserved = false;
  for (const segment of raw.split(/[\\/]/)) {
    if (segment === '' || segment === '.') continue;
    if (segment === '..') {
      dotDot = true;
      if (out.length === 0) escapes = true;
      else out.pop();
      continue;
    }
    if (INVALID_CHAR.test(segment) || /[. ]$/.test(segment)) invalid = true;
    if (isReserved(segment)) reserved = true;
    out.push(segment);
  }

  // T-C1
  if (escapes) {
    report.add('path-traversal', raw);
    acceptable = false;
  } else if (dotDot) {
    report.add('non-canonical-path', raw);
  }
  if (invalid) report.add('invalid-path-character', raw);
  if (reserved) report.add('windows-reserved-name', raw);
  return acceptable ? out.join('/') : null;
}

const fold = (path: string): string => path.normalize('NFC').toLowerCase();

/** Longest symlink target read; a longer one is never trusted (T-C3). */
export const MAX_LINK_TARGET = 4096;

/**
 * T-C3: the normalized path a symlink at `linkPath` points to, when it surely stays inside the package:
 * a relative target made of leading ".." segments and then plain names, never above the archive root.
 * Returns null for anything else (absolute, drive, backslash, "." or ".." after a name, empty segments,
 * names Windows would trim or refuse). Links that resolve through other links are checked by the caller.
 */
export function internalLinkTarget(linkPath: string, target: string): string | null {
  if (target.length === 0 || target.length > MAX_LINK_TARGET) return null;
  const parts = target.split('/');
  let up = 0;
  while (parts[up] === '..') up++;
  const names = parts.slice(up);
  if (names.length === 0) return null;
  for (const name of names) {
    // The trailing-dot rule also refuses "." and "..", which may only lead.
    if (name === '' || INVALID_CHAR.test(name) || name.includes('\\') || /[. ]$/.test(name)) return null;
  }
  const dir = linkPath.split('/').slice(0, -1);
  if (up > dir.length) return null;
  return [...dir.slice(0, dir.length - up), ...names].join('/');
}

/**
 * Folding for link lookups. Wider than collision folding (compatibility forms, both case mappings,
 * trailing dots and spaces), so that no file system can treat two names this keeps apart as one.
 */
export const linkKey = (path: string): string =>
  path
    .split('/')
    .map((s) => s.normalize('NFKC').toUpperCase().toLowerCase().replace(/[. ]+$/, ''))
    .join('/');

/** True when `path`, or one of its parent folders, is one of `links` (keys from linkKey). */
export function crossesLink(path: string, links: ReadonlySet<string>, includeSelf: boolean): boolean {
  const parts = linkKey(path).split('/');
  const end = includeSelf ? parts.length : parts.length - 1;
  for (let i = 1; i <= end; i++) if (links.has(parts.slice(0, i).join('/'))) return true;
  return false;
}

/**
 * Tracks extracted paths to detect duplicates and collisions that a case-insensitive or
 * Unicode-normalizing file system would merge (T-C5), including a file and a directory sharing a name.
 */
export class PathRegistry {
  private readonly exactFiles = new Set<string>();
  private readonly firstSeen = new Map<string, string>();
  private readonly foldedFiles = new Set<string>();
  private readonly foldedDirs = new Set<string>();

  add(path: string, isDir: boolean, raw: string, report: Report): void {
    const segments = path.split('/');
    let collided = false;
    for (let i = 1; i < segments.length; i++) {
      collided = this.note(segments.slice(0, i).join('/'), true) || collided;
    }
    if (!isDir) {
      if (this.exactFiles.has(path)) report.add('duplicate-entry', raw);
      this.exactFiles.add(path);
    }
    collided = this.note(path, isDir) || collided;
    if (collided) report.add('path-collision', raw);
  }

  private note(exact: string, isDir: boolean): boolean {
    const folded = fold(exact);
    let collided = false;
    const previous = this.firstSeen.get(folded);
    if (previous === undefined) this.firstSeen.set(folded, exact);
    else if (previous !== exact) collided = true;
    if (isDir) {
      if (this.foldedFiles.has(folded)) collided = true;
      this.foldedDirs.add(folded);
    } else {
      if (this.foldedDirs.has(folded)) collided = true;
      this.foldedFiles.add(folded);
    }
    return collided;
  }
}
