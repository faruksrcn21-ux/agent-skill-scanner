// Entry path validation (T-C1, T-C2, T-C5).
import type { Report } from './findings.js';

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
