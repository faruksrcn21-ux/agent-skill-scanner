// T-E12 (rug pull): a lock records the hash of every file and finding of a package at the moment a person
// approved it. A later scan compares the package with it and reports what changed since.
//
// - A change is a review on its own: the reader approved something else. An approval never lowers a verdict: every
//   finding still counts, known or not (rule 4). A lock that cannot be read is INCOMPLETE, never a match (T-G6).
// - The lock is printed, not written: the scanner writes nothing to disk (T-C6).
// - The lock is plain ASCII JSON. File names are scanned content, so everything else in them is escaped
//   (T-G1, T-G2). Findings are kept as a hash, with secrets masked before hashing (T-G5).
// - The lock is not signed: whoever can change it can hide a change. It belongs outside the package.
import { createHash } from 'node:crypto';
import { statSync } from 'node:fs';
import type { ExtractedFile } from '../core/extract/context.ts';
import { readRegularFile } from '../core/extract/local.ts';
import type { DataLimits, SafeData, SafeObject } from '../core/parse/safe-data.ts';
import { parseJsonText } from '../core/parse/json.ts';
import { maskSecrets } from '../core/sanitize/index.ts';
import type { Finding, Severity, ThreatId } from '../core/types.ts';
import type { Decision } from '../core/verdict/index.ts';
import { type ScanKind, TOOL_NAME, TOOL_VERSION } from '../report/index.ts';

export const LOCK_ISSUES = {
  'file-changed': ['T-E12', 'review', 'File is not the one that was approved: its content changed since the lock was made.'],
  'file-added': ['T-E12', 'review', 'File was not there when the lock was made.'],
  'file-removed': ['T-E12', 'review', 'File was there when the lock was made and is gone now.'],
  'more-changes': ['T-E12', 'review', 'More files changed since the lock was made than are listed here.'],
  invalid: ['T-G6', 'incomplete', 'Lock file could not be read or is not a lock; the package was not compared with it.'],
} as const satisfies Record<string, readonly [ThreatId, Severity, string]>;

export function lockFinding(issue: keyof typeof LOCK_ISSUES, untrustedLocation?: string): Finding {
  const [threatId, severity, message] = LOCK_ISSUES[issue];
  const base = { code: `lock.${issue}`, threatId, severity, message };
  return Object.freeze(untrustedLocation === undefined ? base : { ...base, untrustedLocation });
}

const TYPE = 'agent-skill-scanner-lock';
/** Files listed one by one per kind of change; the counts always cover all of them. */
export const MAX_LISTED = 100;
const MAX_LOCK_BYTES = 32 * 1024 * 1024;

export interface Lock {
  /** Content hashes by path; two entries with one path are kept as both hashes. */
  readonly files: ReadonlyMap<string, string>;
  /** How often each finding (as a hash) was there. */
  readonly findings: ReadonlyMap<string, number>;
  /** Made by this version of the scanner? Otherwise a new finding can also come from a new rule. */
  readonly sameVersion: boolean;
}

const sha256 = (data: Uint8Array | string): string => createHash('sha256').update(data).digest('hex');
const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/**
 * The top folder that every file of an archive sits in ("package/", "demo-1.2.0/"). It often carries the version,
 * so paths are compared without it. A directory on disk has no such folder: its paths start below the target.
 */
function topFolder(files: readonly ExtractedFile[], kind: ScanKind): string {
  if (kind === 'directory' || kind === 'file') return '';
  const first = files[0]?.path ?? '';
  const top = first.slice(0, first.indexOf('/') + 1);
  return files.every((f) => f.path.startsWith(top)) ? top : '';
}

const below = (top: string, path: string): string => (path.startsWith(top) ? path.slice(top.length) : path);

function hashesByPath(entries: Iterable<readonly [string, string]>): Map<string, string> {
  const all = new Map<string, string[]>();
  for (const [path, hash] of entries) {
    const known = all.get(path);
    if (known === undefined) all.set(path, [hash]);
    else known.push(hash);
  }
  return new Map([...all].map(([path, hashes]) => [path, hashes.sort(byText).join()]));
}

/** Code, place and text of a finding, without its line: text that only moved is still the same finding. */
const findingHash = (f: Finding, top: string): string =>
  sha256(
    JSON.stringify([
      f.code,
      f.untrustedLocation === undefined ? null : below(top, f.untrustedLocation),
      f.untrustedExcerpt === undefined ? null : maskSecrets(f.untrustedExcerpt),
    ]),
  );

/** The lock as text, or null when it would be too large to read back. */
export function createLock(files: readonly ExtractedFile[], decision: Decision, kind: ScanKind, limits: DataLimits): string | null {
  const top = topFolder(files, kind);
  const content = {
    type: TYPE,
    schema_version: 1,
    tool: { name: TOOL_NAME, version: TOOL_VERSION },
    files: files
      .map((f) => ({ untrusted_path: below(top, f.path), sha256: sha256(f.data) }))
      .sort((a, b) => byText(a.untrusted_path, b.untrusted_path) || byText(a.sha256, b.sha256)),
    findings: decision.findings
      .map((f) => ({ code: f.code, sha256: findingHash(f, top) }))
      .sort((a, b) => byText(a.code, b.code) || byText(a.sha256, b.sha256)),
  };
  const text = `${JSON.stringify(content, null, 2).replace(/[\u007f-\uffff]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`)}\n`;
  return text.length <= MAX_LOCK_BYTES && parseLock(text, limits) !== null ? text : null;
}

const isObject = (v: SafeData | undefined): v is SafeObject => typeof v === 'object' && v !== null && !Array.isArray(v);
const isHash = (v: SafeData | undefined): v is string => typeof v === 'string' && /^[0-9a-f]{64}$/.test(v);

/** The rows of a list whose items all have a text under `key` and a SHA-256 hash; null when any item does not. */
function rows(list: SafeData | undefined, key: string): [string, string][] | null {
  if (!Array.isArray(list)) return null;
  const out: [string, string][] = [];
  for (const item of list as readonly SafeData[]) {
    if (!isObject(item)) return null;
    const text = item[key];
    const hash = item['sha256'];
    if (typeof text !== 'string' || !isHash(hash)) return null;
    out.push([text, hash]);
  }
  return out;
}

export function parseLock(text: string, limits: DataLimits): Lock | null {
  const parsed = parseJsonText(text, limits);
  if (!parsed.ok || !isObject(parsed.value)) return null;
  const { type, schema_version: schema, tool, files, findings } = parsed.value;
  if (type !== TYPE || schema !== 1 || !isObject(tool)) return null;
  const fileRows = rows(files, 'untrusted_path');
  const findingRows = rows(findings, 'code');
  if (fileRows === null || findingRows === null) return null;
  const counts = new Map<string, number>();
  for (const [, hash] of findingRows) counts.set(hash, (counts.get(hash) ?? 0) + 1);
  return { files: hashesByPath(fileRows), findings: counts, sameVersion: tool['version'] === TOOL_VERSION };
}

/** UTF-8, or the UTF-16 that Windows PowerShell 5.1 writes when output is redirected with ">". */
export function decodeLock(data: Uint8Array): string | null {
  try {
    const utf16 = data[0] === 0xff && data[1] === 0xfe;
    return new TextDecoder(utf16 ? 'utf-16le' : 'utf-8', { fatal: true }).decode(data);
  } catch {
    return null;
  }
}

export function readLock(path: string, limits: DataLimits): Lock | null {
  let data;
  try {
    data = readRegularFile(path, statSync(path, { bigint: true }), MAX_LOCK_BYTES, true);
  } catch {
    return null;
  }
  const text = data instanceof Uint8Array ? decodeLock(data) : null;
  return text === null ? null : parseLock(text, limits);
}

export interface FileChanges {
  readonly findings: readonly Finding[];
  readonly changed: number;
  readonly added: number;
  readonly removed: number;
  readonly unchanged: number;
}

/** `complete`: every file could be read. Otherwise a file that is missing here may still be in the package. */
export function compareFiles(lock: Lock, files: readonly ExtractedFile[], kind: ScanKind, complete: boolean): FileChanges {
  const top = topFolder(files, kind);
  const now = hashesByPath(files.map((f) => [below(top, f.path), sha256(f.data)] as const));
  const changed: string[] = [];
  const added: string[] = [];
  for (const [path, hashes] of now) {
    const before = lock.files.get(path);
    if (before === undefined) added.push(path);
    else if (before !== hashes) changed.push(path);
  }
  const removed = complete ? [...lock.files.keys()].filter((path) => !now.has(path)) : [];
  const list = (issue: 'file-changed' | 'file-added' | 'file-removed', paths: string[], prefix: string): Finding[] =>
    paths
      .sort(byText)
      .slice(0, MAX_LISTED)
      .map((path) => lockFinding(issue, prefix + path));
  const findings = [...list('file-changed', changed, top), ...list('file-added', added, top), ...list('file-removed', removed, '')];
  if (Math.max(changed.length, added.length, removed.length) > MAX_LISTED) findings.push(lockFinding('more-changes'));
  return {
    findings,
    changed: changed.length,
    added: added.length,
    removed: removed.length,
    unchanged: now.size - changed.length - added.length,
  };
}

/** Indexes of the findings that were not there when the lock was made. The comparison's own findings do not count. */
export function newFindings(lock: Lock, findings: Decision['findings'], files: readonly ExtractedFile[], kind: ScanKind): Set<number> {
  const top = topFolder(files, kind);
  const left = new Map(lock.findings);
  const out = new Set<number>();
  for (const [i, f] of findings.entries()) {
    if (f.layer === 'lock') continue;
    const hash = findingHash(f, top);
    const count = left.get(hash) ?? 0;
    if (count === 0) out.add(i);
    else left.set(hash, count - 1);
  }
  return out;
}
