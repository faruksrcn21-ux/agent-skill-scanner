// The analysis layers of one target, in order: read or download, unpack, rules, and the optional OSV and lock
// layers. A failure inside a layer becomes an INCOMPLETE finding of that layer (T-G6).
import { extractArchive } from '../core/extract/index.ts';
import { type LocalResult, readLocal } from '../core/extract/local.ts';
import { Deadline, type Limits } from '../core/limits/index.ts';
import { createParser } from '../core/parse/index.ts';
import { type LayerResult, runLayer } from '../core/verdict/index.ts';
import type { Transport } from '../fetch/http.ts';
import { checkOsv } from '../fetch/osv.ts';
import { fetchPackage } from '../fetch/registry.ts';
import type { PackageSpec } from '../fetch/spec.ts';
import { compareFiles, type FileChanges, type Lock, lockFinding, readLock } from '../lock/index.ts';
import type { ScanKind } from '../report/index.ts';
import { collectCoordinates } from '../rules/coordinates.ts';
import { analyzeFiles } from '../rules/index.ts';

/** One request may take at most this long; the scan's own time limit still applies to the whole run. */
const FETCH_TIMEOUT_MS = 60_000;
/** The whole OSV lookup, every request included. */
const OSV_TIMEOUT_MS = 120_000;

type Target = { readonly path: string; readonly kind: ScanKind };

export interface Scanned {
  readonly layers: LayerResult[];
  readonly shown: Target;
  /** Undefined when nothing could be read. */
  readonly files: LocalResult['files'] | undefined;
  /** Every file of the package could be read. */
  readonly allRead: boolean;
  readonly diff: { readonly lock: Lock; readonly changes: FileChanges } | undefined;
}

export async function scan(
  target: string,
  spec: PackageSpec | null,
  osv: boolean,
  lockPath: string | undefined,
  limits: Limits,
  options: { readonly transport?: Transport },
): Promise<Scanned> {
  const deadline = new Deadline(limits.totalTimeoutMs);
  const layers: LayerResult[] = [];
  let files: LocalResult['files'] | undefined;
  let shown: Target = { path: target, kind: null };
  if (spec === null) {
    layers.push(
      await runLayer('extract', () => {
        const local = readLocal(target, limits);
        files = local.files;
        shown = { path: target, kind: local.kind };
        return local;
      }),
    );
  } else {
    let archive: Uint8Array | null = null;
    layers.push(
      await runLayer('fetch', async () => {
        const out = await fetchPackage(spec, {
          maxArchiveBytes: limits.maxInputBytes,
          timeoutMs: Math.min(FETCH_TIMEOUT_MS, deadline.remainingMs()),
          ...(options.transport === undefined ? {} : { transport: options.transport }),
        });
        archive = out.archive;
        shown = { path: out.label, kind: spec.registry };
        return out;
      }),
    );
    const data: Uint8Array | null = archive;
    if (data !== null) {
      layers.push(
        await runLayer('extract', () => {
          const out = extractArchive(data, limits);
          files = out.files;
          return out;
        }),
      );
    }
  }
  const read: LocalResult['files'] | undefined = files;
  if (read !== undefined) {
    const parser = createParser(limits, deadline);
    try {
      layers.push(await runLayer('rules', () => analyzeFiles(read, parser, { limits, deadline })));
      if (osv) {
        layers.push(
          await runLayer('osv', async () =>
            checkOsv(await collectCoordinates(read, parser), {
              timeoutMs: Math.min(OSV_TIMEOUT_MS, deadline.remainingMs()),
              ...(options.transport === undefined ? {} : { transport: options.transport }),
            }),
          ),
        );
      }
    } finally {
      await parser.close();
    }
  }
  const allRead = read !== undefined && layers.some((l) => l.layer === 'extract' && l.complete);
  let diff: Scanned['diff'];
  if (read !== undefined && lockPath !== undefined) {
    layers.push(
      await runLayer('lock', () => {
        const lock = readLock(lockPath, limits);
        if (lock === null) return { findings: [lockFinding('invalid')], complete: false };
        const changes = compareFiles(lock, read, shown.kind, allRead);
        diff = { lock, changes };
        return { findings: changes.findings, complete: true };
      }),
    );
  }
  return { layers, shown, files, allRead, diff };
}
