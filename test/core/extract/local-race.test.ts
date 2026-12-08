// T-C3, T-G6: a file swapped between the check and the read is reported and makes the scan INCOMPLETE.
// The swap is simulated: every open handle reports a different inode than the file that was checked.
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it, vi } from 'vitest';
import { readLocal } from '../../../src/core/extract/local.ts';
import { decide } from '../../../src/core/verdict/index.ts';

vi.mock('node:fs', async (importOriginal) => {
  const fs = await importOriginal<typeof import('node:fs')>();
  const fstatSync = ((fd: number, options?: { bigint?: boolean }) => {
    const st = fs.fstatSync(fd, options as never) as object as Record<string, unknown>;
    const swapped = Object.assign(Object.create(Object.getPrototypeOf(st) as object) as Record<string, unknown>, st);
    swapped['ino'] = typeof st['ino'] === 'bigint' ? st['ino'] + 1n : Number(st['ino']) + 1;
    return swapped;
  }) as unknown as typeof fs.fstatSync;
  return { ...fs, default: { ...fs, fstatSync }, fstatSync };
});

const root = mkdtempSync(join(tmpdir(), 'race-'));
afterAll(() => rmSync(root, { recursive: true, force: true }));

describe('readLocal when a file is swapped during the read', () => {
  it('reports changed-during-read and the verdict is INCOMPLETE', () => {
    writeFileSync(join(root, 'SKILL.md'), '# Tool\n');
    const out = readLocal(root);
    expect(out.files).toEqual([]);
    expect(out.complete).toBe(false);
    expect(out.findings).toEqual([expect.objectContaining({ code: 'extract.changed-during-read', severity: 'incomplete' })]);
    expect(decide([{ layer: 'extract', findings: out.findings, complete: out.complete }]).verdict).toBe('INCOMPLETE');
  });
});
