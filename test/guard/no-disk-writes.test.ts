// T-C6 by design: archives are extracted in memory and nothing scanned is ever written to disk, so there
// is no temporary folder to protect or clean up. This guard keeps it that way: src/ imports no API that
// writes, creates, moves or removes files. Strings that merely name such APIs (rule tables) are allowed.
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const SRC = fileURLToPath(new URL('../../src', import.meta.url));

const WRITE_API =
  /(?<![\w.'"])(?:writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream|mkdir|mkdirSync|mkdtemp|mkdtempSync|rm|rmSync|rmdir|rmdirSync|unlink|unlinkSync|rename|renameSync|copyFile|copyFileSync|cp|cpSync|symlink|symlinkSync|link|linkSync|truncate|truncateSync|writeSync|chmod|chmodSync|tmpdir)\s*\(/;

describe('T-C6: the scanner never writes to disk', () => {
  it('detects write APIs (positive)', () => {
    for (const s of ['writeFileSync(p, d);', 'await mkdtemp(prefix);', 'fs.rmSync(dir)', 'const d = tmpdir();']) {
      expect(WRITE_API.test(s.replace(/^fs\./, '')), s).toBe(true);
    }
  });

  it('allows API names inside strings (negative)', () => {
    expect(WRITE_API.test("const FS_WRITE = new Set(['writeFile', 'writeFileSync']);")).toBe(false);
  });

  it('src/ calls no API that writes, creates or removes files', () => {
    const files = readdirSync(SRC, { recursive: true, encoding: 'utf8' }).filter((f) => f.endsWith('.ts'));
    expect(files.length).toBeGreaterThan(0);
    for (const f of files) expect(WRITE_API.test(readFileSync(join(SRC, f), 'utf8')), f).toBe(false);
  });
});
