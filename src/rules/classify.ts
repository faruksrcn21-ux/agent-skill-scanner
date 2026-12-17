// File type detection (T-E3): by content (magic bytes, UTF-8 validity, shebang), never by extension
// alone. The extension is only compared with the content to report mismatches.
import type { RuleIssue } from './sink.ts';

export type TextKind = 'markdown' | 'js' | 'python' | 'shell' | 'json' | 'yaml' | 'notebook' | 'text';

export type Classification =
  | { readonly binary: true; readonly issue?: RuleIssue }
  | { readonly binary: false; readonly kind: TextKind; readonly text: string; readonly issues: readonly RuleIssue[] };

const EXTENSION_KINDS: Readonly<Record<string, TextKind>> = Object.freeze({
  md: 'markdown', markdown: 'markdown', mdx: 'markdown',
  js: 'js', mjs: 'js', cjs: 'js', jsx: 'js', ts: 'js', mts: 'js', cts: 'js', tsx: 'js',
  py: 'python', pyw: 'python', pyi: 'python',
  sh: 'shell', bash: 'shell', zsh: 'shell', ksh: 'shell', command: 'shell', ps1: 'shell', psm1: 'shell', bat: 'shell', cmd: 'shell',
  json: 'json',
  yaml: 'yaml', yml: 'yaml',
  ipynb: 'notebook',
  txt: 'text',
});

const DATA_FORMATS: readonly { readonly magic: readonly number[]; readonly at?: number; readonly ext: readonly string[] }[] = [
  { magic: [0x89, 0x50, 0x4e, 0x47], ext: ['png'] },
  { magic: [0xff, 0xd8, 0xff], ext: ['jpg', 'jpeg'] },
  { magic: [0x47, 0x49, 0x46, 0x38], ext: ['gif'] },
  { magic: [0x57, 0x45, 0x42, 0x50], at: 8, ext: ['webp'] },
  { magic: [0x25, 0x50, 0x44, 0x46], ext: ['pdf'] },
  { magic: [0x77, 0x4f, 0x46, 0x46], ext: ['woff'] },
  { magic: [0x77, 0x4f, 0x46, 0x32], ext: ['woff2'] },
  { magic: [0x00, 0x01, 0x00, 0x00, 0x00], ext: ['ttf'] },
  { magic: [0x4f, 0x54, 0x54, 0x4f], ext: ['otf'] },
  { magic: [0x00, 0x00, 0x01, 0x00], ext: ['ico'] },
  // T-E3: the extractor opens every gzip (or reports it as not analyzed), and no script starts with these bytes.
  // Zip stays out: a zip can sit behind a shell script, which would then go unread.
  { magic: [0x1f, 0x8b, 0x08], ext: ['gz', 'tgz', 'gzip', 'svgz'] },
];

const EXECUTABLE_MAGIC: readonly (readonly number[])[] = [
  [0x7f, 0x45, 0x4c, 0x46], // ELF
  [0x4d, 0x5a], // PE (MZ)
  [0xfe, 0xed, 0xfa, 0xce], // Mach-O 32
  [0xfe, 0xed, 0xfa, 0xcf], // Mach-O 64
  [0xce, 0xfa, 0xed, 0xfe], // Mach-O 32, little endian
  [0xcf, 0xfa, 0xed, 0xfe], // Mach-O 64, little endian
  [0xca, 0xfe, 0xba, 0xbe], // Mach-O universal and Java class
  [0x00, 0x61, 0x73, 0x6d], // WebAssembly
  [0x64, 0x65, 0x78, 0x0a], // Android dex
];

const startsWith = (data: Uint8Array, magic: readonly number[], at = 0): boolean =>
  data.length >= at + magic.length && magic.every((b, i) => data[at + i] === b);

/** CPython 3 bytecode: a two-byte version number in 3000..4000, then "\r\n". */
const isPyc = (data: Uint8Array): boolean => {
  const version = (data[0] ?? 0) | ((data[1] ?? 0) << 8);
  return data.length >= 16 && version >= 3000 && version <= 4000 && data[2] === 0x0d && data[3] === 0x0a;
};

export function extensionOf(path: string): string {
  const name = path.slice(path.lastIndexOf('/') + 1);
  const dot = name.lastIndexOf('.');
  return dot <= 0 ? '' : name.slice(dot + 1).toLowerCase();
}

function shebangKind(text: string): TextKind | undefined {
  const line = /^(?:\ufeff)?#!([^\n]{0,200})/.exec(text)?.[1]?.toLowerCase();
  if (line === undefined) return undefined;
  if (/\b(?:node|deno|bun|tsx|ts-node)\b/.test(line)) return 'js';
  if (/\bpython[0-9.]{0,4}\b/.test(line)) return 'python';
  return 'shell'; // sh, bash, pwsh, perl, ruby, ...: executed, and only the shell rules apply
}

const MINIFIED_MIN_LENGTH = 1000;
const MINIFIED_AVG_LINE = 300;

function isMinified(path: string, text: string): boolean {
  if (/\.min\.[a-z]{1,4}$/i.test(path)) return true;
  if (text.length < MINIFIED_MIN_LENGTH) return false;
  let lines = 1;
  for (let i = text.indexOf('\n'); i !== -1; i = text.indexOf('\n', i + 1)) lines++;
  return text.length / lines > MINIFIED_AVG_LINE;
}

const UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

export function classify(path: string, data: Uint8Array): Classification {
  const ext = extensionOf(path);
  if (EXECUTABLE_MAGIC.some((m) => startsWith(data, m)) || isPyc(data) || ext === 'pyc' || ext === 'pyo') {
    return { binary: true, issue: 'file.executable-binary' };
  }
  const format = DATA_FORMATS.find((f) => startsWith(data, f.magic, f.at));
  if (format !== undefined) return format.ext.includes(ext) ? { binary: true } : { binary: true, issue: 'file.extension-mismatch' };

  let text: string;
  try {
    if (data.subarray(0, 8192).includes(0)) throw new Error('NUL byte');
    text = UTF8.decode(data);
  } catch {
    return { binary: true, issue: 'file.unknown-binary' };
  }

  const byExtension = EXTENSION_KINDS[ext];
  const byShebang = shebangKind(text);
  const kind = byShebang ?? byExtension ?? 'text';
  const issues: RuleIssue[] = [];
  if (byShebang !== undefined && byExtension !== undefined && byShebang !== byExtension) issues.push('file.extension-mismatch');
  if (kind === 'js' && isMinified(path, text)) issues.push('file.minified-code');
  return { binary: false, kind, text, issues };
}
