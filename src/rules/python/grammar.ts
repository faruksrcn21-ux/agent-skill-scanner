// Loads the vendored Python grammar for web-tree-sitter (T-A2: Python is parsed, never run). The file's
// SHA-256 is pinned (T-H1): a changed or replaced grammar is refused and the file is not analyzed.
// See vendor/tree-sitter-python/SOURCE.md for where the file comes from and how to update it.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { Language, Parser } from 'web-tree-sitter';

/** Same depth from src/ and dist/, so the URL works for sources and the build. */
export const GRAMMAR_URL = new URL('../../../vendor/tree-sitter-python/tree-sitter-python.wasm', import.meta.url);
export const GRAMMAR_SHA256 = '16108b50df4ee9a30168794252ab55e7c93bfc5765d7fa0aa3e335752c515f47';

export class GrammarIntegrityError extends Error {
  constructor() {
    super('Python grammar does not match its pinned SHA-256 (T-H1)');
    this.name = 'GrammarIntegrityError';
  }
}

export async function loadPythonParser(url: URL = GRAMMAR_URL): Promise<Parser> {
  const bytes = readFileSync(url);
  if (createHash('sha256').update(bytes).digest('hex') !== GRAMMAR_SHA256) throw new GrammarIntegrityError();
  await Parser.init();
  const parser = new Parser();
  parser.setLanguage(await Language.load(bytes));
  return parser;
}

let shared: Promise<Parser> | undefined;

/** One parser per worker, loaded on first use. A failed load stays failed: every later file is refused too. */
export function pythonParser(): Promise<Parser> {
  shared ??= loadPythonParser();
  return shared;
}
