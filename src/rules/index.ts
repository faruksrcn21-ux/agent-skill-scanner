// Static detection rules over extracted files. Runs as one analysis layer; never throws. A rule that
// fails, or a time budget that runs out, makes the layer INCOMPLETE (T-G6, T-B6): never NO FINDINGS.
import type { ExtractedFile } from '../core/extract/index.ts';
import { type Deadline, DEFAULT_LIMITS, type Limits } from '../core/limits/index.ts';
import { type ParseOutcome, type Parser, parseFailureFinding } from '../core/parse/index.ts';
import type { LayerOutput } from '../core/verdict/index.ts';
import { classify } from './classify.ts';
import { CodeAnalyzer, type CodeLanguage } from './code/index.ts';
import { notebookParts } from './notebook.ts';
import { type Hit, RuleSink } from './sink.ts';
import { scanInstructions } from './text/instructions.ts';
import { scanMarkdown } from './text/markdown.ts';
import { scanShell } from './text/shell.ts';
import { scanUnicode } from './text/unicode.ts';

export { RULE_ISSUES, type RuleIssue } from './sink.ts';

export interface AnalyzeOptions {
  readonly limits?: Limits;
  readonly deadline?: Deadline;
}

interface Context {
  readonly sink: RuleSink;
  readonly parser: Parser;
  /** Started on the first code file, closed at the end. */
  readonly code: () => CodeAnalyzer;
}

/** Line numbers inside extracted notebook cells do not match the file; only the excerpt is kept. */
const withoutLines = (hits: readonly Hit[]): Hit[] => hits.map((h) => (h.excerpt === undefined ? { issue: h.issue } : { issue: h.issue, excerpt: h.excerpt }));

async function analyzeCode(ctx: Context, path: string, text: string, language: CodeLanguage, lines: boolean): Promise<void> {
  const result = await ctx.code().analyze(text, path, language);
  if (result.ok) ctx.sink.addHits(lines ? result.hits : withoutLines(result.hits), path);
  else ctx.sink.addFinding(parseFailureFinding(result.reason, path));
}

async function analyzeNotebook(ctx: Context, path: string, text: string): Promise<void> {
  const { sink } = ctx;
  const parsed = await ctx.parser.parseJson(text);
  if (!parsed.ok) return sink.addFinding(parseFailureFinding(parsed.reason, path));
  const parts = notebookParts(parsed.value);
  if (parts === undefined) return sink.addFinding(parseFailureFinding('syntax', path));
  // JSON escapes (\u202e, \n) hid these from the scans of the raw file: scan the decoded cells again.
  sink.addHits(withoutLines(scanUnicode(parts.python, true)), path);
  sink.addHits(withoutLines(scanUnicode(parts.text, false)), path);
  sink.addHits(withoutLines(scanInstructions(`${parts.text}\n\n${parts.python}`)), path);
  sink.addHits(withoutLines(scanMarkdown(parts.text).hits), path);
  sink.addHits(withoutLines(scanShell(`${parts.shell}\n${parts.text}\n${parts.python}`)), path);
  if (parts.python.trim() !== '') await analyzeCode(ctx, path, parts.python, 'python', false);
}

async function analyzeFile(file: ExtractedFile, ctx: Context): Promise<void> {
  const { path } = file;
  const { sink, parser } = ctx;
  const c = classify(path, file.data);
  if (c.binary) {
    if (c.issue !== undefined) sink.add(c.issue, path);
    return;
  }
  for (const issue of c.issues) sink.add(issue, path);
  const { kind, text } = c;
  const isCode = kind !== 'markdown' && kind !== 'text';
  sink.addHits(scanUnicode(text, isCode), path);
  sink.addHits(scanInstructions(text), path);
  // T-E4: commands in any text file, not only scripts: agents run what they read in docs too.
  sink.addHits(scanShell(text), path);

  const parsed = async (outcome: Promise<ParseOutcome>): Promise<void> => {
    const result = await outcome;
    if (!result.ok) sink.addFinding(parseFailureFinding(result.reason, path));
  };
  switch (kind) {
    case 'markdown': {
      const md = scanMarkdown(text);
      sink.addHits(md.hits, path);
      if (md.frontmatter !== undefined) await parsed(parser.parseYaml(md.frontmatter.text));
      break;
    }
    case 'json':
      await parsed(parser.parseJson(text));
      break;
    case 'yaml':
      await parsed(parser.parseYaml(text));
      break;
    case 'js':
    case 'python':
      await analyzeCode(ctx, path, text, kind, true);
      break;
    case 'notebook':
      await analyzeNotebook(ctx, path, text);
      break;
    case 'shell':
    case 'text':
      break;
  }
}

export async function analyzeFiles(files: readonly ExtractedFile[], parser: Parser, options: AnalyzeOptions = {}): Promise<LayerOutput> {
  const { limits = DEFAULT_LIMITS, deadline } = options;
  const sink = new RuleSink();
  let code: CodeAnalyzer | undefined;
  const ctx: Context = { sink, parser, code: () => (code ??= new CodeAnalyzer(limits, deadline)) };
  let complete = true;
  try {
    for (const file of files) {
      if (deadline?.expired === true) {
        sink.add('rules.budget-exhausted', file.path);
        complete = false;
        break;
      }
      try {
        await analyzeFile(file, ctx);
      } catch {
        sink.add('rules.internal-error', file.path);
        complete = false;
      }
    }
  } finally {
    await code?.close();
  }
  return { findings: sink.findings, complete };
}
