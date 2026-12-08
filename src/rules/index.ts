// Static detection rules over extracted files. Runs as one analysis layer; never throws. A rule that
// fails, or a time budget that runs out, makes the layer INCOMPLETE (T-G6, T-B6): never NO FINDINGS.
import type { ExtractedFile } from '../core/extract/index.ts';
import { type Deadline, DEFAULT_LIMITS, type Limits } from '../core/limits/index.ts';
import { type ParseOutcome, type Parser, parseFailureFinding } from '../core/parse/index.ts';
import type { LayerOutput } from '../core/verdict/index.ts';
import { classify } from './classify.ts';
import { JsAnalyzer } from './js/index.ts';
import { RuleSink } from './sink.ts';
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
  /** Started on the first JS file, closed at the end. */
  readonly js: () => JsAnalyzer;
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
    case 'js': {
      const result = await ctx.js().analyze(text, path);
      if (result.ok) sink.addHits(result.hits, path);
      else sink.addFinding(parseFailureFinding(result.reason, path));
      break;
    }
    case 'python':
    case 'notebook':
      sink.add('file.unanalyzed-code', path);
      break;
    case 'shell':
    case 'text':
      break;
  }
}

export async function analyzeFiles(files: readonly ExtractedFile[], parser: Parser, options: AnalyzeOptions = {}): Promise<LayerOutput> {
  const { limits = DEFAULT_LIMITS, deadline } = options;
  const sink = new RuleSink();
  let js: JsAnalyzer | undefined;
  const ctx: Context = { sink, parser, js: () => (js ??= new JsAnalyzer(limits, deadline)) };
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
    await js?.close();
  }
  return { findings: sink.findings, complete };
}
