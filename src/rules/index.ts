// Static detection rules over extracted files. Runs as one analysis layer; never throws. A rule that
// fails, or a time budget that runs out, makes the layer INCOMPLETE (T-G6, T-B6): never NO FINDINGS.
import type { ExtractedFile } from '../core/extract/index.ts';
import type { Deadline } from '../core/limits/index.ts';
import { type Parser, parseFailureFinding } from '../core/parse/index.ts';
import type { LayerOutput } from '../core/verdict/index.ts';
import { classify } from './classify.ts';
import { RuleSink } from './sink.ts';
import { scanInstructions } from './text/instructions.ts';
import { scanMarkdown } from './text/markdown.ts';
import { scanShell } from './text/shell.ts';
import { scanUnicode } from './text/unicode.ts';

export { RULE_ISSUES, type RuleIssue } from './sink.ts';

async function analyzeFile(file: ExtractedFile, sink: RuleSink, parser: Parser): Promise<void> {
  const { path } = file;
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

  const parsed = async (outcome: ReturnType<Parser['parseJson']>): Promise<void> => {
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
    case 'notebook':
      sink.add('file.unanalyzed-code', path);
      break;
    case 'shell':
    case 'text':
      break;
  }
}

export async function analyzeFiles(files: readonly ExtractedFile[], parser: Parser, deadline?: Deadline): Promise<LayerOutput> {
  const sink = new RuleSink();
  let complete = true;
  for (const file of files) {
    if (deadline?.expired === true) {
      sink.add('rules.budget-exhausted', file.path);
      complete = false;
      break;
    }
    try {
      await analyzeFile(file, sink, parser);
    } catch {
      sink.add('rules.internal-error', file.path);
      complete = false;
    }
  }
  return { findings: sink.findings, complete };
}
