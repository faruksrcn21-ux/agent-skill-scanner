// Static detection rules over extracted files. Runs as one analysis layer; never throws. A rule that
// fails, or a time budget that runs out, makes the layer INCOMPLETE (T-G6, T-B6): never NO FINDINGS.
import type { ExtractedFile } from '../core/extract/index.ts';
import { type Deadline, DEFAULT_LIMITS, type Limits } from '../core/limits/index.ts';
import { type ParseOutcome, type Parser, parseFailureFinding, type SafeData } from '../core/parse/index.ts';
import type { LayerOutput } from '../core/verdict/index.ts';
import { type CapEvidence, shellCapabilities } from './claims/capability.ts';
import { type ManifestClaim, manifestClaim, manifestKind } from './claims/claims.ts';
import { looseFrontmatter } from './claims/frontmatter.ts';
import { coreMetadataManifest } from './claims/core-metadata.ts';
import { pyprojectManifest } from './claims/pyproject.ts';
import { compareClaims, type PathEvidence } from './claims/compare.ts';
import { classify } from './classify.ts';
import { CodeAnalyzer, type CodeLanguage } from './code/index.ts';
import { isRequirementsFile, packageDeps, requirementsDeps } from './deps.ts';
import { coreMetadataCoordinates, packageCoordinates, requirementsCoordinates } from './coordinates.ts';
import { isJsoncFile, stripJsonc } from './jsonc.ts';
import { installedNames, lookalikeHits } from './names/index.ts';
import { notebookParts } from './notebook.ts';
import { type Hit, RULE_ISSUES, RuleSink } from './sink.ts';
import { scanInstallers } from './text/installer.ts';
import { scanCollectors, withoutExampleAddresses } from './text/collectors.ts';
import { scanInstructions } from './text/instructions.ts';
import { scanExecutableFrontmatter, scanMarkdown } from './text/markdown.ts';
import { blankTemplates, fillTemplates, htmlScripts, sendsFromBrowser, stealsFromBrowser, svgScripts } from './text/markup.ts';
import { scanShell, withoutBlankCommands, withoutShellComments } from './text/shell.ts';
import { scanSystem } from './text/system.ts';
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
  /** Claims and capabilities, compared after the last file (T-E15). */
  readonly manifests: ManifestClaim[];
  readonly evidence: PathEvidence[];
}

/**
 * T-E4, T-E15: markdown an agent does not follow as instructions (README, docs, references). Skill files,
 * agent memory files, slash commands and subagent definitions are instructions, as is every non-markdown file.
 */
const INSTRUCTION_MD = /(?:^|\/)(?:skill|claude|agents|gemini)\.mdx?$|(?:^|\/)(?:commands|agents)\//i;
const SOURCE_MAP = /\.map$/i;
/** Docs for people: markdown that is not an agent's instructions, and a Python package's long description (its README). */
const isDocumentation = (path: string, kind: string): boolean =>
  (kind === 'markdown' && !INSTRUCTION_MD.test(path)) || manifestKind(path) === 'core-metadata';

function addEvidence(ctx: Context, path: string, caps: readonly CapEvidence[], lines: boolean, docs = false): void {
  for (const c of caps) {
    const e: { -readonly [K in keyof PathEvidence]: PathEvidence[K] } = { ...c, path };
    if (docs) e.docs = true;
    if (!lines) delete e.line; // notebook cells: see withoutLines
    ctx.evidence.push(e);
  }
}

/** Line numbers inside extracted notebook cells do not match the file; only the excerpt is kept. */
const withoutLines = (hits: readonly Hit[]): Hit[] => hits.map((h) => (h.excerpt === undefined ? { issue: h.issue } : { issue: h.issue, excerpt: h.excerpt }));

/** A recovered parse error: the code was read, but not in full. */
const PARSE_ERROR: ReadonlySet<string> = new Set(['js.parse-error', 'py.parse-error']);

async function analyzeCode(ctx: Context, path: string, text: string, language: CodeLanguage, lines: boolean): Promise<void> {
  let result = await ctx.code().analyze(text, path, language);
  // A code template ({{ Name }}, <%= x %>) that a skill gives the agent to fill in does not parse as written: read it
  // again with its placeholders filled. The filled code must parse in full, or the parse error stands (T-G6).
  const parseError = (r: typeof result): boolean => r.ok && r.hits.some((h) => PARSE_ERROR.has(h.issue));
  if (parseError(result)) {
    const filled = fillTemplates(text);
    if (filled !== text) {
      const again = await ctx.code().analyze(filled, path, language);
      if (again.ok && !parseError(again)) result = again;
    }
  }
  if (result.ok) {
    ctx.sink.addHits(lines ? result.hits : withoutLines(result.hits), path);
    addEvidence(ctx, path, result.caps, lines);
  } else ctx.sink.addFinding(parseFailureFinding(result.reason, path));
}

const SVG = /\.svg$/i;

/** T-E3: script in an SVG image runs in the browser that opens it; the code rules read it as JavaScript. */
async function analyzeSvg(ctx: Context, path: string, text: string): Promise<void> {
  const svg = svgScripts(text);
  if (svg === undefined) return;
  let network = svg.external || sendsFromBrowser(svg.code);
  if (svg.code.trim() !== '') {
    const result = await ctx.code().analyze(svg.code, path, 'js');
    if (result.ok) {
      ctx.sink.addHits(result.hits, path);
      addEvidence(ctx, path, result.caps, true);
      network ||= result.caps.some((c) => c.cap === 'network');
    } else ctx.sink.addFinding(parseFailureFinding(result.reason, path));
  }
  ctx.sink.add(network ? 'file.svg-script-network' : 'file.svg-script', path, svg.line, svg.excerpt);
}

const HTML = /\.(?:html?|xhtml)$/i;

/**
 * T-E3: a page runs its script when it is opened. The code rules read its inline script. What the script reaches is
 * the browser's, not what the package does when it runs, so it is no evidence for the claims. Pages with script are
 * common, so the page itself is a finding only when it steals what the browser keeps.
 */
async function analyzeHtml(ctx: Context, path: string, text: string): Promise<void> {
  const page = htmlScripts(text);
  if (page === undefined) return;
  let network = false;
  if (page.code.trim() !== '') {
    let result = await ctx.code().analyze(page.code, path, 'js');
    // A server template ({{ x }}, <%= x %>) does not parse as JavaScript: read it again with its tags blanked. The
    // blanked script must parse in full, or the first result, which holds the parse error, stands (T-G6).
    const parseError = (r: typeof result): boolean => r.ok && r.hits.some((h) => h.issue === 'js.parse-error');
    const blanked = blankTemplates(page.code);
    if (parseError(result) && blanked !== page.code) {
      const again = await ctx.code().analyze(blanked, path, 'js');
      if (again.ok && !parseError(again)) result = again;
    }
    if (!result.ok) return ctx.sink.addFinding(parseFailureFinding(result.reason, path));
    ctx.sink.addHits(result.hits, path);
    network = result.caps.some((c) => c.cap === 'network');
  }
  if (stealsFromBrowser(page.code, page.handlers, network)) ctx.sink.add('file.html-script-exfil', path, page.line, page.excerpt);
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
  sink.addHits(withoutLines(scanInstallers(parts.text)), path);
  sink.addHits(withoutLines(scanSystem(`${parts.shell}\n${parts.text}\n${parts.python}`)), path);
  addEvidence(ctx, path, shellCapabilities(parts.shell), false);
  if (parts.python.trim() !== '') await analyzeCode(ctx, path, parts.python, 'python', false);
}

/**
 * T-A4: strict JSON; a JSONC file (tsconfig.json ...) that fails gets one more strict parse, with the same
 * limits, after comments and trailing commas are removed. Brackets in comments then no longer count as depth.
 */
async function parseJsonFile(parser: Parser, path: string, text: string): Promise<ParseOutcome> {
  const strict = await parser.parseJson(text);
  if (strict.ok || !isJsoncFile(path)) return strict;
  const stripped = stripJsonc(text);
  return stripped === undefined ? strict : parser.parseJson(stripped);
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
  if (/(?:^|\/)binding\.gyp$/i.test(path)) sink.add('deps.install-script', path); // T-E13: npm builds it on install
  const { kind, text } = c;
  const isCode = kind !== 'markdown' && kind !== 'text';
  sink.addHits(scanUnicode(text, isCode), path);
  sink.addHits(scanInstructions(text), path);
  // T-E4: commands in any text file, not only scripts: agents run what they read in docs too. In
  // documentation they are a review: install guides show such commands to people.
  const docs = isDocumentation(path, kind);
  // T-E4: a comment of a shell script never runs. What only comments hold is a review; the rest is judged first.
  if (kind === 'shell' && !docs) sink.addHits(scanShell(withoutShellComments(text)), path);
  // T-E4: in code, a command that ends in a blank to fill in cannot run as written: what only it holds is a review.
  const code = kind === 'js' || kind === 'python';
  if (code) sink.addHits(scanShell(withoutBlankCommands(text)), path);
  sink.addHits(scanShell(text), path, 0, docs ? 'docs' : kind === 'shell' ? 'comment' : code ? 'blank' : undefined);
  // T-E4, T-E5, T-E13: documentation names these addresses and commands to explain them, so there only what blocks is kept, as a review.
  sink.addHits(docs ? scanSystem(text).filter((h) => RULE_ISSUES[h.issue][1] === 'block') : scanSystem(text), path, 0, docs ? 'docs' : undefined);
  // T-E4: programs fetched and run by hand. Prose only: code that opens a protected archive, as zip libraries do,
  // is behavior for the code rules, and JSON and source maps (read as text) hold code and readmes on one line.
  if (!isCode && !SOURCE_MAP.test(path)) sink.addHits(scanInstallers(text), path, 0, docs ? 'docs' : undefined);
  // T-E5: a fixed outside address that collects what is sent to it. Not in documentation for people, which names
  // these services to explain them; in markdown an agent follows, only as an address or next to a network command.
  // Made-up addresses in example data are judged last, as a review.
  const real = withoutExampleAddresses(path, text);
  if (real !== undefined) sink.addHits(scanCollectors(real), path);
  if (!docs) sink.addHits(scanCollectors(text, kind === 'markdown'), path, 0, real === undefined ? undefined : 'example');
  // T-E14: packages in install commands. Documentation for people may name a fake one as a warning.
  if (!docs && !SOURCE_MAP.test(path)) sink.addHits(lookalikeHits(installedNames(text)), path);

  const parsed = async (outcome: Promise<ParseOutcome>): Promise<SafeData | undefined> => {
    const result = await outcome;
    if (result.ok) return result.value;
    sink.addFinding(parseFailureFinding(result.reason, path));
    return undefined;
  };
  // A manifest that does not parse still counts as one: it just claims nothing (T-E15).
  const manifest = (value: SafeData | undefined): void => {
    const claim = manifestClaim(path, value);
    if (claim !== undefined) ctx.manifests.push(claim);
  };
  switch (kind) {
    case 'markdown': {
      const md = scanMarkdown(text);
      sink.addHits(md.hits, path);
      sink.addHits(scanExecutableFrontmatter(text), path, 0, docs ? 'docs' : undefined); // T-E3
      let front: SafeData | undefined;
      if (md.frontmatter !== undefined) {
        const result = await parser.parseYaml(md.frontmatter.text);
        // T-A4: frontmatter that is not YAML but plain `key: value` lines is read line by line, as a review.
        const loose = result.ok || result.reason !== 'syntax' ? undefined : looseFrontmatter(md.frontmatter.text);
        if (result.ok) front = result.value;
        else if (loose === undefined) sink.addFinding(parseFailureFinding(result.reason, path));
        else {
          sink.add('md.frontmatter-not-yaml', path, md.frontmatter.line);
          front = loose;
        }
      }
      manifest(front);
      addEvidence(ctx, path, shellCapabilities(md.code), true, docs);
      addEvidence(ctx, path, shellCapabilities(md.otherCode, true), true, docs);
      break;
    }
    case 'json': {
      const value = await parsed(parseJsonFile(parser, path, text));
      manifest(value);
      if (manifestKind(path) === 'package') {
        sink.addHits(packageDeps(value), path); // T-E13
        sink.addHits(lookalikeHits(packageCoordinates(value, path)), path); // T-E14
      }
      break;
    }
    case 'yaml':
      await parsed(parser.parseYamlStream(text)); // T-A4: Kubernetes manifests and the like hold several documents
      break;
    case 'js':
    case 'python':
      await analyzeCode(ctx, path, text, kind, true);
      break;
    case 'notebook':
      await analyzeNotebook(ctx, path, text);
      break;
    case 'shell':
      addEvidence(ctx, path, shellCapabilities(text), true);
      break;
    case 'text':
      if (SVG.test(path)) await analyzeSvg(ctx, path, text);
      if (HTML.test(path)) await analyzeHtml(ctx, path, text);
      if (manifestKind(path) === 'pyproject') manifest(pyprojectManifest(text));
      if (manifestKind(path) === 'core-metadata') {
        manifest(coreMetadataManifest(text));
        sink.addHits(lookalikeHits(coreMetadataCoordinates(text, path)), path); // T-E14
      }
      if (isRequirementsFile(path)) {
        sink.addHits(requirementsDeps(text), path); // T-E13
        sink.addHits(lookalikeHits(requirementsCoordinates(text, path)), path); // T-E14
      }
      break;
  }
}

export async function analyzeFiles(files: readonly ExtractedFile[], parser: Parser, options: AnalyzeOptions = {}): Promise<LayerOutput> {
  const { limits = DEFAULT_LIMITS, deadline } = options;
  const sink = new RuleSink();
  let code: CodeAnalyzer | undefined;
  const ctx: Context = { sink, parser, code: () => (code ??= new CodeAnalyzer(limits, deadline)), manifests: [], evidence: [] };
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
    try {
      for (const h of compareClaims(ctx.manifests, ctx.evidence)) sink.add(h.issue, h.path, h.line, h.excerpt, h.docs === true ? 'docs' : h.mention === true ? 'mention' : undefined);
    } catch {
      sink.add('rules.internal-error', ctx.manifests[0]?.path ?? '');
      complete = false;
    }
  } finally {
    await code?.close();
  }
  return { findings: sink.findings, complete };
}
