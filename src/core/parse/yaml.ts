// Safe YAML reading (T-A4, T-B4). The `yaml` library never executes tags, but other parsers do
// (PyYAML's !!python/object), so anything outside the YAML 1.2 core types is refused rather than
// guessed. The document tree is walked by hand: no generic toJS(), every node is counted (aliases
// included, against billion-laughs expansion) and every object is built without a prototype.
import { isAlias, isMap, isScalar, isSeq, parseAllDocuments, parseDocument, type Document, type DocumentOptions, type ParseOptions, type SchemaOptions } from 'yaml';
import {
  DataBudget,
  type DataLimits,
  newObject,
  ParseFail,
  type ParseOutcome,
  outcomeOf,
  type SafeData,
  setKey,
} from './safe-data.ts';

const CORE_TAGS: ReadonlySet<string> = new Set(
  ['str', 'int', 'float', 'bool', 'null', 'map', 'seq'].map((t) => `tag:yaml.org,2002:${t}`),
);

function checkTag(tag: string | undefined): void {
  if (tag !== undefined && !CORE_TAGS.has(tag)) throw new ParseFail('unsupported-tag');
}

function walk(node: unknown, doc: Document, budget: DataBudget, depth: number): SafeData {
  if (node === null || node === undefined) {
    budget.node();
    return null;
  }
  if (isAlias(node)) {
    const target = node.resolve(doc);
    if (target === undefined) throw new ParseFail('syntax');
    return walk(target, doc, budget, depth); // expanded and counted again: a bomb runs out of nodes
  }
  if (isScalar(node)) {
    checkTag(node.tag);
    budget.node();
    const v = node.value;
    if (v === null || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') return v;
    throw new ParseFail('unsupported-tag'); // e.g. binary data
  }
  if (isSeq(node)) {
    checkTag(node.tag);
    budget.node(depth + 1);
    return Object.freeze(node.items.map((item) => walk(item, doc, budget, depth + 1)));
  }
  if (isMap(node)) {
    checkTag(node.tag);
    budget.node(depth + 1);
    const out = newObject();
    for (const pair of node.items) {
      const keyNode = isAlias(pair.key) ? pair.key.resolve(doc) : pair.key;
      if (!isScalar(keyNode)) throw new ParseFail('unsupported-key');
      checkTag(keyNode.tag);
      const k = keyNode.value;
      if (k !== null && typeof k !== 'string' && typeof k !== 'number' && typeof k !== 'boolean') {
        throw new ParseFail('unsupported-key');
      }
      setKey(out, String(k), walk(pair.value, doc, budget, depth + 1));
    }
    return Object.freeze(out);
  }
  throw new ParseFail('syntax');
}

const OPTIONS: ParseOptions & DocumentOptions & SchemaOptions = Object.freeze({
  version: '1.2',
  schema: 'core',
  strict: true,
  uniqueKeys: true,
  merge: false,
  prettyErrors: false,
});

interface Problems {
  readonly errors: readonly { readonly code: string }[];
  readonly warnings: readonly { readonly code: string }[];
}

/** Every error or warning of the library fails the parse; the reason tells which kind it was. */
function checkProblems({ errors, warnings }: Problems): void {
  if (errors.some((e) => e.code === 'DUPLICATE_KEY')) throw new ParseFail('duplicate-key');
  if (errors.length > 0) throw new ParseFail('syntax');
  if (warnings.some((w) => w.code === 'TAG_RESOLVE_FAILED')) throw new ParseFail('unsupported-tag');
  if (warnings.length > 0) throw new ParseFail('syntax');
}

/** One YAML document. More than one is a syntax error: SKILL.md frontmatter is a single document. */
export function parseYamlText(text: string, limits: DataLimits): ParseOutcome {
  return outcomeOf(() => {
    const doc = parseDocument(text, OPTIONS);
    checkProblems(doc);
    return walk(doc.contents, doc, new DataBudget(limits), 0);
  });
}

/**
 * A YAML file as a stream of documents (Kubernetes manifests, Vale styles): a frozen list with one entry
 * per document, read by the same rules as a single one. One budget counts the nodes of all documents, so
 * many documents, empty ones included, cannot get past the node limit. Every document must pass.
 */
export function parseYamlStreamText(text: string, limits: DataLimits): ParseOutcome {
  return outcomeOf(() => {
    const docs = parseAllDocuments(text, OPTIONS);
    if ('empty' in docs) checkProblems(docs); // no document: problems are on the stream itself
    for (const doc of docs) checkProblems(doc);
    const budget = new DataBudget(limits);
    return Object.freeze(docs.map((doc) => walk(doc.contents, doc, budget, 0)));
  });
}
