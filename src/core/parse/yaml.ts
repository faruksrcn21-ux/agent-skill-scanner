// Safe YAML reading (T-A4, T-B4). The `yaml` library never executes tags, but other parsers do
// (PyYAML's !!python/object), so anything outside the YAML 1.2 core types is refused rather than
// guessed. The document tree is walked by hand: no generic toJS(), every node is counted (aliases
// included, against billion-laughs expansion) and every object is built without a prototype.
import { isAlias, isMap, isScalar, isSeq, parseDocument, type Document } from 'yaml';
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

export function parseYamlText(text: string, limits: DataLimits): ParseOutcome {
  return outcomeOf(() => {
    const doc = parseDocument(text, {
      version: '1.2',
      schema: 'core',
      strict: true,
      uniqueKeys: true,
      merge: false,
      prettyErrors: false,
    });
    if (doc.errors.some((e) => e.code === 'DUPLICATE_KEY')) throw new ParseFail('duplicate-key');
    if (doc.errors.length > 0) throw new ParseFail('syntax');
    if (doc.warnings.some((w) => w.code === 'TAG_RESOLVE_FAILED')) throw new ParseFail('unsupported-tag');
    if (doc.warnings.length > 0) throw new ParseFail('syntax');
    return walk(doc.contents, doc, new DataBudget(limits), 0);
  });
}
