// Converts a tree-sitter tree into plain objects (T-B4). Walks with a cursor, without recursion, and stops
// descending at the depth limit. Only named nodes are kept; operator tokens are kept on their parent.
//
// Every cursor getter crosses into wasm, so the walk reads as little as it can per node: the type id and
// field id (names are looked up once per id), and the start and end index. Lines and text come from the
// source string. Error and missing-node checks run only when the tree reports an error.
import type { Tree } from 'web-tree-sitter';

export interface PyNode {
  readonly type: string;
  /** Field name in the parent (e.g. "function", "arguments"), or null. */
  readonly field: string | null;
  /** 1-based line. */
  readonly line: number;
  readonly start: number;
  readonly end: number;
  /** Source text, kept only for leaf-like nodes (identifiers, numbers, string parts, slices). */
  readonly text?: string;
  /** Operator token of binary, unary, boolean and augmented-assignment nodes. */
  op?: string;
  readonly children: PyNode[];
}

export interface PyTree {
  readonly root: PyNode;
  /** All named nodes, in source order. */
  readonly nodes: readonly PyNode[];
  /** First node whose children were not visited because of the depth limit. */
  readonly tooDeep?: PyNode;
  /** Line of the first syntax error or missing token. */
  readonly errorLine?: number;
}

export const field = (n: PyNode | undefined, name: string): PyNode | undefined => n?.children.find((c) => c.field === name);
export const fields = (n: PyNode | undefined, name: string): PyNode[] => n?.children.filter((c) => c.field === name) ?? [];
export const positional = (args: PyNode | undefined): PyNode[] =>
  args?.children.filter((c) => c.type !== 'keyword_argument' && c.type !== 'comment') ?? [];
/** Positional arguments and keyword values. */
export const argValues = (args: PyNode | undefined): PyNode[] =>
  args?.children.flatMap((c) => (c.type === 'keyword_argument' ? (field(c, 'value') ?? []) : c.type === 'comment' ? [] : [c])) ?? [];
export const keyword = (args: PyNode | undefined, name: string): PyNode | undefined =>
  field(args?.children.find((c) => c.type === 'keyword_argument' && field(c, 'name')?.text === name), 'value');

const TEXT_TYPES: ReadonlySet<string> = new Set([
  'identifier', 'integer', 'float', 'string_start', 'string_content', 'string_end', 'escape_sequence', 'slice',
]);
/** Node types with an `operator` field; only their tokens need a field lookup. */
const OPERATOR_PARENTS: ReadonlySet<string> = new Set([
  'binary_operator', 'unary_operator', 'boolean_operator', 'augmented_assignment', 'not_operator',
]);

interface TypeInfo {
  readonly name: string;
  readonly named: boolean;
  readonly text: boolean;
}

/** Offsets where each line starts; tree-sitter counts rows by "\n" only. */
function lineStarts(source: string): number[] {
  const starts = [0];
  for (let i = source.indexOf('\n'); i !== -1; i = source.indexOf('\n', i + 1)) starts.push(i + 1);
  return starts;
}

/** 1-based line of a UTF-16 offset. */
function lineAt(starts: readonly number[], index: number): number {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >>> 1;
    if ((starts[mid] ?? 0) <= index) lo = mid;
    else hi = mid - 1;
  }
  return lo + 1;
}

export function buildTree(tree: Tree, source: string, maxDepth: number): PyTree {
  const checkErrors = tree.rootNode.hasError;
  const starts = lineStarts(source);
  const types: (TypeInfo | undefined)[] = [];
  const fieldNames: (string | null | undefined)[] = [];
  const cursor = tree.walk();
  try {
    const nodes: PyNode[] = [];
    let tooDeep: PyNode | undefined;
    let errorLine: number | undefined;
    // One entry per cursor depth: the PyNode for a named node, null for a token.
    const stack: (PyNode | null)[] = [];
    const parent = (): PyNode | undefined => {
      for (let i = stack.length - 1; i >= 0; i--) {
        const n = stack[i];
        if (n) return n;
      }
      return undefined;
    };
    const fieldName = (): string | null => {
      const id = cursor.currentFieldId;
      if (id === 0) return null;
      let name = fieldNames[id];
      if (name === undefined) name = fieldNames[id] = cursor.currentFieldName;
      return name;
    };
    const visit = (): void => {
      const id = cursor.nodeTypeId;
      let info = types[id];
      if (info === undefined) {
        const name = cursor.nodeType;
        info = types[id] = { name, named: cursor.nodeIsNamed, text: TEXT_TYPES.has(name) };
      }
      const up = parent();
      if (checkErrors && errorLine === undefined && (info.name === 'ERROR' || cursor.nodeIsMissing)) {
        errorLine = lineAt(starts, cursor.startIndex);
      }
      if (!info.named) {
        if (up !== undefined && OPERATOR_PARENTS.has(up.type) && fieldName() === 'operator') up.op = info.name;
        stack.push(null);
        return;
      }
      const start = cursor.startIndex;
      const end = cursor.endIndex;
      const base = { type: info.name, field: fieldName(), line: lineAt(starts, start), start, end, children: [] };
      const n: PyNode = info.text ? { ...base, text: source.slice(start, end) } : base;
      up?.children.push(n);
      nodes.push(n);
      stack.push(n);
    };

    visit();
    for (;;) {
      if (stack.length <= maxDepth) {
        if (cursor.gotoFirstChild()) {
          visit();
          continue;
        }
      } else if (cursor.gotoFirstChild()) {
        tooDeep ??= parent();
        cursor.gotoParent();
      }
      let moved = false;
      while (!moved) {
        stack.pop();
        if (cursor.gotoNextSibling()) {
          visit();
          moved = true;
        } else if (!cursor.gotoParent()) {
          const root = nodes[0];
          if (root === undefined) throw new Error('empty tree');
          const result: { -readonly [K in keyof PyTree]: PyTree[K] } = { root, nodes };
          if (tooDeep !== undefined) result.tooDeep = tooDeep;
          if (errorLine !== undefined) result.errorLine = errorLine;
          return result;
        }
      }
    }
  } finally {
    cursor.delete();
  }
}
