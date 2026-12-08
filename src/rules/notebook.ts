// Jupyter notebooks (T-E3): code cells are Python, `!cmd` / `%magic` lines and `%%bash` cells are shell,
// markdown and raw cells are text. The JSON string escapes are undone by parsing, so rules see what
// Jupyter (and an agent) sees. Anything not shaped like a notebook is refused (INCOMPLETE).
import type { SafeData } from '../core/parse/index.ts';

export interface NotebookParts {
  readonly python: string;
  readonly shell: string;
  readonly text: string;
}

const isObject = (v: SafeData | undefined): v is Readonly<Record<string, SafeData>> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

function sourceOf(cell: Readonly<Record<string, SafeData>>): string | undefined {
  const source = cell['source'] ?? cell['input']; // "input" in nbformat 3
  if (typeof source === 'string') return source;
  if (Array.isArray(source) && source.every((s) => typeof s === 'string')) return (source as string[]).join('');
  return undefined;
}

export function notebookParts(data: SafeData): NotebookParts | undefined {
  if (!isObject(data)) return undefined;
  let cells: readonly SafeData[] | undefined;
  if (Array.isArray(data['cells'])) cells = data['cells'];
  else if (Array.isArray(data['worksheets'])) {
    const all: SafeData[] = [];
    for (const sheet of data['worksheets']) {
      if (!isObject(sheet) || !Array.isArray(sheet['cells'])) return undefined;
      all.push(...(sheet['cells'] as SafeData[]));
    }
    cells = all;
  }
  if (cells === undefined) return undefined;

  const python: string[] = [];
  const shell: string[] = [];
  const text: string[] = [];
  for (const cell of cells) {
    if (!isObject(cell) || typeof cell['cell_type'] !== 'string') return undefined;
    const source = sourceOf(cell);
    if (source === undefined) return undefined;
    if (cell['cell_type'] !== 'code') {
      text.push(source);
      continue;
    }
    if (/^\s*%%/.test(source)) {
      shell.push(source.replace(/^\s*%%[^\n]*\n?/, '')); // %%bash, %%sh, %%script ...: the whole cell
      continue;
    }
    // Line magics and shell escapes become blank lines, so Python line numbers inside the cell stay put.
    const lines = source.split('\n').map((line) => {
      const m = /^\s*[!%](.*)$/.exec(line);
      if (m === null) return line;
      shell.push(m[1] ?? '');
      return '';
    });
    python.push(lines.join('\n'));
  }
  return { python: python.join('\n\n'), shell: shell.join('\n'), text: text.join('\n\n') };
}
