// Name squatting (T-E14): a package whose name is one slip away from a popular one, as the scanned package's own name,
// as a dependency or in an install command. Dependencies are never downloaded, so their names are all there is to see.
// The popular names come with the scanner; nothing is looked up. A close name proves nothing, so this is a review.
import { normalizePypiName } from '../../fetch/spec.ts';
import type { Coordinate, Ecosystem } from '../coordinates.ts';
import type { Hit } from '../sink.ts';
import { Lookalikes } from './lookalike.ts';
import { NPM_KNOWN, NPM_POPULAR, PYPI_KNOWN, PYPI_POPULAR, SCOPES_KNOWN, SCOPES_POPULAR } from './popular.ts';

const list = (names: string): string[] => names.trim().split(/\s+/);
interface Index {
  readonly npm: Lookalikes;
  readonly scopes: Lookalikes;
  readonly pypi: Lookalikes;
}
let index: Index | undefined;
/** Built on first use: many scans meet no package name at all. */
const load = (): Index =>
  (index ??= {
    npm: new Lookalikes(list(NPM_POPULAR), list(NPM_KNOWN)),
    scopes: new Lookalikes(list(SCOPES_POPULAR), list(SCOPES_KNOWN)),
    pypi: new Lookalikes(list(PYPI_POPULAR), list(PYPI_KNOWN)),
  });

/** npm and PyPI allow no longer names than this. */
const MAX_NAME = 250;

/** The popular name (or npm scope) that `name` could be taken for, if any. */
export function lookalikeOf(ecosystem: Ecosystem, name: string): string | undefined {
  if (name.length > MAX_NAME) return undefined;
  if (ecosystem === 'PyPI') return load().pypi.find(normalizePypiName(name));
  const lower = name.toLowerCase();
  if (!lower.startsWith('@')) return load().npm.find(lower);
  // Whoever holds a scope decides what is in it, so only the scope can pose as another.
  const scope = load().scopes.find(lower.slice(1).split('/')[0] ?? '');
  return scope === undefined ? undefined : `@${scope}`;
}

export interface InstalledName {
  readonly ecosystem: Ecosystem;
  readonly name: string;
  readonly line: number;
}

const COMMAND = /(?<![\w./@-])(pip3?|pipx|uvx?|npm|pnpm|yarn|npx|bunx?)(?=[\s"',])/g;
/** The rest of an MCP client entry: "command": "npx", "args": ["-y", "name"]. */
const JSON_ARGS = /["']\s{0,20},\s{0,20}["']args["']\s{0,10}:\s{0,10}\[/y;
/** One word of a command, after quotes, commas and brackets (a command may be a list of strings) or a line continuation. */
const WORD = /(?:[ \t"',[\]]|\\\r?\n)*([^\s"',()`;|&#]{1,300})/y;
const JSON_WORD = /[\s"',]*([^\s"',()`;|&#\]]{1,300})/y;

/** Words between the program and its verb. */
const BEFORE_VERB = new Set(['pip', 'tool', 'global']);
const MANY = new Set(['install', 'i', 'add']);
const ONE = new Set(['run', 'exec', 'dlx', 'x']);
/** `npm run`, `pnpm exec` and the like run what the project already has. */
const RUNS_PACKAGE = new Set(['pipx run', 'npm exec', 'npm x', 'pnpm dlx', 'yarn dlx', 'bun x']);
const DIRECT = new Set(['npx', 'bunx', 'uvx']);
const PYTHON = new Set(['pip', 'pip3', 'pipx', 'uv', 'uvx']);
/** Options followed by a value that is not a package. */
const WITH_VALUE = new Set(
  '-r -c -i -f -t -e --requirement --constraint --index-url --extra-index-url --find-links --target --editable --prefix --python --registry --cwd --dir --tag --index --group --extra --filter -C -F'.split(' '),
);
/** Options whose value is the package that is installed: uvx --from <package> <command>, npx -p <package> <command>. */
const PACKAGE_OPTION = new Set(['--from', '--package', '-p', '--with']);
/** A sentence, or a list of npm's script names, went on after the command; or the word is a program, not a package. */
const NO_PACKAGE = new Set(
  'and or then to in on for the from with if is as ile ve veya python python3 preinstall postinstall prepack postpack prepare prepublish'.split(' '),
);
const NPM_WORD = /^(@[a-z0-9~][\w.~-]*\/[a-z0-9~][\w.~-]*|[a-z0-9~][\w.~-]*)(?:@[^/:]*)?$/i;
const PYPI_WORD = /^([a-z0-9][\w.-]*)(?:[[=<>!~@].*)?$/i;
const MAX_NAMES = 30;

/** The packages named in install and run commands of a text, by line. */
export function installedNames(text: string): InstalledName[] {
  const out: InstalledName[] = [];
  let line = 1;
  let counted = 0;
  let done = 0; // the end of the last command that was read: uv pip install is one command
  for (const m of text.matchAll(COMMAND)) {
    if (m.index < done) continue;
    const program = m[1] ?? '';
    let at = m.index + m[0].length;
    JSON_ARGS.lastIndex = at;
    const json = JSON_ARGS.test(text);
    if (json) at = JSON_ARGS.lastIndex;
    const words = json ? JSON_WORD : WORD;
    const python = PYTHON.has(program);
    // "option": only the values of options are packages (uv run --with name file.py).
    let mode: 'verb' | 'one' | 'many' | 'option' = DIRECT.has(program) ? 'one' : 'verb';
    let value: 'package' | 'other' | undefined; // what the option before this word takes
    for (let n = 0; n < MAX_NAMES; n++) {
      words.lastIndex = at;
      const raw = words.exec(text)?.[1];
      if (raw === undefined) break;
      at = words.lastIndex;
      if (raw.startsWith('-')) {
        value = PACKAGE_OPTION.has(raw) && mode !== 'many' ? 'package' : WITH_VALUE.has(raw) ? 'other' : undefined;
        continue;
      }
      const taken = value;
      value = undefined;
      if (taken === 'other') continue;
      if (mode === 'verb' && taken === undefined) {
        if (MANY.has(raw)) mode = 'many';
        else if (ONE.has(raw) && RUNS_PACKAGE.has(`${program} ${raw}`)) mode = 'one';
        else if (program === 'uv' && raw === 'run') mode = 'option';
        else if (!BEFORE_VERB.has(raw)) break;
        continue;
      }
      if (NO_PACKAGE.has(raw) || (mode === 'option' && taken === undefined)) break;
      const word = raw.replace(/[.:!?]{1,3}$/, '');
      const name = (python ? PYPI_WORD : NPM_WORD).exec(word)?.[1];
      if (name !== undefined) {
        for (; counted < m.index; counted++) if (text.charCodeAt(counted) === 10) line++;
        out.push({ ecosystem: python ? 'PyPI' : 'npm', name, line });
      }
      // A full stop or a comma right after a word belongs to a sentence; in a list of strings a quote comes first.
      if (mode === 'one' || word !== raw || text[at] === ',') break;
    }
    if (mode !== 'verb') done = at;
  }
  return out;
}

/** One hit per name that could be taken for a popular one. */
export function lookalikeHits(names: readonly (Pick<Coordinate, 'ecosystem' | 'name'> & { readonly line?: number })[]): Hit[] {
  const hits = new Map<string, Hit>();
  const seen = new Set<string>();
  for (const { ecosystem, name, line } of names) {
    const key = `${ecosystem} ${name}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const popular = lookalikeOf(ecosystem, name);
    if (popular === undefined) continue;
    const excerpt = `${name} (looks like ${popular})`;
    hits.set(key, line === undefined ? { issue: 'deps.lookalike-name', excerpt } : { issue: 'deps.lookalike-name', line, excerpt });
  }
  return [...hits.values()];
}
