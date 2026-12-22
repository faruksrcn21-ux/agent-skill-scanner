// T-A4: JSON files that their tools read with comments and trailing commas: tsconfig.json (whose
// `tsc --init` template is full of comments), editor and dev-container settings, Deno, Biome, ESLint, and API
// Extractor (its configs, and the tsdoc-metadata.json it writes into packages with a comment on top).
// Such a file that fails the strict parse gets one more strict parse after comments and trailing commas
// are blanked out. Every other JSON file stays strict. Linear scans, no regex backtracking (T-B5).

/** Files read as JSON with comments, by name. Every other `.json` file must be strict JSON. */
const JSONC_FILE =
  /(?:^|\/)(?:(?:ts|js)config(?:\.[\w-]{1,64}){0,4}\.json|\.vscode\/[^/]{1,128}\.json|\.?devcontainer\.json|\.devcontainer\/[^/]{1,128}\.json|deno\.json|biome\.json|\.eslintrc\.json|tslint\.json|tsdoc-metadata\.json|tsdoc\.json|api-extractor(?:\.[\w-]{1,64}){0,4}\.json)$/i;

export const isJsoncFile = (path: string): boolean => JSONC_FILE.test(path);

const QUOTE = 0x22;
const BACKSLASH = 0x5c;
const SLASH = 0x2f;
const STAR = 0x2a;

/** Comments replaced by one space each (line breaks kept); undefined if a block comment or string never ends. */
function blankComments(text: string): string | undefined {
  const out: string[] = [];
  let start = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === QUOTE) {
      for (i++; i < text.length && text.charCodeAt(i) !== QUOTE; i++) if (text.charCodeAt(i) === BACKSLASH) i++;
      if (i >= text.length) return undefined;
    } else if (c === SLASH && text.charCodeAt(i + 1) === SLASH) {
      let end = i + 2;
      while (end < text.length && text[end] !== '\n' && text[end] !== '\r') end++;
      out.push(text.slice(start, i), ' ');
      start = end;
      i = end - 1;
    } else if (c === SLASH && text.charCodeAt(i + 1) === STAR) {
      const end = text.indexOf('*/', i + 2);
      if (end === -1) return undefined;
      out.push(text.slice(start, i), ' ');
      start = end + 2;
      i = end + 1;
    }
  }
  out.push(text.slice(start));
  return out.join('');
}

/** Commas followed only by whitespace and then `}` or `]` replaced by a space. */
function blankTrailingCommas(text: string): string {
  const chars = text.split('');
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === QUOTE) {
      for (i++; i < text.length && text.charCodeAt(i) !== QUOTE; i++) if (text.charCodeAt(i) === BACKSLASH) i++;
    } else if (c === 0x2c) {
      let j = i + 1;
      while (j < text.length && (text[j] === ' ' || text[j] === '\t' || text[j] === '\n' || text[j] === '\r')) j++;
      if (text[j] === '}' || text[j] === ']') chars[i] = ' ';
    }
  }
  return chars.join('');
}

/** JSON with comments and trailing commas made strict, or undefined when a comment or string never ends. */
export function stripJsonc(text: string): string | undefined {
  const blanked = blankComments(text);
  return blanked === undefined ? undefined : blankTrailingCommas(blanked);
}
