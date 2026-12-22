// T-E3: script inside an SVG image or an HTML page. A browser runs it when it opens the file: a skill page, a README,
// a docs site, a report the skill writes out. Found in a malicious skill whose logo sent the page's cookies and local
// storage away. An icon has no reason to hold script, so any script in an SVG is a review, and script that reaches
// the network blocks. Pages with script are common in legitimate packages, so a page is held to the theft itself.
// T-B5: tags are found with indexOf and short bounded patterns; no pattern spans more than one tag.
import { LineIndex } from './normalize.ts';

export interface MarkupScripts {
  /** Inline script bodies as JavaScript, every other line blank, so line numbers match the file. */
  readonly code: string;
  /** Code of event attributes and javascript: links, one per line; for patterns only, its lines do not match the file. */
  readonly handlers: string;
  /** A script loaded from elsewhere (`<script href=...>`). */
  readonly external: boolean;
  /** 1-based line and text of the first script, event attribute or javascript: link. */
  readonly line: number;
  readonly excerpt: string;
}

const MAX_TAG = 4000;
const SCRIPT_OPEN = /^<script(?=[\s/>])/i;
const SCRIPT_CLOSE = /<\/script\s{0,20}>/gi;
/** `type` values that are not JavaScript: JSON-LD, templates. A script with no type is JavaScript. */
const SCRIPT_TYPE = /\stype\s{0,10}=\s{0,10}["']?\s{0,10}([^\s"'>]{1,100})/i;
const JS_TYPES = /^(?:(?:text|application)\/(?:x-)?(?:javascript|ecmascript)|module)$/i;
const SCRIPT_SOURCE = /\s(?:xlink:)?(?:href|src)\s{0,10}=/i;
const EVENT_NAMES =
  'load|unload|beforeunload|error|abort|click|dblclick|auxclick|contextmenu|mouse[a-z]{2,5}|pointer[a-z]{2,6}|key(?:down|up|press)|focus(?:in|out)?|blur|begin|end|repeat|activate|change|input|submit|reset|invalid|select|scroll|resize|wheel|drag[a-z]{0,5}|drop|touch[a-z]{3,6}|animation[a-z]{3,9}|transition[a-z]{3,6}|toggle|copy|cut|paste|play(?:ing)?|pause|ended|canplay(?:through)?|message|hashchange|popstate|pageshow|pagehide|storage|readystatechange|loadstart|loadend|progress|show|zoom';
/**
 * An event attribute (onload=, onclick =) after white space inside a tag. Named events only, so that attributes such
 * as online= or one= do not count; a JSX handler (onClick={...}) in MDX is not HTML and does not count either.
 */
const EVENT_ATTRIBUTE = new RegExp(`\\son(?:${EVENT_NAMES})\\s{0,10}=(?!\\s{0,10}\\{)`, 'i');
const JS_URL = /\s(?:xlink:)?(?:href|src|action|formaction)\s{0,10}=\s{0,10}["']?\s{0,10}javascript:/i;
/** Values of event attributes and javascript: links, quoted or bare. Bounded by the tag, which is at most MAX_TAG. */
const HANDLER_VALUE = new RegExp(
  `\\s(?:on(?:${EVENT_NAMES})|(?:xlink:)?(?:href|src|action|formaction))\\s{0,10}=\\s{0,10}(?:"([^"]{0,${MAX_TAG}})"|'([^']{0,${MAX_TAG}})'|([^\\s"'>]{1,${MAX_TAG}}))`,
  'gi',
);
const ENTITY = /&(?:lt|gt|amp|quot|apos|#\d{1,7}|#x[0-9a-f]{1,6});/gi;
const NAMED: Readonly<Record<string, string>> = { lt: '<', gt: '>', amp: '&', quot: '"', apos: "'" };

/** Decodes the entities markup decodes; an encoded line break becomes a space, so the lines below do not move. */
const decodeEntities = (text: string): string =>
  text.replace(ENTITY, (e) => {
    const name = e.slice(1, -1).toLowerCase();
    const named = NAMED[name];
    if (named !== undefined) return named;
    const n = name.startsWith('#x') ? Number.parseInt(name.slice(2), 16) : Number.parseInt(name.slice(1), 10);
    return n > 0x10ffff || n === 0x0a ? ' ' : String.fromCodePoint(n);
  });

/** SVG is XML: entities in a script are decoded before it runs, except inside CDATA. */
function decodeXml(body: string): string {
  let out = '';
  let at = 0;
  for (let open = body.indexOf('<![CDATA[', at); ; open = body.indexOf('<![CDATA[', at)) {
    out += decodeEntities(body.slice(at, open === -1 ? body.length : open));
    if (open === -1) break;
    const close = body.indexOf(']]>', open + 9);
    const end = close === -1 ? body.length : close;
    out += '         ' + body.slice(open + 9, end) + (close === -1 ? '' : '   ');
    at = close === -1 ? body.length : close + 3;
  }
  return out;
}

/**
 * Server template tags in a page script ({{ x }}, {% if %}, <%= x %>) and build placeholders (@@NAME@@, %%NAME%%):
 * a value becomes 0, a statement blank.
 */
const TEMPLATE_VALUE = /\{\{[^\n]{0,500}?\}\}|<%[=-][^\n]{0,500}?%>|@@\w{1,100}@@|%%\w{1,100}%%/g;
const TEMPLATE_STATEMENT = /\{%[^\n]{0,500}?%\}|\{#[^\n]{0,500}?#\}|<%[^\n]{0,500}?%>/g;
const blank = (s: string): string => ' '.repeat(s.length);

/**
 * Template tags are filled in by a server before a page runs. They are replaced by blanks of the same length, so the
 * script parses and its columns stay in place. Only for a script that does not parse as written: minified code holds
 * {{ and }} of its own.
 */
export const blankTemplates = (body: string): string =>
  body
    .replace(TEMPLATE_VALUE, (t) => '0' + blank(t.slice(1)))
    .replace(TEMPLATE_STATEMENT, blank);

/**
 * A placeholder in a code template: `{{ Name }}` with a plain name inside (not `{{ width: 1 }}`, a JSX style
 * object), `<%= x %>`, `@@NAME@@`, `%%NAME%%`.
 */
const CODE_PLACEHOLDER = /\{\{[ \t]{0,5}[A-Za-z_$][\w$.-]{0,100}[ \t]{0,5}\}\}|<%[=-][^\n]{0,500}?%>|@@\w{1,100}@@|%%\w{1,100}%%/g;

/**
 * The same tags in a code template that a skill gives the agent to fill in: there a placeholder is often part of a
 * name (`interface {{StoreName}}State`), so each becomes a name of the same length, `_0___`, `_1___`: one name per
 * placeholder, as the agent would fill in, so two placeholders never declare the same name. A name stands wherever a
 * name or a value may. Statement tags become blanks. Only for code that does not parse as written.
 */
export const fillTemplates = (body: string): string => {
  const names = new Map<string, string>();
  return body
    .replace(CODE_PLACEHOLDER, (t) => {
      let name = names.get(t);
      if (name === undefined) names.set(t, (name = `_${names.size.toString(36)}`.padEnd(t.length, '_')));
      return name;
    })
    .replace(TEMPLATE_STATEMENT, blank);
};

/** True for an HTML tag that runs script: a script tag, an event attribute or a javascript: link. */
export const tagRunsScript = (tag: string): boolean => SCRIPT_OPEN.test(tag) || EVENT_ATTRIBUTE.test(tag) || JS_URL.test(tag);

function handlerCode(tag: string): string[] {
  const out: string[] = [];
  for (const m of tag.matchAll(HANDLER_VALUE)) {
    const value = decodeEntities(m[1] ?? m[2] ?? m[3] ?? '').trim();
    const isEvent = /^\s*on/i.test(m[0]);
    if (isEvent) out.push(value);
    else if (/^javascript:/i.test(value)) out.push(value.slice('javascript:'.length));
  }
  return out;
}

function scanMarkup(text: string, xml: boolean): MarkupScripts | undefined {
  const lines = new LineIndex(text);
  const code: string[] = text.split('\n').map(() => '');
  const handlers: string[] = [];
  let first: number | undefined;
  let external = false;
  for (let i = text.indexOf('<'); i !== -1; i = text.indexOf('<', i + 1)) {
    const tagEnd = text.indexOf('>', i + 1);
    if (tagEnd === -1) break;
    const tag = text.slice(i, Math.min(tagEnd + 1, i + MAX_TAG));
    if (tag.startsWith('<!--')) {
      const close = text.indexOf('-->', i + 4);
      if (close === -1) break;
      i = close;
      continue;
    }
    if (tag.startsWith('<![CDATA[')) {
      const close = text.indexOf(']]>', i + 9);
      if (close === -1) break;
      i = close;
      continue;
    }
    if (EVENT_ATTRIBUTE.test(tag) || JS_URL.test(tag)) {
      first ??= i;
      handlers.push(...handlerCode(tag));
    }
    if (!SCRIPT_OPEN.test(tag)) {
      i = tagEnd; // tags do not overlap: the next search starts after this one, so the scan stays linear (T-B5)
      continue;
    }
    const type = SCRIPT_TYPE.exec(tag)?.[1];
    const isJs = type === undefined || JS_TYPES.test(type);
    const selfClosing = tag.endsWith('/>');
    SCRIPT_CLOSE.lastIndex = tagEnd + 1;
    const close = selfClosing ? null : SCRIPT_CLOSE.exec(text);
    const bodyEnd = close === null ? (selfClosing ? tagEnd + 1 : text.length) : close.index;
    if (isJs) {
      first ??= i;
      if (SCRIPT_SOURCE.test(tag)) external = true;
      const raw = text.slice(tagEnd + 1, bodyEnd);
      const body = xml ? decodeXml(raw) : raw; // HTML does not decode entities in a script: it is raw text
      // Pad the first line so columns match; then copy the body's lines into place.
      const startLine = lines.lineOf(tagEnd + 1) - 1;
      body.split('\n').forEach((l, k) => {
        code[startLine + k] = (code[startLine + k] ?? '') + l;
      });
    }
    i = close === null ? bodyEnd : close.index + close[0].length - 1;
  }
  if (first === undefined) return undefined;
  const line = lines.lineOf(first);
  const lineStart = text.lastIndexOf('\n', first) + 1;
  const lineEnd = text.indexOf('\n', first);
  return {
    code: code.join('\n'),
    handlers: handlers.join('\n'),
    external,
    line,
    excerpt: text.slice(lineStart, lineEnd === -1 ? text.length : lineEnd).trim(),
  };
}

/** Returns undefined when the SVG holds no script, event attribute or javascript: link. */
export const svgScripts = (text: string): MarkupScripts | undefined => scanMarkup(text, true);

/** The same for an HTML page, whose script is raw text: entities are not decoded. */
export const htmlScripts = (text: string): MarkupScripts | undefined => scanMarkup(text, false);

/** Browser ways to send data that are not network APIs in Node: a beacon, an image request, a navigation. */
const BROWSER_SEND = /\bsendBeacon\b|\bnew\s{0,10}Image\b|\blocation(?:\.href)?\s{0,10}=(?!=)|\.open\s{0,10}\(\s{0,10}["'`]https?:/;

export const sendsFromBrowser = (code: string): boolean => BROWSER_SEND.test(code);

/**
 * What a browser keeps for the user: cookies read (not written), local or session storage read whole (its length or
 * keys, or the object itself handed to a call), or the list of databases. Reading one setting by name does not count.
 */
const BROWSER_SECRET =
  /\bdocument\s{0,10}\.\s{0,10}cookie\b(?!\s{0,10}=(?!=))|\b(?:local|session)Storage\s{0,10}(?:\.\s{0,10}(?:length|key)\b|[),])|\bin\s{1,10}(?:window\s{0,10}\.\s{0,10})?(?:local|session)Storage\b|\bindexedDB\s{0,10}\.\s{0,10}databases\b/;
/** A literal that names another host: a quoted or template string that starts with http(s):// or //. */
const OUTSIDE_URL = /["'`]\s{0,10}(?:(?:https?|wss?):)?\/\/[a-z0-9]/i;

/** Network calls in handler code, which is matched by pattern, not parsed. */
const NET_CALL = /\b(?:fetch|XMLHttpRequest|WebSocket|EventSource)\s{0,10}\(/;

/**
 * T-E3: page script that reads what the browser keeps and sends it to another host. `network` is what the code rules
 * found in the inline script; handler code is matched by pattern.
 */
export function stealsFromBrowser(code: string, handlers: string, network: boolean): boolean {
  const all = `${code}\n${handlers}`;
  return BROWSER_SECRET.test(all) && (network || sendsFromBrowser(all) || NET_CALL.test(handlers)) && OUTSIDE_URL.test(all);
}
