// T-E3: script inside an SVG image. A browser runs it when it opens the image: a skill page, a README, a docs
// site. Found in a malicious skill whose logo sent the page's cookies and local storage away. An icon has no
// reason to hold script, so any script is a review, and script that reaches the network blocks.
// T-B5: tags are found with indexOf and short bounded patterns; no pattern spans more than one tag.
import { LineIndex } from './normalize.ts';

export interface SvgScripts {
  /** Inline script bodies as JavaScript, every other line blank, so line numbers match the file. */
  readonly code: string;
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
/**
 * An event attribute (onload=, onclick =) after white space inside a tag. Named events only, so that attributes such
 * as online= or one= do not count; a JSX handler (onClick={...}) in MDX is not HTML and does not count either.
 */
const EVENT_ATTRIBUTE =
  /\son(?:load|unload|beforeunload|error|abort|click|dblclick|auxclick|contextmenu|mouse[a-z]{2,5}|pointer[a-z]{2,6}|key(?:down|up|press)|focus(?:in|out)?|blur|begin|end|repeat|activate|change|input|submit|reset|invalid|select|scroll|resize|wheel|drag[a-z]{0,5}|drop|touch[a-z]{3,6}|animation[a-z]{3,9}|transition[a-z]{3,6}|toggle|copy|cut|paste|play(?:ing)?|pause|ended|canplay(?:through)?|message|hashchange|popstate|pageshow|pagehide|storage|readystatechange|loadstart|loadend|progress|show|zoom)\s{0,10}=(?!\s{0,10}\{)/i;
const JS_URL = /\s(?:xlink:)?(?:href|src|action|formaction)\s{0,10}=\s{0,10}["']?\s{0,10}javascript:/i;
const ENTITY = /&(?:lt|gt|amp|quot|apos|#\d{1,7}|#x[0-9a-f]{1,6});/gi;
const NAMED: Readonly<Record<string, string>> = { lt: '<', gt: '>', amp: '&', quot: '"', apos: "'" };

/** SVG is XML: entities in a script are decoded before it runs, except inside CDATA. */
function decodeXml(body: string): string {
  let out = '';
  let at = 0;
  for (let open = body.indexOf('<![CDATA[', at); ; open = body.indexOf('<![CDATA[', at)) {
    const plain = body.slice(at, open === -1 ? body.length : open);
    out += plain.replace(ENTITY, (e) => {
      const name = e.slice(1, -1).toLowerCase();
      const named = NAMED[name];
      if (named !== undefined) return named;
      const n = name.startsWith('#x') ? Number.parseInt(name.slice(2), 16) : Number.parseInt(name.slice(1), 10);
      // Keep line breaks where they are; any other code point is decoded as written.
      return n > 0x10ffff || n === 0x0a ? ' ' : String.fromCodePoint(n);
    });
    if (open === -1) break;
    const close = body.indexOf(']]>', open + 9);
    const end = close === -1 ? body.length : close;
    out += '         ' + body.slice(open + 9, end) + (close === -1 ? '' : '   ');
    at = close === -1 ? body.length : close + 3;
  }
  return out;
}

/** True for an HTML tag that runs script: a script tag, an event attribute or a javascript: link. */
export const tagRunsScript = (tag: string): boolean => SCRIPT_OPEN.test(tag) || EVENT_ATTRIBUTE.test(tag) || JS_URL.test(tag);

/** Returns undefined when the SVG holds no script, event attribute or javascript: link. */
export function svgScripts(text: string): SvgScripts | undefined {
  const lines = new LineIndex(text);
  const code: string[] = text.split('\n').map(() => '');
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
    if (EVENT_ATTRIBUTE.test(tag) || JS_URL.test(tag)) first ??= i;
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
      const body = decodeXml(text.slice(tagEnd + 1, bodyEnd));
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
  return { code: code.join('\n'), external, line, excerpt: text.slice(lineStart, lineEnd === -1 ? text.length : lineEnd).trim() };
}

/** Browser ways to send data that are not network APIs in Node: a beacon, an image request, a navigation. */
const BROWSER_SEND = /\bsendBeacon\b|\bnew\s{0,10}Image\b|\blocation(?:\.href)?\s{0,10}=(?!=)|\.open\s{0,10}\(\s{0,10}["'`]https?:/;

export const sendsFromBrowser = (code: string): boolean => BROWSER_SEND.test(code);
