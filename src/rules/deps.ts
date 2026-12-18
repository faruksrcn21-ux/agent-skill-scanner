// Payload split into dependencies (T-E13), from the package's own manifests; nothing is downloaded.
// - deps.install-script: npm runs preinstall / install / postinstall, and builds binding.gyp, by itself on install.
// - deps.remote-source: a dependency from git, a URL, a local path or another package index: no registry
//   integrity check applies, and its owner can change it at any time.
// - deps.unpinned: a dependency that accepts any version (*, latest or another dist-tag, no version).
//   Ranges with a lower bound (^1.2, >=1.0) are the norm in both ecosystems and are not reported; Python
//   requirements without a version are common too and are not reported either.
// devDependencies are not checked: consumers of a published package never install them.
// T-B5: every pattern is linear: no two adjacent quantifiers can match the same characters.
import type { SafeData } from '../core/parse/index.ts';
import type { Hit, RuleIssue } from './sink.ts';

type Obj = Readonly<Record<string, SafeData>>;
const isObject = (v: SafeData | undefined): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);

const INSTALL_HOOKS = ['preinstall', 'install', 'postinstall'] as const;
const INSTALLED = ['dependencies', 'optionalDependencies', 'peerDependencies'] as const;

/** git, hosted git shorthands, URLs and local paths (npm-package-arg's non-registry spec types). */
const NPM_REMOTE = /^(?:git\+|git:|github:|gitlab:|bitbucket:|gist:|https?:|file:|link:|portal:|\.{0,2}\/|~\/|[\w.-]+\/[\w.-]+(?:#.*)?$)/i;
/** A dist-tag: a name, not a version or range ("latest", "next", "beta"). */
const DIST_TAG = /^[A-Za-z][\w.-]*$/;

/** The issue of one npm dependency spec, if any. */
export function npmSpecIssue(raw: string): RuleIssue | undefined {
  let spec = raw.trim();
  if (spec.startsWith('npm:')) {
    // An alias: npm:<name>[@<spec>]; what counts is the spec after the name (none means latest).
    const rest = spec.slice('npm:'.length);
    const at = rest.indexOf('@', 1);
    spec = at < 0 ? '' : rest.slice(at + 1).trim();
  }
  if (NPM_REMOTE.test(spec)) return 'deps.remote-source';
  const unbounded = spec.split('||').some((part) => {
    const p = part.trim();
    return p === '' || p === '*' || p === 'x' || p === 'X' || (DIST_TAG.test(p) && !/^v\d/i.test(p));
  });
  return unbounded ? 'deps.unpinned' : undefined;
}

/** Hits of a parsed package.json. Excerpts are "<name>: <value>", from the package: untrusted. */
export function packageDeps(value: SafeData | undefined): Hit[] {
  if (!isObject(value)) return [];
  const hits: Hit[] = [];
  const scripts = Object.hasOwn(value, 'scripts') ? value['scripts'] : undefined;
  if (isObject(scripts)) {
    for (const hook of INSTALL_HOOKS) {
      const command = Object.hasOwn(scripts, hook) ? scripts[hook] : undefined;
      if (typeof command === 'string') hits.push({ issue: 'deps.install-script', excerpt: `${hook}: ${command}` });
    }
  }
  for (const field of INSTALLED) {
    const deps = Object.hasOwn(value, field) ? value[field] : undefined;
    if (!isObject(deps)) continue;
    for (const [name, spec] of Object.entries(deps)) {
      if (typeof spec !== 'string') continue;
      const issue = npmSpecIssue(spec);
      if (issue !== undefined) hits.push({ issue, excerpt: `${name}: ${spec}` });
    }
  }
  return hits;
}

/** requirements.txt, requirements-dev.txt, requirements/base.txt, *.in compiled by pip-tools. */
export function isRequirementsFile(path: string): boolean {
  const segments = path.toLowerCase().split('/');
  const name = segments.at(-1) ?? '';
  const dir = segments.at(-2) ?? '';
  if (/^requirements(?:[-_.][\w.-]*)?\.(?:txt|in)$/.test(name)) return true;
  return dir === 'requirements' && /\.(?:txt|in)$/.test(name);
}

/** Options that point pip at another index or at files outside the registry. */
const PIP_SOURCE_OPTION = /^(?:-i|--index-url|--extra-index-url|-f|--find-links|--trusted-host)(?:[\s=]|$)/;
const PIP_EDITABLE = /^(?:-e|--editable)(?:[\s=]+)(\S+)/;
/** A requirement line that is itself a URL or a path, or a PEP 508 direct reference "name @ url". */
export const PIP_DIRECT = /^(?:git\+|hg\+|svn\+|bzr\+|https?:|file:|\.{0,2}\/|~\/)|^[A-Za-z0-9][\w.-]*(?:\s*\[[^\]]{0,200}\])?\s*@\s*\S/i;
/** The package itself, installed from its own directory. */
const SELF = /^\.\/?$/;

/** The logical lines of a requirements file, without comments, with the 1-based line each starts on. Empty ones are left out. */
export function requirementLines(text: string): { line: number; text: string }[] {
  const out: { line: number; text: string }[] = [];
  const lines = text.split(/\r\n|\r|\n/);
  for (let i = 0; i < lines.length; i++) {
    const start = i;
    // A trailing backslash continues the line (pip joins them before parsing). Parts are joined once: joining
    // on every step would copy the line again and again (T-B5).
    const parts: string[] = [];
    let current = lines[i] ?? '';
    while (current.endsWith('\\') && i + 1 < lines.length) {
      parts.push(current.slice(0, -1));
      current = lines[++i] ?? '';
    }
    parts.push(current);
    const line = parts.join(' ').replace(/(?:^|\s)#.*$/, '').trim();
    if (line !== '') out.push({ line: start + 1, text: line });
  }
  return out;
}

/** Hits of a requirements file, with the line where each logical line starts. */
export function requirementsDeps(text: string): Hit[] {
  const hits: Hit[] = [];
  for (const { line: start, text: line } of requirementLines(text)) {
    const editable = PIP_EDITABLE.exec(line);
    const remote =
      editable !== null ? !SELF.test(editable[1] ?? '') : PIP_SOURCE_OPTION.test(line) || / (?:-i|--index-url|--extra-index-url|-f|--find-links)[\s=]/.test(line) || PIP_DIRECT.test(line);
    if (remote) hits.push({ issue: 'deps.remote-source', line: start, excerpt: line });
  }
  return hits;
}
