// Claim vs behavior (T-E15): what the code of a package does, compared with what its manifests say.
// A file is held to every manifest in the folders above it: a capability counts as declared only if
// each of them declares it, so a nested package.json cannot declare what the skill above it does not.
// Files outside every manifest folder are held to all manifests. Without any manifest there is
// nothing to compare. Findings only add: a claim turns a block into a review, never into nothing (rule 4).
import type { RuleIssue } from '../sink.ts';
import type { CapEvidence, Capability } from './capability.ts';
import { claimedCapabilities, type ManifestClaim, manifestFolder } from './claims.ts';

export interface PathEvidence extends CapEvidence {
  readonly path: string;
  /** Seen in documentation only (T-E15): weaker than evidence from code or instructions. */
  readonly docs?: boolean;
}

export interface ClaimHit {
  readonly issue: RuleIssue;
  readonly path: string;
  readonly line?: number;
  readonly excerpt?: string;
  /** Every piece of evidence behind it is documentation: reported as a review. */
  readonly docs?: boolean;
  /** The persistence path is only named in code that changes no files and runs no commands: a review. */
  readonly mention?: boolean;
}

/** The manifests of one folder: a SKILL.md and a package.json side by side describe one thing. */
interface Folder {
  readonly manifests: ManifestClaim[];
  claims?: Set<Capability>;
}

interface Scope {
  readonly folders: readonly Folder[];
  readonly evidence: Map<Capability, PathEvidence>;
}

/** Joins folder names into a key; a NUL cannot occur in a path. */
const SEP = String.fromCharCode(0);

const dirOf = (path: string): string => {
  const i = path.lastIndexOf('/');
  return i === -1 ? '' : path.slice(0, i);
};

const inDir = (path: string, dir: string): boolean => dir === '' || path.startsWith(`${dir}/`);

function claimsOf(folder: Folder): Set<Capability> {
  folder.claims ??= claimedCapabilities(folder.manifests.map((m) => m.text).join('\n'));
  return folder.claims;
}

const strength = (e: PathEvidence): number => (e.docs === true ? 0 : e.mention === true ? 1 : 2);

function hitAt(issue: RuleIssue, e: PathEvidence, docs = e.docs === true): ClaimHit {
  const h: { -readonly [K in keyof ClaimHit]: ClaimHit[K] } = { issue, path: e.path };
  if (docs) h.docs = true;
  else if (e.mention === true) h.mention = true;
  if (e.line !== undefined) h.line = e.line;
  if (e.excerpt !== undefined) h.excerpt = e.excerpt;
  return h;
}

function judge({ folders, evidence: ev }: Scope): ClaimHit[] {
  const declared = (cap: Capability): boolean => folders.every((f) => claimsOf(f).has(cap));
  const out: ClaimHit[] = [];
  for (const f of folders) {
    const first = f.manifests[0];
    if (first !== undefined && !f.manifests.some((m) => m.described)) out.push({ issue: 'claims.no-description', path: first.path });
  }
  const net = ev.get('network');
  const exec = ev.get('exec');
  const secrets = ev.get('secrets');
  const persistence = ev.get('persistence');
  const mcpConfig = ev.get('mcp-config');
  if (net !== undefined && !declared('network')) out.push(hitAt('claims.undeclared-network', net));
  if (exec !== undefined && !declared('exec')) out.push(hitAt('claims.undeclared-exec', exec));
  if (secrets !== undefined) {
    out.push(hitAt(declared('secrets') ? 'claims.secrets-access' : 'claims.undeclared-secrets', secrets));
    // Credentials plus a network channel nobody mentioned: the shape of exfiltration.
    if (net !== undefined && !declared('network')) {
      out.push(hitAt('claims.secrets-and-undeclared-network', secrets, secrets.docs === true && net.docs === true));
    }
  }
  if (persistence !== undefined) {
    out.push(hitAt(declared('persistence') ? 'claims.persistence' : 'claims.undeclared-persistence', persistence));
  }
  if (mcpConfig !== undefined) {
    out.push(hitAt(declared('mcp-config') ? 'claims.persistence' : 'claims.undeclared-persistence', mcpConfig));
  }
  return out;
}

/** Compares the capabilities found in files with the claims of the manifests above them. */
export function compareClaims(manifests: readonly ManifestClaim[], evidence: readonly PathEvidence[]): ClaimHit[] {
  if (manifests.length === 0) return [];
  const folders = new Map<string, Folder>();
  for (const m of manifests) {
    const dir = manifestFolder(m.path);
    const folder = folders.get(dir) ?? { manifests: [] };
    folder.manifests.push(m);
    folders.set(dir, folder);
  }
  const dirs = [...folders.keys()].sort();
  const chains = new Map<string, string>(); // file folder -> key of the manifest folders above it
  const scopes = new Map<string, Scope>();
  for (const e of evidence) {
    const fileDir = dirOf(e.path);
    let key = chains.get(fileDir);
    if (key === undefined) {
      const above = dirs.filter((d) => inDir(e.path, d));
      key = (above.length > 0 ? above : dirs).join(SEP);
      chains.set(fileDir, key);
    }
    let scope = scopes.get(key);
    if (scope === undefined) {
      scope = { folders: key.split(SEP).flatMap((d) => folders.get(d) ?? []), evidence: new Map() };
      scopes.set(key, scope);
    }
    // The first evidence of each capability, but stronger evidence wins: code or instructions that act over
    // a path code only names, and both over documentation.
    const known = scope.evidence.get(e.cap);
    if (known === undefined || strength(e) > strength(known)) scope.evidence.set(e.cap, e);
  }
  return [...scopes.values()].flatMap(judge);
}
