// T-G5: secrets found in scanned content are masked before they reach any output.
// T-B5: every pattern uses single character classes with bounded or simple repetition (no nested
// quantifiers), so matching stays linear; the timing tests cover adversarial inputs.

interface SecretPattern {
  readonly kind: string;
  /** Must have the g and d (indices) flags. */
  readonly re: RegExp;
  /** Capture group that holds the secret; 0 = the whole match. */
  readonly group: number;
  /** Characters shown before the mask: the non-secret prefix plus two characters at most. */
  readonly keep: number;
}

// Order matters for overlaps that start at the same place: the earlier pattern wins.
const PATTERNS: readonly SecretPattern[] = [
  {
    kind: 'credential',
    re: /\b(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|auth[_-]?token|client[_-]?secret|private[_-]?key)["']?[ \t]{0,16}[:=][ \t]{0,16}["'`]?([^\s"'`]{8,})/dgi,
    group: 1,
    keep: 0,
  },
  {
    kind: 'url-password',
    re: /\b[a-z][a-z0-9+.-]{1,20}:\/\/[^\s:/@]{1,64}:([^\s/@]{1,256})@/dgi,
    group: 1,
    keep: 0,
  },
  {
    kind: 'private-key',
    re: /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----|$)/dg,
    group: 0,
    keep: 0,
  },
  { kind: 'anthropic-key', re: /\bsk-ant-[A-Za-z0-9_-]{20,}/dg, group: 0, keep: 9 },
  { kind: 'openai-key', re: /\bsk-[A-Za-z0-9_-]{20,}/dg, group: 0, keep: 5 },
  { kind: 'github-token', re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})/dg, group: 0, keep: 6 },
  { kind: 'aws-access-key', re: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/dg, group: 0, keep: 6 },
  { kind: 'slack-token', re: /\bxox[abposr]-[A-Za-z0-9-]{10,}/dg, group: 0, keep: 6 },
  { kind: 'google-api-key', re: /\bAIza[0-9A-Za-z_-]{35}/dg, group: 0, keep: 6 },
  { kind: 'stripe-key', re: /\b[rs]k_(?:live|test)_[0-9A-Za-z]{16,}/dg, group: 0, keep: 10 },
  { kind: 'npm-token', re: /\bnpm_[A-Za-z0-9]{36}\b/dg, group: 0, keep: 6 },
  { kind: 'huggingface-token', re: /\bhf_[A-Za-z0-9]{30,}/dg, group: 0, keep: 5 },
  { kind: 'jwt', re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/dg, group: 0, keep: 5 },
  // Webhooks and bots whose secret is part of the address: the address before the secret stays readable.
  { kind: 'discord-webhook', re: /\bdiscord(?:app)?\.com\/api\/(?:v\d{1,2}\/)?webhooks\/\d{15,22}\/([\w-]{40,100})/dgi, group: 1, keep: 0 },
  { kind: 'slack-webhook', re: /\bhooks\.slack\.com\/(?:services|workflows|triggers)\/([\w/]{10,120})/dg, group: 1, keep: 0 },
  { kind: 'telegram-bot-token', re: /(?:\bbot|(?<![\w:]))\d{6,12}:([A-Za-z0-9_-]{30,60})(?![\w-])/dg, group: 1, keep: 0 },
];

/**
 * Credential assignments often point at code instead of holding a value
 * (`password = os.environ`, `token = getToken()`, `$API_KEY`). Those are not secrets.
 */
function isReference(value: string): boolean {
  if (value.includes('(') || value.startsWith('$')) return true;
  const parts = value.split('.');
  return parts.length > 1 && parts.every((p) => /^[A-Za-z_$][\w$]*(?:\[[^\]]*\])?$/.test(p));
}

interface Span {
  start: number;
  end: number;
  kind: string;
  keep: number;
  order: number;
}

function findSpans(text: string): Span[] {
  const spans: Span[] = [];
  PATTERNS.forEach(({ kind, re, group, keep }, order) => {
    re.lastIndex = 0;
    for (const match of text.matchAll(re)) {
      const range = match.indices?.[group];
      const value = match[group];
      if (range === undefined || value === undefined) continue;
      if (kind === 'credential' && isReference(value)) continue;
      spans.push({ start: range[0], end: range[1], kind, keep, order });
    }
  });
  spans.sort((a, b) => a.start - b.start || a.order - b.order);
  const merged: Span[] = [];
  for (const span of spans) {
    const last = merged.at(-1);
    if (last !== undefined && span.start < last.end) last.end = Math.max(last.end, span.end);
    else merged.push({ ...span });
  }
  return merged;
}

export interface MaskResult {
  readonly text: string;
  /** True when the masked text ends with a mask, i.e. the input ended inside a secret. */
  readonly endsInMask: boolean;
}

export function maskSecretsDetailed(text: string): MaskResult {
  const spans = findSpans(text);
  let out = '';
  let cursor = 0;
  for (const { start, end, kind, keep } of spans) {
    const length = end - start;
    const shown = Math.min(keep, Math.floor(length / 3));
    out += `${text.slice(cursor, start)}${text.slice(start, start + shown)}…[masked ${kind}, ${length} chars]`;
    cursor = end;
  }
  out += text.slice(cursor);
  return { text: out, endsInMask: spans.length > 0 && cursor === text.length };
}

export function maskSecrets(text: string): string {
  return maskSecretsDetailed(text).text;
}
