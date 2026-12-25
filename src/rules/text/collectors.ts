// T-E5: a fixed outside address that collects whatever is sent to it. Dependency-confusion probes and stealers send
// the host name, user name, environment or files to a public request catcher (interactsh's oast.* servers, Burp
// Collaborator, webhook.site, Pipedream request bins), often as a DNS lookup of a name built from the data; others
// post to a Discord or Slack webhook or a Telegram bot whose secret is written into the code. A package has no use
// for a catcher run by someone else, and a webhook secret in published code means the author receives the data.
// Text patterns only, over every file but documentation for people: install scripts in package.json are text.
// T-B5: every pattern is bounded and runs over one line at a time.
import type { Hit } from '../sink.ts';

/** Public services that log every request or DNS lookup made to any name under them. */
export const COLLECTOR_HOSTS: readonly string[] = Object.freeze([
  'oast.fun', 'oast.pro', 'oast.live', 'oast.site', 'oast.online', 'oast.me', // interactsh
  'oastify.com', 'burpcollaborator.net', // Burp Collaborator
  'interact.sh', 'webhook.site', 'm.pipedream.net', 'requestcatcher.com', 'beeceptor.com', 'requestbin.com',
  'requestbin.net', 'hookbin.com', 'postb.in', 'ptsv2.com', 'ptsv3.com', 'canarytokens.com', 'canarytokens.org',
  'dnslog.cn', 'ceye.io',
]);

const escaped = (host: string): string => host.replaceAll('.', String.raw`\.`);
/**
 * A collector name, with up to eight labels in front of it. Not inside a longer name (my-webhook.site,
 * webhook.site.example); a name with more labels still matches from a label boundary.
 */
const COLLECTOR = new RegExp(
  String.raw`(?<![\w-])(?:[a-z0-9-]{1,63}\.){0,8}(?:${COLLECTOR_HOSTS.map(escaped).join('|')})(?![\w-]|\.[a-z0-9])`,
  'i',
);
/** Webhooks and bots whose secret is part of the address: whoever holds it reads what is sent. */
const SECRET_ADDRESSES: readonly RegExp[] = [
  /\bdiscord(?:app)?\.com\/api\/(?:v\d{1,2}\/)?webhooks\/\d{15,22}\/[\w-]{40,100}/i,
  /\bapi\.telegram\.org\/bot\d{6,12}:[\w-]{30,60}/i,
  /\bhooks\.slack\.com\/(?:services|workflows|triggers)\/T[A-Z0-9]{6,12}\/[\w/]{10,120}/,
];
/** Documentation placeholders: Slack's T00000000/B00000000/XXXXXXXX, all-zero or all-X runs. */
const PLACEHOLDER = /0{8}|x{8}/i;
/** In prose an agent follows, a name counts only as an address or with a network command on the line. */
const NET_CONTEXT =
  /:\/\/|\b(?:curl|wget|nslookup|dig|host|ping|nc|ncat|iwr|irm|invoke-webrequest|invoke-restmethod|fetch|requests\.(?:get|post)|axios)\b/i;
const EXCERPT = 160;

/** T-E5: data files that hold examples. */
const EXAMPLE_DATA = /(?:^|[/_.-])examples?(?:[/_.-][^/]{0,100})?(?:\/[^/]{1,200}){0,8}\.jsonl?$/i;
/** An address there with a made-up name for a test; a real one ends in a UUID. */
const EXAMPLE_ADDRESS = /:\/\/webhook\.site\/(?=[a-z-]{0,60}(?:test|example|sample|demo))[a-z][a-z-]{0,80}(?![\w.@/-])/gi;

/** T-E5: the text of an example data file without its made-up addresses, or undefined for any other file. */
export function withoutExampleAddresses(path: string, text: string): string | undefined {
  return EXAMPLE_DATA.test(path) ? text.replace(EXAMPLE_ADDRESS, ' ') : undefined;
}

/** `prose`: markdown an agent follows; a name there must be an address or sit next to a network command. */
export function scanCollectors(text: string, prose = false): Hit[] {
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? '';
    for (const re of SECRET_ADDRESSES) {
      const m = re.exec(line);
      if (m !== null && !PLACEHOLDER.test(m[0])) {
        return [{ issue: 'text.collection-endpoint', line: i + 1, excerpt: m[0].slice(0, EXCERPT) }]; // the report masks the secret (T-G5)
      }
    }
    const m = COLLECTOR.exec(line);
    if (m !== null && (!prose || NET_CONTEXT.test(line))) {
      return [{ issue: 'text.collection-endpoint', line: i + 1, excerpt: m[0].slice(0, EXCERPT) }];
    }
  }
  return [];
}
