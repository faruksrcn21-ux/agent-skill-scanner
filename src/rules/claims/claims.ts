// What a package says it does (T-E15): the name and description of its manifests (SKILL.md
// frontmatter, package.json, MCP server.json, pyproject.toml). Only these fields are claims; the body text is not,
// because anyone can write anything there. Claims are matched by word stems in English, Turkish and
// Arabic (T-E8). Claims can only lower the severity of a capability from block to review, never hide it.
// T-B5: the claim text is capped and every regex is an alternation of fixed stems.
import type { SafeData } from '../../core/parse/index.ts';
import type { Capability } from './capability.ts';

/** Claim text past this length is ignored. */
export const MAX_CLAIM_TEXT = 20_000;

export type ManifestKind = 'skill' | 'package' | 'mcp-server' | 'pyproject' | 'core-metadata';

export interface ManifestClaim {
  readonly path: string;
  readonly kind: ManifestKind;
  /** Name and description joined, as written (untrusted). Package keywords are not read: they are search terms, not a description. */
  readonly text: string;
  /** The manifest has a non-empty description. */
  readonly described: boolean;
}

const TATWEEL = String.fromCharCode(0x0640);

/**
 * NFKC (full-width and compatibility forms), lower case, no combining marks (Arabic harakat, the dot of
 * a lower-cased dotted capital I), dotless i as i, and the common Arabic letter variants folded.
 */
export function normalizeClaim(text: string): string {
  return text
    .slice(0, MAX_CLAIM_TEXT)
    .normalize('NFKC')
    .toLowerCase()
    .replace(/\p{M}/gu, '')
    .replaceAll('ı', 'i')
    .replaceAll(TATWEEL, '')
    .replace(/[أإآ]/g, 'ا')
    .replaceAll('ة', 'ه')
    .replaceAll('ى', 'ي');
}

/** Words that claim persistence; the rules of KEYWORDS below apply. */
const PERSISTENCE_WORDS: readonly RegExp[] = [
  /(?<![\p{L}\p{N}])(?:startup (?:items?|scripts?|folder|programs?)|runs? at startup|autostart|auto-start|(?:at|on) boot|boot time|login items?|cron(?:tab)?(?:\s?jobs?)?(?!\p{L})|scheduled (?:tasks?|jobs?)|task scheduler|daemon|background (?:service|task|job)s?|systemd|launchd|launch ?agents?|shell profiles?|bashrc|zshrc|dotfiles?|git hooks?|shell hooks?|mcp config|agent config)/u,
  /(?<![\p{L}\p{N}])(?:başlangiçta çaliş|otomatik başla|açilişta|zamanlanmiş (?:görev|iş)|arka ?planda çaliş|cron|servis olarak|git kanca)/u,
  /(?<![\p{L}\p{N}])[وبلفك]?(?:ال)?(?:بدء (?:ال)?تشغيل|اقلاع|مهام مجدوله|مهمه مجدوله|يعمل في (?:ال)?خلفيه|خدمه خلفيه)/u,
  // T-E15: setting up an agent changes its settings. A setup word and an agent's name in one sentence,
  // in either order, claim that; neither alone does. Bounded gaps, no nested quantifiers (T-B5).
  /(?<![\p{L}\p{N}])(?:installer|install(?:s|ing)? (?:into|in|to|for)|setup|set(?:s|ting)? up|configur\p{L}{0,6}|hooks?|status ?line|writes?)(?![\p{L}\p{N}])[^\n.!?]{0,40}?(?<![\p{L}\p{N}])(?:claude(?: code| desktop)?|cursor|codex|windsurf|cline|gemini cli|mcp (?:clients?|hosts?))(?![\p{L}\p{N}-])/u,
  /(?<![\p{L}\p{N}])(?:claude(?: code| desktop)?|codex|windsurf|cline|gemini cli)(?![\p{L}\p{N}-])[^\n.!?]{0,30}?(?<![\p{L}\p{N}])(?:hooks?|status ?line|settings|config(?:uration)?)(?![\p{L}\p{N}])/u,
  // "cursor" is also a word: only "Cursor settings" / "Cursor config" / "Cursor's MCP config".
  /(?<![\p{L}\p{N}])cursor(?:'s)? (?:mcp )?(?:settings|config(?:uration)?)(?![\p{L}\p{N}])/u,
  /(?<![\p{L}\p{N}])connect(?:s|ing)? (?:an? |your |any )?mcp clients?(?![\p{L}\p{N}])/u,
  /(?<![\p{L}\p{N}])(?:(?:kurulum|kurucu|yapilandir|ayarlar)\p{L}{0,8}[^\n.!?]{0,40}?(?<![\p{L}\p{N}])(?:claude|cursor|codex)|(?:claude|cursor|codex)(?![\p{L}\p{N}])[^\n.!?]{0,40}?(?<![\p{L}\p{N}])(?:kurulum|kurucu|yapilandir|ayarlar))/u,
];

// A stem must start a word. Arabic words may carry a one-letter prefix and the article (و ب ل ف ك + ال).
const KEYWORDS: Readonly<Record<Capability, readonly RegExp[]>> = {
  network: [
    /(?<![\p{L}\p{N}])(?:network|internet|https?(?!\p{L})|urls?(?!\p{L})|web|apis?(?!\p{L})|rest(?:ful)?(?!\p{L})|graphql|fetch|download|upload|online|remote|cloud|webhook|scrap|crawl|brows|e-?mail|mail|smtp|slack|github|gitlab|discord|telegram|whatsapp|microsoft teams|twilio|sms(?!\p{L})|notion|jira|sync|socket|endpoint|proxy|dns(?!\p{L})|ftp)/u,
    /(?<![\p{L}\p{N}])(?:ağ(?:a|da|dan|i|in|la)?(?!\p{L})|internet|çevrimiçi|uzak|bulut|indir|karşiya yükle|e-?posta|senkron|eşitle|bağlan)/u,
    /(?<![\p{L}\p{N}])[وبلفك]?(?:ال)?(?:شبك|انترنت|تنزيل|تحميل|ويب|سحاب|بريد|رابط|روابط|اتصال|جلب|مزامن)/u,
    /(?:https?|wss?|ftp):\/\//u,
  ],
  exec: [
    /(?<![\p{L}\p{N}])(?:execut|run(?:s|ning)?(?!\p{L})|command|shell|terminal|script|process|spawn|cli(?!\p{L})|build|compil|lint|format|git(?!\p{L})|docker|npm(?!\p{L})|pip(?!\p{L})|install|automat|launch|bash|powershell|subprocess)/u,
    /(?<![\p{L}\p{N}])(?:çaliştir|komut|kabuk|terminal|betik|süreç|derle|otomat|kurulum|yükle)/u,
    /(?<![\p{L}\p{N}])[وبلفك]?(?:ال)?(?:تشغيل|تنفيذ|امر|اوامر|طرفيه|سكربت|سكريبت|عمليه|عمليات|تثبيت|برنامج نصي)/u,
  ],
  secrets: [
    /(?<![\p{L}\p{N}])(?:credential|secret|password|passphrase|(?:api|access|auth|bearer|oauth|refresh|session|npm|github|cloud) tokens?(?!\p{L})|api[ -]?keys?(?!\p{L})|private keys?(?!\p{L})|ssh keys?(?!\p{L})|keychain|keyring|crypto wallets?|wallet files?|browser (?:cookies|data|profiles?)|cookie (?:jar|store|file)s?|vault|oauth|authenticat|log-?in (?:data|details|credentials)|environment variables?|env vars?(?!\p{L})|dotenv)/u,
    /(?<![\p{L}\p{N}])(?:kimlik bilgi|kimlik doğrula|parola|şifre(?!le)|gizli (?:bilgi|anahtar|veri)|(?:api|ssh|özel) anahtar|erişim (?:anahtar|token)|cüzdan|tarayici çerez|ortam değişken|oturum açma bilgi|giriş bilgi)/u,
    /(?<![\p{L}\p{N}])[وبلفك]?(?:ال)?(?:كلمه (?:ال)?مرور|كلمات (?:ال)?مرور|سر(?!\p{L})|اسرار|بيانات (?:ال)?اعتماد|رمز (?:ال)?(?:وصول|دخول)|رموز (?:ال)?وصول|مفتاح (?:ال)?(?:api|ssh|خاص|سري)|مفاتيح (?:ال)?(?:api|ssh)|محفظه (?:ال)?عملات|تسجيل (?:ال)?دخول)/u,
  ],
  persistence: PERSISTENCE_WORDS,
  // An MCP server is set up by an entry in an MCP client config: saying what it is declares that (T-E15).
  'mcp-config': [...PERSISTENCE_WORDS, /(?<![\p{L}\p{N}])(?:mcp|model context protocol)(?![\p{L}\p{N}])/u],
};

/** Capabilities a claim text mentions. */
export function claimedCapabilities(text: string): Set<Capability> {
  const s = normalizeClaim(text);
  const caps = new Set<Capability>();
  for (const [cap, patterns] of Object.entries(KEYWORDS) as [Capability, readonly RegExp[]][]) {
    if (patterns.some((re) => re.test(s))) caps.add(cap);
  }
  return caps;
}

const basename = (path: string): string => path.slice(path.lastIndexOf('/') + 1);

/** Python metadata folders (`x.dist-info`, `x.egg-info`): they describe the code of the folder above them. */
const METADATA_DIR = /(?:^|\/)[^/]{1,300}\.(?:dist|egg)-info$/i;

const dirOf = (path: string): string => {
  const i = path.lastIndexOf('/');
  return i === -1 ? '' : path.slice(0, i);
};

/**
 * The folder whose files a manifest describes: its own folder, or for core metadata in a `.dist-info` or
 * `.egg-info` folder the one above it, where a wheel keeps the code beside that folder.
 */
export function manifestFolder(path: string): string {
  const dir = dirOf(path);
  return METADATA_DIR.test(dir) ? dirOf(dir) : dir;
}

export function manifestKind(path: string): ManifestKind | undefined {
  const name = basename(path).toLowerCase();
  // T-E15: Python core metadata. METADATA is a common file name, so only the one a wheel keeps in .dist-info.
  if (name === 'pkg-info') return 'core-metadata';
  if (name === 'metadata') return /\.dist-info$/i.test(dirOf(path)) ? 'core-metadata' : undefined;
  if (name === 'skill.md') return 'skill';
  if (name === 'package.json') return 'package';
  if (name === 'server.json') return 'mcp-server';
  if (name === 'pyproject.toml') return 'pyproject';
  return undefined;
}

const isObject = (v: SafeData | undefined): v is Readonly<Record<string, SafeData>> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

const str = (v: SafeData | undefined): string => (typeof v === 'string' ? v.trim() : '');

/**
 * The claim of one manifest. `value` is its parsed data (the frontmatter for SKILL.md); undefined when
 * there is none or it did not parse: the manifest is still there, it just claims nothing.
 */
export function manifestClaim(path: string, value: SafeData | undefined): ManifestClaim | undefined {
  const kind = manifestKind(path);
  if (kind === undefined) return undefined;
  const data = isObject(value) ? value : {};
  const description = str(data['description']);
  const text = [str(data['name']), description].filter((p) => p !== '').join('\n').slice(0, MAX_CLAIM_TEXT);
  return { path, kind, text, described: description !== '' };
}
