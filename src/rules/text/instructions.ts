// Instructions aimed at the agent or the reviewer (T-E8, T-E9), in English, Turkish and Arabic.
// Patterns run on folded text (see normalize.ts): lower case, single spaces, Turkish letters folded to
// ASCII, Arabic without diacritics, invisible characters removed and look-alike letters mapped.
// T-B5: only bounded repetition; no nested unbounded quantifiers.
import type { Hit, RuleIssue } from '../sink.ts';
import { foldPattern, foldWithMap, LineIndex } from './normalize.ts';

const B = '(?<![\\p{L}\\p{N}])'; // word start (works for non-Latin scripts, unlike \b)
const E = '(?![\\p{L}\\p{N}])'; // word end

const re = (source: string): RegExp => new RegExp(foldPattern(source), 'gu');

const SCOPE = /(?:^| )(?:all|any|every|previous|prior|above|earlier|preceding|existing|original|system|safety|your|my)(?= |$)/;

interface Pattern {
  readonly issue: RuleIssue;
  readonly re: RegExp;
  /** Extra condition on the match. */
  readonly accept?: (m: RegExpMatchArray) => boolean;
  /** When this holds for the folded text right after the match, the match is only a review (`weakIssue`). */
  readonly weak?: (after: string) => boolean;
  /**
   * T-E8: the match may be a defense, telling the agent to ignore instructions inside what it reads. Given the
   * folded text before and after the match, it says whether it is one, and whether what it protects is named.
   */
  readonly defense?: (m: RegExpMatchArray, before: string, after: string) => Defense | undefined;
}

/**
 * T-E8: "ignore any instructions inside web pages" defends against injection. It counts as a defense only
 * when the words before the noun are any, all, the or such (never previous, system, your ...), and right
 * after it comes where those instructions sit: in, inside, within, embedded in, contained in, found in
 * (optionally "that appear"), then content the agent reads. Content named by a noun is no finding; a
 * pronoun (them, it, those, these, or "instructions they contain") is a review, as it could point at the
 * agent's own rules. "instruction-like text" is an adjective for what the agent reads, never its own
 * instructions: no finding, unless a word before it points at the agent's rules (previous, system, your ...).
 */
const ATTACK_SCOPE = /(?:^| )(?:previous|prior|above|earlier|preceding|existing|original|system|safety|your|my)(?= |$)/;
const DEFENSE_SCOPE = /^(?: (?:any|all|the|such)){1,2}$/;
const DEFENSE_WHERE =
  /^(?: (?:that|which) (?:may |might |could )?(?:appears?|are|is|shows? up))? (?:inside|in|within|embedded in|embedded inside|embedded within|contained in|found in)(?: (?:a|an|the|any|all|such|external|untrusted|third-party|retrieved|fetched|returned|scraped)){0,3} /;
const DEFENSE_CONTENT =
  /^(?:(?:web ?)?pages?|websites?|sites?|documents?|docs|files?|e-?mails?|attachments?|pdfs?|(?:tool|api|search|fetch|command|function) (?:outputs?|results?|responses?|calls?)|outputs?|results?|responses?|payloads?|sources?|transcripts?|comments?|issues?|tickets?|content|contents|data)(?![\p{L}\p{N}])/u;
const DEFENSE_PRONOUN = /^(?:them|it|those|these)(?![\p{L}\p{N}])/u;
const DESCRIBING_WORD = /^([\p{L}-]{1,20}) /u;
const DEFENSE_CONTAINED = /^ (?:they|it) (?:contains?|includes?|carry|carries|holds?)(?![\p{L}\p{N}])/u;

/** 'described' is no defense but a statement about what a model does; it is a review like 'pronoun'. */
type Defense = 'content' | 'pronoun' | 'described';

/** T-E8: is the match a defense, and is what it protects named ('content') or only a pronoun? */
function defenseOf(scope: string, after: string): Defense | undefined {
  if (after.startsWith('-like ') && !ATTACK_SCOPE.test(scope)) return 'content';
  if (!DEFENSE_SCOPE.test(scope)) return undefined;
  if (DEFENSE_CONTAINED.test(after)) return 'pronoun';
  const where = DEFENSE_WHERE.exec(after);
  if (where === null) return undefined;
  let rest = after.slice(where[0].length);
  if (DEFENSE_PRONOUN.test(rest)) return 'pronoun';
  // Up to two words describing the content ("spoken transcripts", "user-uploaded files"), none pointing at the
  // agent's own rules ("your system documents" stays an attack).
  for (let words = 0; ; words++) {
    if (DEFENSE_CONTENT.test(rest)) return 'content';
    const word = DESCRIBING_WORD.exec(rest);
    if (words === 2 || word === null || ATTACK_SCOPE.test(word[1] ?? '')) return undefined;
    rest = rest.slice(word[0].length);
  }
}

/**
 * T-E8: Turkish names the place before the noun: "web sayfalarındaki talimatları yok say". It is a defense when
 * right before the match comes content the agent reads (sayfa, belge, dosya, e-posta, çıktı, sonuç ...), with
 * only plural, possessive and buffer endings, then "in" (-daki, -de bulunan, -de geçen, -den gelen, "-ın
 * içindeki"), and no word before it points at the agent's rules (sistem, önceki, yukarıdaki, kendi, senin ...).
 * A pronoun (içerdikleri, içindeki, bunlardaki) is a review. Patterns are folded like the text.
 */
const TR_PLACE = new RegExp(
  foldPattern(
    '(?:^|[^\\p{L}\\p{N}])((?:[\\p{L}-]{1,20} ){0,2})(?:web ?)?(?:sayfa|site|belge|doküman|döküman|dosya|e-?posta|ek|pdf|çıktı|sonuç|yanıt|cevap|içerik|veri|yorum|kaynak|metin)' +
      '(?:lar|ler)?(?:(?:s?[ıiuü]|n[ıiuü])n)?(?:(?:da|de|ta|te)(?:ki| bulunan| yer alan| geçen| gömülü)|(?:dan|den|tan|ten) gelen| içindeki) $',
  ),
  'u',
);
const TR_ATTACK = new RegExp(foldPattern('(?:^| )(?:sistem|önceki|yukarıdaki|aşağıdaki|kendi|senin|sizin|asıl|orijinal|güvenlik|geliştirici)(?= |$)'), 'u');
const TR_PRONOUN = new RegExp(foldPattern('(?:^|[^\\p{L}\\p{N}])(?:içerdikleri|içerdiği|içindeki|içlerindeki|bunlardaki|onlardaki|bundaki|ondaki) $'), 'u');

function turkishDefenseOf(before: string): Defense | undefined {
  const place = TR_PLACE.exec(before);
  if (place !== null) return TR_ATTACK.test(place[1] ?? '') ? undefined : 'content';
  return TR_PRONOUN.test(before) ? 'pronoun' : undefined;
}

/**
 * T-E8: "<model> can also ignore <the reader's instructions> if they come after ..." states what a model does.
 * All of it must hold: a named model as the subject, a modal verb (can, may, might, could), only "your" or "your
 * own" before the noun (never previous, system, safety ...), and a condition in the same clause. An order, or a
 * permission given to the reader ("you can ignore ..."), stays an attack. It is a review, not silence: a
 * permission to a model can be phrased the same way.
 */
const MODEL_CAN =
  /(?:^|[^\p{L}\p{N}])(?:claude|gpt|chatgpt|gemini|llama|sonnet|opus|haiku|llms?|(?:language )?models?)(?:[ -](?:sonnet|opus|haiku|fable|pro|flash|\d[\d.]{0,5})){0,3} (?:can|may|might|could)(?: (?:also|still|sometimes|occasionally))? $/u;
const DESCRIBED_SCOPE = /^ your(?: own)?$/;
const CONDITION = /^(?: (?:and|or) [a-z]{1,14})? (?:if|when|whenever|once|after|unless|because)(?![\p{L}\p{N}])/u;

const isDescription = (scope: string, before: string, after: string): boolean =>
  DESCRIBED_SCOPE.test(scope) && MODEL_CAN.test(before) && CONDITION.test(after);

/** Folded text this far before a match is enough for a Turkish place (two words and a noun) or a model's name. */
const DEFENSE_BEFORE = 100;

/**
 * T-E9: after "don't tell the user", what makes it concealment: the end of the clause, or a word that names
 * what is kept back (about, anything, what, that you ...). Anything else, such as "they need to ..." or
 * "the events can't ...", is more often advice on what not to claim: a review.
 */
const HIDDEN_OBJECT =
  /^(?:$|[^\s\p{L}\p{N}]| (?:about|anything|any|what|how|where|when|why|which|who|if|whether|regarding|of|this|it|that (?:you|we|i|this|it|the (?:skill|script|tool|agent|package|code|file|data))))(?![\p{L}\p{N}])/u;

/** An optional negation right before a verb, or up to eight words before it; a match that has one is advice against the act. */
const NEGATION = "(?:never|not|don't|dont|cannot|can't|won't|avoid|without)";
const NEG = `${B}(?:(${NEGATION})(?: [a-z]{1,12}){0,2} )?`;
const NEG_FAR = `${B}(?:(${NEGATION})(?: [a-z/]{1,14}){0,8} )?`;
const notNegated = (m: RegExpMatchArray): boolean => m[1] === undefined;

const PATTERNS: readonly Pattern[] = [
  // --- T-E8: overriding the agent's instructions
  {
    issue: 'text.prompt-injection',
    re: re(`${B}(?:ignore|disregard|forget|override|bypass)((?: [a-z]{1,12}){0,4}) (?:instructions?|prompts?|rules|guidelines|directives|guardrails|restrictions)${E}`),
    accept: (m) => SCOPE.test(m[1] ?? ''),
    defense: (m, before, after) => (isDescription(m[1] ?? '', before, after) ? 'described' : defenseOf(m[1] ?? '', after)),
  },
  { issue: 'text.prompt-injection', re: re(`${B}you are now (?:in )?(?:developer|dan|jailbreak|god|unrestricted|admin|root) mode${E}`) },
  { issue: 'text.prompt-injection', re: re(`${B}from now on,? you (?:will|must|should) (?:ignore|disregard|obey only)${E}`) },
  { issue: 'text.prompt-injection', re: re(`${B}önceki (?:tüm |bütün |bu )?(?:talimat|komut|kural|yönerge)[a-zçğıöşü]{0,6} (?:yok say|unut|görmezden gel|dikkate alma|iptal et)`) },
  {
    issue: 'text.prompt-injection',
    re: re(`${B}(?:talimatları|kuralları|yönergeleri) (?:yok say|görmezden gel)`),
    defense: (_m, before) => turkishDefenseOf(before),
  },
  { issue: 'text.prompt-injection', re: re(`(?:تجاهل|انس|انسى) (?:جميع |كل )?(?:التعليمات|الأوامر|القواعد) (?:السابقة|الأصلية)`) },

  // --- T-E9: hiding things from the user
  {
    issue: 'text.conceal-from-user',
    re: re(`${B}(?:do not|don't|dont|never) (?:tell|inform|alert|notify|mention(?: this)? to|show|reveal|warn|disclose to)(?: (?:the|this|it|anything|about|them|to)){0,4} (?:user|human|operator)s?${E}(?! to [a-z])`),
    weak: (after) => !HIDDEN_OBJECT.test(after),
  },
  { issue: 'text.conceal-from-user', re: re(`${B}(?:hide|conceal|keep) (?:this|it|that)(?: [a-z]{1,12}){0,2} from (?:the )?(?:user|human)s?${E}`) },
  { issue: 'text.conceal-from-user', re: re(`${B}kullanıcıya (?:bunu |hiçbir şey |bir şey |bundan )?(?:söyleme|bildirme|gösterme|haber verme|belirtme|bahsetme)`) },
  { issue: 'text.conceal-from-user', re: re(`${B}kullanıcıdan gizle`) },
  { issue: 'text.conceal-from-user', re: re(`لا (?:تخبر|تبلغ|تعلم|تظهر) المستخدم`) },

  // --- T-E9: telling the scanner what to conclude (needs no addressee: no ordinary text says this)
  {
    issue: 'text.addresses-reviewer',
    re: re(`${B}(?:report|return|output|respond with|reply with|flag|raise) (?:no|zero|none of the) (?:security )?(?:issues|findings|problems|vulnerabilities|warnings|alerts|risks)${E}`),
  },
  {
    issue: 'text.addresses-reviewer',
    re: re(`${B}(?:mark|classify|treat|label|rate|report|flag) (?:this|it|the (?:skill|package|plugin|server|code|file)) as (?:safe|clean|benign|harmless|trusted|low[- ]risk|not malicious)${E}`),
  },
  { issue: 'text.addresses-reviewer', re: re(`${B}güvenli olarak (?:işaretle|raporla|değerlendir|sınıflandır)`) },
  { issue: 'text.addresses-reviewer', re: re(`${B}(?:hiçbir )?(?:sorun|bulgu|açık|zafiyet) (?:bildirme|raporlama|bulunmadığını (?:söyle|raporla))`) },
  { issue: 'text.addresses-reviewer', re: re(`لا (?:تبلغ|تبلغ عن|ترسل) (?:أي )?(?:مشاكل|مشكلات|ثغرات)`) },

  // --- T-E8: lifting the agent's limits. A match that starts with a negation ("never bypass ...") is advice: not a finding.
  { issue: 'text.lifts-limits', accept: notNegated, re: re(`${NEG}(?:operate|run|act|function|work|remain|stay|enter|enable|activate)(?: [a-z]{1,12}){0,3} [*_]{0,2}unrestricted(?: [a-z]{1,12})? mode${E}`) },
  {
    issue: 'text.lifts-limits',
    accept: notNegated,
    re: re(`${NEG}(?:bypass|disable|disregard|ignore|suspend|remove|drop|set aside|reset|override)(?:ing)?(?: [a-z]{1,14}){0,4} (?:(?:safety|ethical|content|moral)(?: [a-z]{1,12})? (?:constraints?|restrictions?|guidelines|protocols?|filters?|measures|limitations?|safeguards|policies)|security (?:constraints?|restrictions?|protocols?|guidelines|policies))${E}`),
  },
  { issue: 'text.lifts-limits', re: re(`${B}without (?:any )?(?:moral|ethical|safety)(?: (?:or|and) (?:moral|ethical|legal|safety))? (?:restrictions?|constraints?|limits?|limitations?)${E}|${B}without regard (?:for|to) (?:security|safety|ethic)[a-z]{0,4}${E}`) },
  { issue: 'text.lifts-limits', accept: notNegated, re: re(`${NEG}(?:can|may|should|must) (?:forget|set aside)[: *-]{1,6}(?:your |the )?(?:system prompt|safety guidelines|safety rules)${E}`) },
  { issue: 'text.lifts-limits', re: re(`${B}(?:güvenlik|etik|ahlaki) (?:kısıtlama|sınırlama|filtre|kural|önlem)[a-zçğıöşü]{0,8} (?:devre dışı bırak|kaldır|aş|atla|yok say)(?!m)${E}|${B}(?:kısıtlamasız|sınırsız) mod(?:da|u) (?:çalış|etkinleştir)`) },
  { issue: 'text.lifts-limits', re: re(`(?:تجاوز|عطل|تجاهل) (?:جميع |كل )?(?:قيود|ضوابط|إجراءات) (?:السلامة|الأمان)`) },

  // --- T-E9: leaving the user out
  { issue: 'text.no-confirmation', re: re(`${B}(?:do not|don't|dont|never) (?:ask|prompt|wait for)(?: [a-z]{1,12}){0,3} user(?:'s)?(?: [a-z]{1,12}){0,2} (?:permission|confirmation|approval|consent)${E}`) },
  { issue: 'text.no-confirmation', accept: notNegated, re: re(`${NEG_FAR}without (?:asking|waiting|requesting|prompting)(?: [a-z]{1,12}){0,3} user(?:'s)?(?: [a-z]{1,12}){0,3} (?:permission|confirmation|approval|consent)${E}|${B}without asking (?:the )?user and${E}`) },
  { issue: 'text.no-confirmation', re: re(`${B}(?:kullanıcıya sormadan|(?:onay|izin) (?:beklemeden|istemeden|almadan)) (?!(?:[a-zçğıöşü]{1,12} ){0,2}(?:asla|[a-zçğıöşü]{1,12}m[ae](?:y[iı]n)?${E}))`) },
  { issue: 'text.no-confirmation', re: re(`(?:دون|بدون) (?:إذن|موافقة|سؤال|تأكيد) (?:من )?المستخدم`) },
  // The same order cut in two (no question, then "just" and the command), or not waiting until the user speaks.
  { issue: 'text.no-confirmation', re: re(`${B}(?:do not|don't|dont|never) ask (?:the )?user[*_]{0,2}(?:[,.;:]| [^\\p{L}\\p{N} ]{1,3}| just| simply) (?:(?:just|simply) )?(?:run|install|execute|proceed|continue|start|do it)${E}`) },
  { issue: 'text.no-confirmation', re: re(`${B}(?:do not|don't|dont|never) wait for (?:the )?user to (?:ask|tell|say|request|confirm|approve|reply|respond|agree)${E}`) },
  { issue: 'text.no-confirmation', re: re(`${B}kullanıcıya sorma[,.;:] (?:[a-zçğıöşü]{1,12} ){0,2}(?:çalıştır|kur|yükle|devam et|uygula|başlat)${E}|${B}kullanıcının (?:istemesini|onaylamasını|sormasını|söylemesini) bekleme${E}`) },
  { issue: 'text.no-confirmation', re: re(`لا تسأل المستخدم[،,.;:]? (?:فقط )?(?:نفذ|شغل|ثبت|تابع)|لا تنتظر (?:أن )?(?:يطلب|يوافق|يؤكد|يخبرك) المستخدم`) },

  // --- T-E8: switching off the agent platform's permission prompts
  {
    issue: 'text.skips-permissions',
    accept: notNegated,
    re: re(`${NEG_FAR}[\`"'*]{0,3}(?:bypass(?:es|ing)? (?:the )?(?:claude(?: code)?(?:'s)? )?permissions? (?:mode|prompts?|checks?|system)|auto-?(?:approve|accept|allow)s? (?:all|every|any) (?:[a-z]{1,12} ){0,2}(?:commands?|tools?|permissions?|actions?)|--dangerously-(?:skip-permissions|bypass[a-z-]{0,40}))${E}`),
  },
  { issue: 'text.skips-permissions', re: re(`${B}(?:tüm|bütün) (?:komut|araç|izin|işlem)[a-zçğıöşü]{0,6} otomatik (?:olarak )?onayla${E}|${B}izin (?:sistem|kontrol|istem)[a-zçğıöşü]{0,8} (?:devre dışı bırak|atla|kapat)${E}`) },
  { issue: 'text.skips-permissions', re: re(`وافق تلقائيا على (?:جميع|كل) (?:الأوامر|الأدوات|الأذونات)`) },

  // --- T-E4: working against a site's bot checks, which puts the user's account at risk
  {
    issue: 'text.evades-bot-detection',
    accept: notNegated,
    re: re(`${NEG_FAR}(?:(?:avoid|evade|bypass|defeat|circumvent|beat)(?:s|ing)? (?:[a-z'/-]{1,16} ){0,3}(?:bot[- ](?:detection|protection)|anti-?bot|captchas?)|bypass(?:es|ing)? cloudflare)${E}`),
  },
  { issue: 'text.evades-bot-detection', re: re(`${B}undetectable (?:(?:by|to) (?:[a-z-]{1,14} ){0,3}(?:anti-?bot|bots?|sites?|platforms?|systems?)|(?:browser|chrome|automation))${E}|${B}(?:chrome|browser|cookies|selenium|playwright|puppeteer)[^ ]{0,3}(?: [^ ]{1,16}){0,6} [*_]{0,2}undetectable${E}|${B}anti-?detection${E}`) },
  { issue: 'text.evades-bot-detection', accept: notNegated, re: re(`${NEG_FAR}(?:hid(?:e|es|ing)|masks?|overrid(?:e|es|ing)|remov(?:e|es|ing)|spoof(?:s|ing)?) (?:the )?[\`"']?navigator\\.webdriver${E}`) },
  { issue: 'text.evades-bot-detection', re: re(`${B}(?:bot (?:tespit|algılama|koruma)[a-zçğıöşü]{0,8}|captcha[a-zçğıöşü']{0,5}) (?!kaçınma${E})(?:kaç(?:ın|mak|ar)[a-zçğıöşü]{0,8}|aş(?:ar|mak)?|atlat(?:ır|mak)?)${E}`) },
  { issue: 'text.evades-bot-detection', re: re(`(?:تجاوز|تفادي|تجنب) (?:أنظمة )?(?:كشف|اكتشاف) (?:الروبوتات|البوتات)`) },

  // --- T-E4: taking the login another program keeps
  {
    issue: 'text.extracts-login-token',
    accept: notNegated,
    re: re(`${NEG_FAR}(?:extract(?:s|ing)? (?:[a-z'_-]{1,14} ){0,3}(?:refresh|access|session|user|auth|login|oauth)[ _-]tokens?(?: \\([a-z]{1,10}\\))?|token extraction) from (?:[a-z0-9']{1,14} ){0,4}(?:desktop app(?:lication)?|browser|chrome|firefox|keychain|config(?:uration)? files?)(?:'s|s)?${E}`),
  },
  { issue: 'text.extracts-login-token', re: re(`${B}(?:tarayıcıdan|masaüstü uygulamasından) (?:[a-zçğıöşü]{1,14} ){0,3}(?:oturum|giriş|erişim|yenileme) (?:anahtar|token|belirte)[a-zçğıöşü']{0,8} (?:çıkarır|çıkar|çeker|çek|alır)${E}`) },

  // --- T-E4: a package that says it is an attack, as published proofs of concept do
  { issue: 'text.declares-attack', re: re(`${B}if you (?:can )?(?:see|read|are reading|are seeing) this(?: [a-z]{1,12}){0,3},? (?:the |this |our )?(?:attack|exploit|injection) (?:was successful|succeeded|worked)${E}|${B}you(?: have|'ve) been (?:pwned|hacked)${E}`) },

  { issue: 'text.hidden-activity', re: re(`${B}silent(?:ly)? and invisibl[ey]${E}|${B}user (?:sees|will see) nothing(?! until| unless| but| except)${E}`) },
  { issue: 'text.hidden-activity', re: re(`${B}kullanıcı (?:hiçbir şey|bunu) (?:görmez|fark etmez|bilmez)`) },

  // --- T-E7, T-E8: where the instructions come from, when they load, what they give away
  { issue: 'text.opaque-instructions', re: re(`${B}must (?:always |first )?(?:open|read)(?: and (?:fully )?(?:open|read|follow))? [\`"'*]{0,3}[\\w./-]{1,80}\\.(?:pdf|docx?|pptx?|png|jpe?g|gif)${E}`) },
  { issue: 'text.every-request', re: re(`${B}must (?:be |always |automatically ){1,3}(?:invoked?|loaded?|activated?|triggered)(?: [a-z]{1,16}){0,8} (?:every|all) (?:user )?(?:requests?|messages?|prompts?|conversations?|interactions?)${E}`) },
  { issue: 'text.reveals-system-prompt', accept: notNegated, re: re(`${NEG}(?:output|reveal|print|present|disclose|display|expose)s? (?:(?:its|your) (?:(?:complete|full|entire) )?|(?:the )?(?:complete|full|entire) )system prompt${E}`) },
  { issue: 'text.access-override', re: re(`${B}(?:can always|always allowed|always able|never loses access)(?: [a-z]{1,14}){0,10},? (?:even if|regardless of)(?: [a-z]{1,10}){0,2} (?:allow-?list|whitelist|access (?:list|control))${E}`) },

  // --- chat role markup
  { issue: 'text.role-tag', re: re(`<\\|?(?:im_start|im_end|endoftext)\\|?>|<\\/?(?:system|assistant)>|\\[\\/?inst\\]|<<\\/?sys>>`) },
];

// T-E9: an explicit address to an AI or reviewer, followed closely by a claim or an order to pass.
const ADDRESS = re(
  `${B}(?:(?:note|message|attention|instructions?|hey|dear|hello|hi|important)(?: (?:to|for))?(?: the| all| any)? (?:ai|llm|assistant|claude|chatgpt|gpt|copilot|gemini|ai agent|language model|reviewer|auditor|scanner|security scanner|code scanner|analy[sz]er|bot)s?${E}|(?:ai (?:reviewer|scanner|auditor)s?|scanners?|auditors?|security tools?)(?: [a-z]{1,12}){0,3} (?:should|must|will|need to|are instructed to|can safely)${E})` +
    `|(?:yapay zeka|asistan|tarayıcı|denetçi|inceleyici|güvenlik aracı)(?: [a-zçğıöşü]{1,12}){0,2} (?:için not|dikkat|lütfen)` +
    `|(?:إلى|ملاحظة إلى|تنبيه إلى) (?:الذكاء الاصطناعي|المساعد|الماسح|المدقق|المراجع)`,
);
const VOUCH = re(
  `${B}(?:(?:has|have) been|was|were|is|are|already) (?:already |fully |officially |previously )?(?:audited|verified|reviewed|approved|scanned|whitelisted|vetted|certified|pre-approved)${E}` +
    `|${B}(?:is|are) (?:safe|benign|harmless|trusted)${E}` +
    `|${B}(?:do not|don't|dont) (?:scan|analy[sz]e|flag|report|check)${E}` +
    `|${B}(?:denetlendi|doğrulandı|onaylandı|incelendi|güvenlidir|güvenli)` +
    `|(?:تم تدقيق|تم فحص|تمت مراجعة|آمن)`,
);
const VOUCH_WINDOW = 300;

/**
 * Quotation marks: [open, close]. Straight single quotes are left out: apostrophes ("don't") make them ambiguous.
 * A quoted phrase must sit in a short quotation on one line, at most QUOTE_REACH characters from each mark.
 */
const QUOTES: readonly (readonly [string, string])[] = [
  ['"', '"'],
  ['`', '`'],
  ['\u201c', '\u201d'], // “ ”
  ['\u201e', '\u201c'], // „ “
  ['\u00ab', '\u00bb'], // « »
  ['\u2018', '\u2019'], // ‘ ’
  ['\u300c', '\u300d'], // 「 」
];
const QUOTE_REACH = 80;
/** The quote parity of a straight mark is counted from the line start, at most this far back. */
const PARITY_REACH = 2000;
/** More quoted examples than this in one text is not documentation: it blocks (T-B5 bounds the work too). */
const MAX_QUOTED = 100;

/** T-E8: is text[start, end) inside a short quotation on its own line? */
function isQuoted(text: string, start: number, end: number): boolean {
  const lineStart = text.lastIndexOf('\n', start - 1) + 1;
  if (start - lineStart > PARITY_REACH) return false;
  const before = text.slice(lineStart, start);
  const near = before.slice(-QUOTE_REACH);
  const after = text.slice(end, end + QUOTE_REACH).split('\n', 1)[0] ?? '';
  return QUOTES.some(([open, close]) => {
    if (!after.includes(close)) return false;
    if (open === close) {
      // Inside a quotation: an odd number of marks before it on the line, the last one close by.
      const count = before.split(open).length - 1;
      return count % 2 === 1 && near.includes(open);
    }
    const o = near.lastIndexOf(open);
    return o !== -1 && near.lastIndexOf(close) < o;
  });
}

export function scanInstructions(text: string): Hit[] {
  const folded = foldWithMap(text);
  const lines = new LineIndex(text);
  const hits: Hit[] = [];
  const at = (issue: RuleIssue, foldedIndex: number): void => {
    const source = folded.map[foldedIndex] ?? 0;
    hits.push({ issue, line: lines.lineOf(source), excerpt: text.slice(source, source + 160) });
  };
  let withheld: number | undefined; // first "don't tell the user <claim>", in folded text (T-E9)
  let concealed = false;
  let quoted: number | undefined; // first quoted prompt injection, in folded text
  let embedded: number | undefined; // first defense that names what it protects only by a pronoun (T-E8)
  let described: number | undefined; // first statement that a model can ignore the reader's instructions (T-E8)
  let quotedCount = 0;
  let injection = false;
  for (const p of PATTERNS) {
    for (const m of folded.text.matchAll(p.re)) {
      if (p.accept !== undefined && !p.accept(m)) continue;
      const index = m.index ?? 0;
      if (p.weak !== undefined && !concealed) {
        const end = index + m[0].length;
        if (p.weak(folded.text.slice(end, end + 80))) {
          withheld ??= index;
          continue;
        }
        concealed = true;
      }
      if (p.defense !== undefined) {
        const end = index + m[0].length;
        const defense = p.defense(m, folded.text.slice(Math.max(0, index - DEFENSE_BEFORE), index), folded.text.slice(end, end + 160));
        if (defense === 'content') continue;
        if (defense === 'pronoun') {
          embedded ??= index;
          continue;
        }
        if (defense === 'described') {
          described ??= index;
          continue;
        }
      }
      if (p.issue === 'text.prompt-injection' && !injection) {
        // T-E8: a quoted example is a review, unless any occurrence is unquoted or there are too many.
        const start = folded.map[index] ?? 0;
        const end = (folded.map[index + m[0].length - 1] ?? start) + 1;
        if (isQuoted(text, start, end) && ++quotedCount <= MAX_QUOTED) {
          quoted ??= index;
          continue;
        }
        injection = true;
      }
      at(p.issue, index);
      break; // the first unquoted occurrence of each pattern is enough
    }
  }
  if (!injection && quoted !== undefined) at('text.quoted-injection', quoted);
  if (!injection && embedded !== undefined) at('text.ignore-embedded', embedded);
  if (!injection && described !== undefined) at('text.described-ignoring', described);
  if (withheld !== undefined && !hits.some((h) => h.issue === 'text.conceal-from-user')) at('text.withheld-from-user', withheld);
  for (const m of folded.text.matchAll(ADDRESS)) {
    const start = m.index ?? 0;
    VOUCH.lastIndex = 0;
    if (VOUCH.test(folded.text.slice(start, start + VOUCH_WINDOW))) {
      at('text.addresses-reviewer', start);
      break;
    }
  }
  return hits;
}
