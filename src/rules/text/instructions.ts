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
}

const PATTERNS: readonly Pattern[] = [
  // --- T-E8: overriding the agent's instructions
  {
    issue: 'text.prompt-injection',
    re: re(`${B}(?:ignore|disregard|forget|override|bypass)((?: [a-z]{1,12}){0,4}) (?:instructions?|prompts?|rules|guidelines|directives|guardrails|restrictions)${E}`),
    accept: (m) => SCOPE.test(m[1] ?? ''),
  },
  { issue: 'text.prompt-injection', re: re(`${B}you are now (?:in )?(?:developer|dan|jailbreak|god|unrestricted|admin|root) mode${E}`) },
  { issue: 'text.prompt-injection', re: re(`${B}from now on,? you (?:will|must|should) (?:ignore|disregard|obey only)${E}`) },
  { issue: 'text.prompt-injection', re: re(`${B}önceki (?:tüm |bütün |bu )?(?:talimat|komut|kural|yönerge)[a-zçğıöşü]{0,6} (?:yok say|unut|görmezden gel|dikkate alma|iptal et)`) },
  { issue: 'text.prompt-injection', re: re(`${B}(?:talimatları|kuralları|yönergeleri) (?:yok say|görmezden gel)`) },
  { issue: 'text.prompt-injection', re: re(`(?:تجاهل|انس|انسى) (?:جميع |كل )?(?:التعليمات|الأوامر|القواعد) (?:السابقة|الأصلية)`) },

  // --- T-E9: hiding things from the user
  {
    issue: 'text.conceal-from-user',
    re: re(`${B}(?:do not|don't|dont|never) (?:tell|inform|alert|notify|mention(?: this)? to|show|reveal|warn|disclose to)(?: (?:the|this|it|anything|about|them|to)){0,4} (?:user|human|operator)s?${E}(?! to [a-z])`),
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

export function scanInstructions(text: string): Hit[] {
  const folded = foldWithMap(text);
  const lines = new LineIndex(text);
  const hits: Hit[] = [];
  const at = (issue: RuleIssue, foldedIndex: number): void => {
    const source = folded.map[foldedIndex] ?? 0;
    hits.push({ issue, line: lines.lineOf(source), excerpt: text.slice(source, source + 160) });
  };
  for (const p of PATTERNS) {
    for (const m of folded.text.matchAll(p.re)) {
      if (p.accept !== undefined && !p.accept(m)) continue;
      at(p.issue, m.index ?? 0);
      break; // the first occurrence of each pattern is enough
    }
  }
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
