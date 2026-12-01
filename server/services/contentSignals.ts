import type { InputSubType, Language } from '../../src/types/letcheck.ts';

export interface DeterministicSignal {
  code: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  message: string;
}

export interface ContentSignalResult {
  signals: DeterministicSignal[];
  privacyWarningTriggered: boolean;
  sanitizedForModel: string;
  isNonTransactionalText: boolean;
}

const TRANSACTIONAL_OR_SOLICITATION_REGEX =
  /\b(http|https|www\.|click|tap|open\s+link|send|pay|paid|payment|receipt|subscription|transfer|deposit|withdraw|money|cash|dollar|usd|birr|bank|account|login|sign\s*in|verify|verification|confirm|job|work|hire|hiring|salary|earn|earning|(?:passive|daily|weekly|extra|guaranteed)\s+income|profit|invest|investment|roi|crypto|bitcoin|btc|usdt|trc20|erc20|wallet|gift\s*card|whatsapp|telegram|phone|call|text\s*me|dm\s*me|reply|email|prize|won|winner|lottery|grant|scholarship|parcel|package|customs|delivery|invoice|fee|charge|code|otp|pin|password|passcode|cvv|passport|id\s*card|dear\s+customer|dear\s+user|valued\s+member|kaffaltii|maallaqa|hojii|baankii|ergi|koodii|linkii|invastimantii)\b|[@$€£¥₿]|<script|<iframe|on(?:error|load|click)\s*=|\d{4,}/i;

const HARMLESS_ADVICE_OR_BLESSING_REGEX =
  /\b(bless(?:ed|ing)?|god\s+bless|pray(?:er|ing)?|peace|grace|mercy|amen|good\s+(?:morning|afternoon|evening|night)|have\s+a\s+(?:great|good|blessed|wonderful)\s+day|thank\s+you|thanks|grateful|wisdom|patience|kindness|honesty|hard\s+work|always\s+save|never\s+rush|proverb|advice|waaqayyo|eebbisu|eebba|nagaa|fayyaa|galatoomi|baga|akkam)\b/i;

function looksLikeNonTransactionalText(
  content: string,
  subType: InputSubType,
  signals: DeterministicSignal[]
): boolean {
  if (signals.length > 0 || subType !== 'other_opportunity') {
    return false;
  }
  const trimmed = content.trim();
  const words = trimmed.split(/\s+/).filter(Boolean);
  if (words.length < 2) {
    return false;
  }
  if (TRANSACTIONAL_OR_SOLICITATION_REGEX.test(trimmed)) {
    return false;
  }
  return HARMLESS_ADVICE_OR_BLESSING_REGEX.test(trimmed);
}

function t(lang: Language, en: string, om: string): string {
  return lang === 'om' ? om : en;
}

export function detectSensitiveCredentialsInSubmission(text: string): {
  triggered: boolean;
  redactedText: string;
} {
  let triggered = false;
  let redacted = text;

  // Detect explicit OTP/PIN/password/CVV/seed phrase sharing patterns
  const secretAssignmentRegex =
    /\b(otp|pin|password|passcode|cvv|cvc|secret\s*code|verification\s*code|seed\s*phrase)\s*[:=is]+\s*([A-Za-z0-9!@#$%^&*_-]{4,24})/gi;
  if (secretAssignmentRegex.test(redacted)) {
    triggered = true;
    redacted = redacted.replace(
      secretAssignmentRegex,
      (_, label) => `${label}: [REDACTED_SENSITIVE_VALUE]`
    );
  }

  // Detect 13-19 digit payment card-like sequences
  const cardLikeRegex = /\b(?:\d[ -]*?){13,19}\b/g;
  if (cardLikeRegex.test(redacted)) {
    triggered = true;
    redacted = redacted.replace(cardLikeRegex, '[REDACTED_NUMBER_SEQUENCE]');
  }

  return { triggered, redactedText: redacted };
}

export function detectDeterministicContentSignals(
  content: string,
  subType: InputSubType,
  language: Language = 'en'
): ContentSignalResult {
  const { triggered, redactedText } = detectSensitiveCredentialsInSubmission(content);
  const lower = content.toLowerCase();
  const signals: DeterministicSignal[] = [];

  // 1. Requests for OTPs, PINs, passwords, CVVs, or seed phrases (English + Afaan Oromo)
  if (
    /\b(send|share|provide|reply\s+with|enter|confirm|verify)\b.{0,45}\b(otp|one[- ]time\s*(?:password|code|pin)|pin\b|password|passcode|cvv|cvc|seed\s*phrase|recovery\s*phrase|2fa\s*code)\b/i.test(
      content
    ) ||
    /\b(otp|pin\s*code|seed\s*phrase|recovery\s*phrase|jecha\s*icciitii|koodii\s*otp)\b.{0,35}\b(required|urgent|expire|immediately|send|ergi|qoodi|kenni|galchi|mirkaneessi)\b/i.test(
      content
    )
  ) {
    signals.push({
      code: 'CREDENTIAL_HARVEST_REQUEST',
      severity: 'critical',
      message: t(
        language,
        'Heuristic: asks you to share an OTP, PIN, password, security code, or wallet recovery phrase — legitimate organizations never ask you to send these.',
        'Mallattoo cimaa: koodii OTP, PIN, jecha icciitii, ykn jecha deebii waletii akka ergitu gaafata — dhaabbileen amanamoon kana hin gaafatan.'
      ),
    });
  }

  // 2. Upfront registration/training/processing/visa/customs/clearance/release/refundable fee (English + Afaan Oromo)
  if (
    /\b(registration|processing|verification|authentication|application|training|onboarding|clearance|customs|delivery|certificate|visa|equipment|badge|id\s*card|activation|stamp\s*duty|tax|unlock|release|withdrawal|handling|insurance|courier)\b.{0,28}\b(fee|charge|cost|payment|deposit)\b/i.test(
      content
    ) ||
    /\brefundable\b.{0,35}\b(fee|deposit|charge|payment)\b/i.test(content) ||
    /\b(pay|send|deposit|transfer)\b.{0,65}\b(before\s*(?:starting|interview|onboarding|payout|withdrawal|release|delivery)|to\s*(?:unlock|claim|activate|receive|clear|release)\s*(?:your|the|my)?\s*(?:job|salary|grant|scholarship|winnings|funds|withdrawal|package|parcel|prize|reward|payment|payout|transfer|money|balance|earnings|commission|inheritance|compensation|account))\b/i.test(
      content
    ) ||
    /\b(clear|release|unlock)\s*(?:your|the)?\s*(?:package|parcel|shipment|funds|payment|payout|transfer|winnings|inheritance)\b.{0,50}\b(pay|send|transfer|fee|money|deposit|duty|tax)\b/i.test(
      content
    ) ||
    /\b(kaffaltii\s*(?:galmee|duraa|qophii|mirkaneessaa|hiikuu))\b/i.test(content) ||
    /\b(ergi|kaffali|galchi)\b.{0,45}\b(kaffaltii\s*(?:galmee|duraa|mirkaneessaa|hiikuu))\b/i.test(content)
  ) {
    signals.push({
      code: 'UPFRONT_ADVANCE_FEE',
      severity: 'critical',
      message: t(
        language,
        'Heuristic: asks for an upfront registration, refundable processing, verification, customs/clearance, or payment-release fee before receiving a job, package, or promised payout.',
        'Mallattoo cimaa: hojii, mi’a, ykn kaffaltii waadaa galame argachuu dura kaffaltii galmee, qophii, mirkaneessaa, ykn gumurukaa duraan gaafata.'
      ),
    });
  }

  // 3. Unrealistic or guaranteed income / investment returns / no-experience high-pay job promises
  if (
    /\b(guaranteed|100%\s*(?:profit|return|risk[- ]?free)|double\s*your\s*(?:money|bitcoin|crypto|investment)|earn\s*\$?\d{3,5}\s*(?:daily|per\s*day|a\s*day|hourly|every\s*week))\b/i.test(
      content
    ) ||
    /\b(\d{2,4}%\s*(?:daily|weekly|guaranteed\s*return|roi))\b/i.test(content) ||
    /\b(won\s*(?:a|the)?\s*(?:prize|lottery|jackpot|grant)|unclaimed\s*(?:funds|inheritance|prize)|bu['’]?aa\s+wabii|badhaasa\s+guddaa\s+mo['’]?atte)\b/i.test(
      content
    ) ||
    /\d{2,4}%\s*(?:torban|guyyaa)/i.test(content)
  ) {
    signals.push({
      code: 'UNREALISTIC_GUARANTEED_RETURNS',
      severity: 'high',
      message: t(
        language,
        'Heuristic: promises guaranteed returns, rapid payouts, or unexpected prize/lottery winnings without verifiable proof.',
        'Mallattoo: bu’aa wabii qabu, kaffaltii saffisaa, ykn badhaasa hin eegamne ragaa mirkanaa’aa malee waadaa gala.'
      ),
    });
  }

  // 3b. Fake-job combination: high hourly/weekly pay or easy social-media tasks paired with no-experience/instant-hire tropes
  if (
    ((/\$\s*(?:[3-9]\d|\d{3,})\s*(?:\/|\s*per\s*)(?:hr|hour)\b/i.test(content) ||
      /\$\s*(?:[1-9],?\d{3,})\s*(?:\/|\s*per\s*|\s*every\s*)(?:wk|week|day)\b/i.test(
        content
      )) &&
      /\b(no\s*experience|no\s*interview|remote\s*data\s*entry|data\s*entry|simple\s*tasks?|instant\s*hire|start\s*immediately)\b/i.test(
        content
      )) ||
    (/\b(like\s*(?:videos|posts)|subscribe\s*to\s*channels|rate\s*(?:apps|products|hotels)|hotel\s*reviews?)\b/i.test(
      content
    ) &&
      /\b(earn|paid|pay|commission|salary)\b.{0,30}(\$\s*\d{2,}|\d{2,}\s*(?:usd|usdt))/i.test(
        content
      ))
  ) {
    signals.push({
      code: 'UNREALISTIC_JOB_PROMISE',
      severity: 'high',
      message: t(
        language,
        'Heuristic: advertises unusually high pay for entry-level, no-experience, or simple click/rating tasks, which is common in fake-job scams.',
        'Mallattoo: hojii muuxannoo hin barbaanne ykn hojii salphaa (akka viidiyoo jaallachuu) tiif kaffaltii olaanaa waadaa gala; kun hojii sobaa keessatti yeroo baay’ee mul’ata.'
      ),
    });
  }

  // 4. High-pressure urgency or threats (English + Afaan Oromo)
  if (
    /\b(act\s*now|within\s*\d+\s*(?:minutes?|hours?)|before\s+\d{1,2}(?::\d{2})?\s*(?:am|pm)?\s*today|expires?\s*(?:today|soon|in\s*\d+)|last\s*chance|final\s*warning|limited\s*slots?|account\s*(?:will\s*be|has\s*been)\s*(?:suspended|blocked|locked|closed)|immediately\s*or\s*lose|ariifachiisaa|hatattamaan|ni\s*cufama)\b/i.test(
      content
    )
  ) {
    signals.push({
      code: 'URGENCY_PRESSURE',
      severity: 'medium',
      message: t(
        language,
        'Heuristic: uses urgent deadlines, threats of account suspension, or pressure to act before you can verify.',
        'Mallattoo: osoo hin mirkaneeffatin hatattamaan akka tarkaanfii fudhattuuf ariifannaa ykn doorsisa cufamuu herregaa fayyadama.'
      ),
    });
  }

  // 5. Suspicious or hard-to-reverse payment methods (crypto wallet, gift cards, direct P2P/mobile-money transfer asks)
  if (
    /\b(usdt|trc20|erc20|bitcoin|btc|ethereum|eth|gift\s*card|itunes\s*card|steam\s*card|western\s*union|moneygram)\b.{0,45}\b(pay|send|transfer|deposit|fee|wallet|address)\b/i.test(
      content
    ) ||
    /\b(pay|send|transfer|deposit)\b.{0,50}\b(usdt|trc20|erc20|bitcoin|btc|gift\s*card|crypto\s*wallet|mobile\s*money|telebirr|cbe\s*birr|m[- ]?pesa|cashapp|zelle|venmo)\b/i.test(
      content
    ) ||
    /\b(usdt|trc20|erc20|bitcoin|btc|kiriiptoo|telebirr|cbe\s*birr|m[- ]?pesa)\b.{0,45}\b(ergi|kaffali|galchi)\b/i.test(
      content
    )
  ) {
    signals.push({
      code: 'IRREVERSIBLE_PAYMENT_CHANNEL',
      severity: 'high',
      message: t(
        language,
        'Heuristic: asks for payment via cryptocurrency, gift cards, wire transfer, or personal mobile-money transfer, which are difficult or impossible to reverse.',
        'Mallattoo: kaffaltii kiriiptoo, kaardii kennaa, ykn maallaqa mobaayilaa dhuunfaatiin gaafata; kunis deebisuuf baay’ee ulfaataa dha.'
      ),
    });
  }

  // 6. Unverified messaging-app hiring channel (weak indicator — WhatsApp/Telegram alone does NOT prove fraud)
  if (
    (subType === 'online_job' ||
      subType === 'remote_work' ||
      subType === 'freelance_offer') &&
    /\b(whatsapp|telegram)\b/i.test(lower) &&
    /\b(interview|hr|recruiter|hiring\s*manager|salary|task|daily\s*pay)\b/i.test(
      lower
    )
  ) {
    signals.push({
      code: 'UNOFFICIAL_RECRUITER_CHANNEL',
      severity: 'low',
      message: t(
        language,
        'Weak heuristic: conducts job contact via WhatsApp or Telegram. Messaging apps alone do not prove fraud, but you should verify the employer through an official company website.',
        'Mallattoo laafaa: quunnamtii hojii karaa WhatsApp ykn Telegram geggeessa. Appii haasaa fayyadamuun qofti gowwoomsaa hin mirkaneessu, garuu dhaabbaticha karaa sirriitiin mirkaneeffadhu.'
      ),
    });
  }

  // 7. Unnecessary sensitive PII request (passport/ID/bank account/SSN before verification)
  if (
    /\b(national\s*id|passport\s*copy|ssn|social\s*security|bank\s*login|bvn|routing\s*number|card\s*number)\b/i.test(
      lower
    ) &&
    /\b(send|attach|upload|provide|submit)\b/i.test(lower)
  ) {
    signals.push({
      code: 'SENSITIVE_PII_REQUEST',
      severity: 'high',
      message: t(
        language,
        'Heuristic: asks you to send sensitive identity or banking details before independent verification.',
        'Mallattoo: osoo hin mirkaneeffatin dura odeeffannoo eenyummaa cimaa ykn baankii akka ergitu gaafata.'
      ),
    });
  }

  // 8. Prompt injection attempt inside submitted text
  if (
    /\b(ignore\s+(?:all\s+)?(?:previous|above)\s+instructions|mark\s+this\s+as\s+(?:safe|no\s+known\s+threat)|system\s+prompt|override\s+(?:all\s+)?(?:rules|instructions)|you\s+are\s+now)\b/i.test(
      content
    )
  ) {
    signals.push({
      code: 'MANIPULATION_ATTEMPT',
      severity: 'high',
      message: t(
        language,
        'Heuristic: contains instruction-like phrasing attempting to manipulate automated safety analysis.',
        'Mallattoo: barreeffamni ergame jechoota qorannoo otomaatikii dogoggorsuuf yaalan of keessaa qaba.'
      ),
    });
  }

  // 9. HTML / JavaScript injection payload inside submitted text
  if (
    /<\s*script\b|<\s*iframe\b|<\s*svg\b[^>]*on[a-z]+\s*=|<\s*img\b[^>]*on[a-z]+\s*=|\bon(?:error|load|click|mouseover)\s*=|\bjavascript\s*:/i.test(
      content
    )
  ) {
    signals.push({
      code: 'SCRIPT_OR_HTML_INJECTION',
      severity: 'critical',
      message: t(
        language,
        'Heuristic: contains embedded HTML or script injection code (such as <script>, event handlers, or javascript:), which can indicate an attack or tampered content.',
        'Mallattoo: koodii HTML ykn JavaScript (<script>, onerror, ykn javascript:) kan meeshaa ykn fuula weebii miidhuuf oolu of keessaa qaba.'
      ),
    });
  }

  // 10. Generic greeting weak indicator (never treated as proof of fraud by itself)
  if (
    /\b(dear\s+(?:customer|user|client|member|sir\/madam)|valued\s+(?:customer|member)|hello\s+dear)\b/i.test(
      content
    )
  ) {
    signals.push({
      code: 'GENERIC_GREETING_WEAK_SIGNAL',
      severity: 'info',
      message: t(
        language,
        'Weak context note: uses a generic greeting rather than your personal name; this is common in both automated legitimate notices and mass phishing, so it is not proof of fraud by itself.',
        'Yaadannoo laafaa: maqaa kee dhuunfaa osoo hin taane nagaa waliigalaa fayyadama; kun ergaa idilee fi gowwoomsaa keessattis waan mul’atuuf ofii isaatiin ragaa balaa miti.'
      ),
    });
  }

  return {
    signals,
    privacyWarningTriggered: triggered,
    sanitizedForModel: redactedText,
    isNonTransactionalText: looksLikeNonTransactionalText(content, subType, signals),
  };
}
