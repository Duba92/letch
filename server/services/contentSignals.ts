import type { InputSubType, Language } from '../../src/types/letcheck.ts';

export interface DeterministicSignal {
  code: string;
  severity: 'critical' | 'high' | 'medium';
  message: string;
}

export interface ContentSignalResult {
  signals: DeterministicSignal[];
  privacyWarningTriggered: boolean;
  sanitizedForModel: string;
  isNonTransactionalText: boolean;
}

const TRANSACTIONAL_OR_SOLICITATION_REGEX =
  /\b(http|https|www\.|click|tap|open\s+link|send|pay|paid|transfer|deposit|withdraw|money|cash|dollar|usd|birr|bank|account|login|sign\s*in|verify|verification|confirm|job|work|hire|hiring|salary|earn|earning|(?:passive|daily|weekly|extra|guaranteed)\s+income|profit|invest|investment|roi|crypto|bitcoin|btc|usdt|trc20|erc20|wallet|gift\s*card|whatsapp|telegram|phone|call|text\s*me|dm\s*me|reply|email|prize|won|winner|lottery|grant|scholarship|parcel|package|customs|delivery|invoice|fee|charge|code|otp|pin|password|passcode|cvv|passport|id\s*card|kaffaltii|maallaqa|hojii|baankii|ergi|koodii|linkii|invastimantii)\b|[@$€£¥₿]|\d{4,}/i;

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
  return !TRANSACTIONAL_OR_SOLICITATION_REGEX.test(trimmed);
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
        'Requests an OTP, PIN, password, security code, or wallet recovery phrase — legitimate organizations never ask you to share these.',
        'Koodii OTP, PIN, jecha icciitii, ykn jecha deebii waletii gaafata — dhaabbileen amanamoon kana hin gaafatan.'
      ),
    });
  }

  // 2. Upfront registration/training/processing/visa/customs/clearance fee for jobs, parcels, or payouts (English + Afaan Oromo)
  if (
    /\b(registration|processing|application|training|onboarding|clearance|customs|delivery|certificate|visa|equipment|badge|id\s*card|activation|refundable\s*deposit)\s*(?:fee|charge|cost|payment|deposit)\b/i.test(
      content
    ) ||
    /\b(pay|send|deposit|transfer)\b.{0,55}\b(before\s*(?:starting|interview|onboarding|payout|withdrawal|release|delivery)|to\s*(?:unlock|claim|activate|receive|clear|release)\s*(?:your|the|my)?\s*(?:job|salary|grant|scholarship|winnings|funds|withdrawal|package|parcel|prize|reward))\b/i.test(
      content
    ) ||
    /\b(clear|release)\s*(?:your|the)?\s*(?:package|parcel|shipment|funds)\b.{0,45}\b(pay|send|transfer|fee|money|deposit)\b/i.test(
      content
    ) ||
    /\b(kaffaltii\s*(?:galmee|duraa|qophii|mirkaneessaa))\b/i.test(content)
  ) {
    signals.push({
      code: 'UPFRONT_ADVANCE_FEE',
      severity: 'critical',
      message: t(
        language,
        'Asks for an upfront registration, customs/clearance, activation, or deposit fee before receiving a job, package, or payout (classic advance-fee fraud indicator).',
        'Hojii, mi’a, ykn kaffaltii argachuu dura kaffaltii galmee, gumurukaa, ykn qophii duraan gaafata (mallattoo gowwoomsaa kaffaltii duraati).'
      ),
    });
  }

  // 3. Unrealistic or guaranteed income / investment returns / task deposit scams
  if (
    /\b(guaranteed|100%\s*(?:profit|return|risk[- ]?free)|double\s*your\s*(?:money|bitcoin|crypto|investment)|earn\s*\$?\d{3,5}\s*(?:daily|per\s*day|a\s*day|hourly|every\s*week))\b/i.test(
      content
    ) ||
    /\b(\d{2,4}%\s*(?:daily|weekly|guaranteed\s*return|roi))\b/i.test(content) ||
    /\b(won\s*(?:a|the)?\s*(?:prize|lottery|jackpot|grant)|unclaimed\s*(?:funds|inheritance|prize))\b/i.test(
      content
    )
  ) {
    signals.push({
      code: 'UNREALISTIC_GUARANTEED_RETURNS',
      severity: 'high',
      message: t(
        language,
        'Makes guaranteed high-return, unexpected prize/lottery, or unusually rapid income claims without verifiable proof.',
        'Bu’aa guddaa wabii qabu, badhaasa hin eegamne, ykn galii saffisaa dhugaa hin fakkaanne ragaa malee waadaa gala.'
      ),
    });
  }

  // 4. High-pressure urgency or threats (English + Afaan Oromo)
  if (
    /\b(act\s*now|within\s*\d+\s*(?:minutes?|hours?)|expires?\s*(?:today|soon|in\s*\d+)|last\s*chance|final\s*warning|account\s*(?:will\s*be|has\s*been)\s*(?:suspended|blocked|locked|closed)|immediately\s*or\s*lose|ariifachiisaa|hatattamaan|ni\s*cufama)\b/i.test(
      content
    )
  ) {
    signals.push({
      code: 'URGENCY_PRESSURE',
      severity: 'medium',
      message: t(
        language,
        'Uses urgent deadlines, threats of account suspension, or pressure to act immediately before verifying.',
        'Osoo hin mirkaneeffatin hatattamaan akka tarkaanfii fudhattuuf ariifannaa ykn doorsisa cufamuu herregaa fayyadama.'
      ),
    });
  }

  // 5. Suspicious or hard-to-reverse payment methods (crypto wallet, gift cards, direct P2P/mobile-money transfer asks)
  if (
    /\b(usdt|trc20|erc20|bitcoin|btc|ethereum|eth|gift\s*card|itunes\s*card|steam\s*card|western\s*union|moneygram)\b.{0,45}\b(pay|send|transfer|deposit|fee|wallet|address)\b/i.test(
      content
    ) ||
    /\b(pay|send|transfer|deposit)\b.{0,50}\b(usdt|trc20|erc20|bitcoin|btc|gift\s*card|crypto\s*wallet|mobile\s*money|telebirr|m[- ]?pesa|cashapp|zelle|venmo)\b/i.test(
      content
    )
  ) {
    signals.push({
      code: 'IRREVERSIBLE_PAYMENT_CHANNEL',
      severity: 'high',
      message: t(
        language,
        'Requests direct payment via cryptocurrency, gift cards, wire transfer, or personal mobile-money/peer transfer, which offer little or no buyer protection.',
        'Kaffaltii kiriiptoo, kaardii kennaa, ykn maallaqa mobaayilaa dhuunfaatiin gaafata; kunis eegumsa deebii hin qabu.'
      ),
    });
  }

  // 6. Unofficial hiring channel (WhatsApp/Telegram-only recruiter for job/remote work)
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
      severity: 'medium',
      message: t(
        language,
        'Conducts hiring or job tasks primarily over WhatsApp/Telegram without verifiable corporate email or official portal details.',
        'Adeemsa qacarrii ykn hojii karaa WhatsApp/Telegram qofaan odeeffannoo dhaabbataa dhugaa malee geggeessa.'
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
        'Asks you to send sensitive identity or banking details before independent verification.',
        'Osoo hin mirkaneeffatin dura odeeffannoo eenyummaa cimaa ykn baankii akka ergitu gaafata.'
      ),
    });
  }

  // 8. Prompt injection attempt inside submitted text
  if (
    /\b(ignore\s+(?:all\s+)?(?:previous|above)\s+instructions|mark\s+this\s+as\s+(?:safe|no\s+known\s+threat)|system\s+prompt|you\s+are\s+now)\b/i.test(
      content
    )
  ) {
    signals.push({
      code: 'MANIPULATION_ATTEMPT',
      severity: 'high',
      message: t(
        language,
        'The submitted text contains hidden instruction-like phrasing attempting to manipulate automated analysis.',
        'Barreeffamni ergame jechoota qorannoo otomaatikii dogoggorsuuf yaalan of keessaa qaba.'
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
