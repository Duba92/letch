import type {
  InputSubType,
  Language,
  PracticalAdviceSections,
  RiskClassification,
} from '../../src/types/letcheck.ts';

function t(lang: Language, en: string, om: string): string {
  return lang === 'om' ? om : en;
}

export interface AdviceSynthesisInput {
  status: RiskClassification;
  subType: InputSubType;
  language: Language;
  hasUrls: boolean;
  indicatorCodes: string[];
  extractedUrls?: string[];
  impersonatedBrand?: string | null;
  affectedScenario?: 'clicked_link' | 'paid_money' | 'shared_credentials' | 'none';
  isNonTransactionalText?: boolean;
  isReservedDomain?: boolean;
  aiAdvice?: Partial<PracticalAdviceSections> & {
    recommended_actions?: string[];
    actions_if_already_affected?: string[];
  };
}

function normalizeForDedup(text: string): string {
  return text
    .toLowerCase()
    .replace(/[^a-z0-9\s]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

export function buildPracticalAdvice(input: AdviceSynthesisInput): {
  advice_details: PracticalAdviceSections;
  recommended_actions: string[];
  actions_if_already_affected: string[];
} {
  const {
    status,
    subType,
    language,
    hasUrls,
    indicatorCodes,
    extractedUrls = [],
    impersonatedBrand,
    affectedScenario,
    isNonTransactionalText = false,
    isReservedDomain = false,
    aiAdvice,
  } = input;

  const isJobOrScholarship =
    subType === 'online_job' ||
    subType === 'remote_work' ||
    subType === 'freelance_offer' ||
    subType === 'scholarship';
  const isInvestmentOrBusiness =
    subType === 'investment_offer' || subType === 'online_business';
  const isPayment = subType === 'payment_request';

  const hasCredentialRequest = indicatorCodes.includes('CREDENTIAL_HARVEST_REQUEST');
  const hasUpfrontFee = indicatorCodes.includes('UPFRONT_ADVANCE_FEE');
  const hasIrreversiblePay = indicatorCodes.includes('IRREVERSIBLE_PAYMENT_CHANNEL');
  const hasPiiRequest = indicatorCodes.includes('SENSITIVE_PII_REQUEST');
  const hasScriptInjection = indicatorCodes.includes('SCRIPT_OR_HTML_INJECTION');
  const hasDangerousUrl =
    indicatorCodes.includes('DANGEROUS_SCHEME') ||
    indicatorCodes.includes('IP_ADDRESS_URL') ||
    indicatorCodes.includes('PUNYCODE_OR_HOMOGRAPH') ||
    indicatorCodes.includes('AT_CREDENTIAL_TRICK') ||
    Boolean(impersonatedBrand);

  const credentialsMayBeExposed =
    hasCredentialRequest ||
    hasPiiRequest ||
    hasDangerousUrl ||
    status === 'MALICIOUS';

  const moneyMayBeSent =
    hasUpfrontFee ||
    hasIrreversiblePay ||
    isPayment ||
    isInvestmentOrBusiness ||
    isJobOrScholarship;

  let primaryHost: string | null = null;
  if (extractedUrls.length > 0) {
    try {
      primaryHost = new URL(extractedUrls[0]).hostname;
    } catch {
      primaryHost = null;
    }
  }

  const do_not_do: string[] = [];
  const do_this: string[] = [];
  const how_to_verify: string[] = [];
  const if_clicked_link: string[] = [];
  const if_paid_money: string[] = [];
  const if_shared_credentials: string[] = [];

  const isBenignEverydayText =
    isNonTransactionalText &&
    status === 'NO KNOWN THREAT' &&
    !hasUrls &&
    indicatorCodes.length === 0;

  // 1. What NOT to do
  if (isReservedDomain) {
    do_not_do.push(
      t(
        language,
        'Do not treat a reserved example domain (like example.com) as a real customer-support portal or enter personal details on example links.',
        'Doomeenii fakkeenyaa (akka example.com) akka weebsaayitii tajaajila dhugaatti hin ilaalin; odeeffannoo dhuunfaas irratti hin galchin.'
      )
    );
  } else if (isBenignEverydayText) {
    do_not_do.push(
      t(
        language,
        'No urgent danger appears in this text, but do not send money, codes, or private details if a follow-up message later asks for them.',
        'Barreeffama kana keessa balaan hatattamaa hin mul’atu; garuu ergaan itti aanu maallaqa, koodii, ykn odeeffannoo dhuunfaa yoo gaafate hin ergin.'
      )
    );
  } else {
    if (status === 'MALICIOUS' || status === 'SUSPICIOUS') {
      do_not_do.push(
        t(
          language,
          'Do not click links, download attachments, or install apps requested in this message or page.',
          'Linkiiwwan hin tuqin, faayila hin buusin, akkasumas appii ergaa kana keessatti gaafatame hin fe’in.'
        )
      );
    }
    if (hasUpfrontFee || isJobOrScholarship || isPayment) {
      do_not_do.push(
        t(
          language,
          'Do not pay any registration, refundable processing, training, equipment, clearance, or activation fee upfront.',
          'Kaffaltii galmee, leenjii, meeshaa, ykn mirkaneessaa kamiyyuu duraan hin kaffalin.'
        )
      );
    }
    if (credentialsMayBeExposed) {
      do_not_do.push(
        t(
          language,
          'Never reply with or enter your passwords, PINs, OTP codes, national ID photos, or wallet recovery phrases.',
          'Jecha icciitii, PIN, koodii OTP, suuraa waraqaa eenyummaa, ykn jecha deebii waletii matumaa hin ergin.'
        )
      );
    }
    if (isInvestmentOrBusiness || hasIrreversiblePay) {
      do_not_do.push(
        t(
          language,
          'Do not send cryptocurrency, gift cards, or irreversible wire transfers under deadline pressure.',
          'Dhiibbaa ariifannaa jalatti kiriiptoo, kaardii kennaa ykn ergaa maallaqaa deebi’uu hin dandeenye hin ergin.'
        )
      );
    }
    if (hasScriptInjection) {
      do_not_do.push(
        t(
          language,
          'Do not paste or run code snippets, HTML tags, or browser console scripts received from unknown senders.',
          'Koodii ykn iskiriipitii namoota hin beekamne irraa dhufe hin galchin, hin hojjechiisinis.'
        )
      );
    }
    if (do_not_do.length === 0) {
      do_not_do.push(
        t(
          language,
          'Do not treat a clean initial check or an HTTPS padlock icon as a guarantee of safety — never rush into payments or sharing sensitive data.',
          'Qorannoon jalqabaa ykn mallattoon HTTPS nageenya guutuu mirkaneessa jechuu miti — kaffaltii ykn ragaa cimaa kennuuf hin ariifatin.'
        )
      );
    }
  }

  // 2. What TO do
  if (isReservedDomain) {
    do_this.push(
      t(
        language,
        'Recognize that domains like example.com, .test, and .invalid are reserved by internet standards for documentation and training examples—not real services.',
        'Doomeeniiwwan akka example.com, .test, fi .invalid barnootaa fi qorannoof malee tajaajila dhugaaf akka hin oolle hubadhu.'
      ),
      t(
        language,
        'If someone sent you this link claiming it is a real login or payment page, pause and verify the organization through its official app or typed domain.',
        'Yoo namni linkii kana akka fuula dhugaatti sitti erge, appii ykn weebsaayitii sirrii ofiin barreessitee mirkaneeffadhu.'
      )
    );
  } else if (isBenignEverydayText) {
    do_this.push(
      t(
        language,
        'Treat this as ordinary everyday text, advice, or a blessing — no scam action is required.',
        'Kana akka barreeffama idilee, gorsaa, ykn eebbaatti fudhadhu — tarkaanfiin balaa barbaachisu hin jiru.'
      ),
      t(
        language,
        'If an unknown person sent it and later introduces links, job offers, or money requests, check that new message separately.',
        'Yoo namni hin beekamne ergee boodarra garuu linkii, hojii, ykn maallaqa gaafate, ergaa haaraa sana addatti sakatta’i.'
      )
    );
  } else {
    if (status === 'MALICIOUS' || status === 'SUSPICIOUS') {
      do_this.push(
        t(
          language,
          'Before deleting or blocking a suspicious message, save screenshots, the sender email/phone number, links, and any payment records or transaction IDs as evidence.',
          'Osoo ergaa shakkisiisaa hin haqin dura suuraa (screenshots), imeelii/bilbila ergaa, linkii, fi lakkoofsa ragaa kaffaltii akka ragaatti olkaa’i.'
        )
      );
    }
    if (isJobOrScholarship) {
      do_this.push(
        t(
          language,
          'Request a written offer letter naming the registered company, official domain email, and pay terms before sharing personal documents.',
          'Osoo ragaa dhuunfaa hin ergin dura xalayaa qacarrii maqaa dhaabbataa seeraa fi imeelii doomeenii sirrii ibsu gaafadhu.'
        ),
        t(
          language,
          'Stop communicating if the recruiter refuses independent verification or pushes you toward advance fees or deposits.',
          'Qacaramaan mirkaneessa didde ykn kaffaltii duraa gaafate quunnamtii dhaabi.'
        )
      );
    } else if (isInvestmentOrBusiness) {
      do_this.push(
        t(
          language,
          'Ask for verifiable company registration and independent financial regulator licensing before depositing any money.',
          'Maallaqa kamiyyuu galchuu dura galmee dhaabbataa fi hayyama to’annoo seeraa mirkanaa’uu danda’u gaafadhu.'
        )
      );
    } else if (isPayment) {
      do_this.push(
        t(
          language,
          'Pause the payment and confirm the request directly through a phone number or website you already know is official.',
          'Kaffaltii dhaabiitii gaaffii kana lakkoofsa bilbilaa ykn weebsaayitii sirrii duraan beektuun kallattiin mirkaneeffadhu.'
        )
      );
    } else {
      do_this.push(
        t(
          language,
          'Type the official organization website directly into your browser instead of relying on links inside unexpected messages.',
          'Linkii ergaa keessaa fayyadamuu mannaa teessoo weebsaayitii dhaabbataa sirrii mataa keetiin biraawuzarii keessatti barreessi.'
        )
      );
    }
  }

  // 3. How to independently verify
  if (isReservedDomain) {
    how_to_verify.push(
      t(
        language,
        'Check the root domain: "example.com" is reserved by IANA (RFC 2606) for examples and cannot be registered as a live business website.',
        'Doomeenii bu’uuraa ilaali: "example.com" fakkeenyaaf malee weebsaayitii daldalaa dhugaa ta’ee hin galmaa’u.'
      )
    );
  } else if (isBenignEverydayText) {
    how_to_verify.push(
      t(
        language,
        'There is no website link, phone number, or payment claim in this text to verify separately.',
        'Barreeffama kana keessa linkiin weebii, lakkoofsi bilbilaa, ykn gaaffiin kaffaltii addatti mirkanaa’u hin jiru.'
      ),
      t(
        language,
        'If this message came from someone claiming to be a friend or relative, confirm it is really them if they ever ask for money or favors.',
        'Yoo ergaan kun nama fira ykn michuu ofiin jedhu irraa dhufe, yoo boodarra gargaarsa maallaqaa gaafatan dhugumaan isaan ta’uu mirkaneeffadhu.'
      )
    );
  } else if (isJobOrScholarship) {
    how_to_verify.push(
      t(
        language,
        'Search the company name independently and open its official Careers page to verify the job listing and corporate email domain.',
        'Maqaa dhaabbatichaa ofiin barbaadii fuula hojii (Careers) sirrii irraa lakkoofsa hojii fi imeelii qacaraa mirkaneeffadhu.'
      ),
      t(
        language,
        'Check whether the recruiter writes from the company’s official domain rather than only an unverified free email or chat account.',
        'Imeeliin ergaa dhufe doomeenii dhaabbataa dhugaa qabaachuu isaa mirkaneeffadhu.'
      )
    );
  } else if (isInvestmentOrBusiness) {
    how_to_verify.push(
      t(
        language,
        'Look up the platform name in your country’s financial regulator registry or consumer fraud warning lists.',
        'Maqaa dhaabbata invastimantii galmee to’annoo faayinaansii biyya keetii ykn akeekkachiisa gowwoomsaa keessatti sakatta’i.'
      )
    );
  } else {
    how_to_verify.push(
      t(
        language,
        'Contact the sender or brand only using phone numbers or websites from an official app, bank card back, or verified directory.',
        'Dhaabbaticha lakkoofsa bilbilaa ykn weebsaayitii appii sirrii, dugda kaardii baankii, ykn galmee amanamaa irra jiru qofaan quunnami.'
      ),
      t(
        language,
        'Compare the exact spelling of the registered domain letter-by-letter against the real website — remember that an HTTPS padlock only encrypts traffic and does not guarantee a website is legitimate.',
        'Qubee doomeenii galmaa’e qubee-qubeedhaan weebsaayitii dhugaa waliin wal bira qabi — HTTPS quunnamtii qofa icciitii godha malee amanamummaa hin mirkaneessu.'
      )
    );
  }

  // 4. Recovery: If clicked link
  if (isBenignEverydayText) {
    if_clicked_link.push(
      t(
        language,
        'There is no web link in this text. If the sender later shares a link, check it with LetCheck before opening it.',
        'Barreeffama kana keessa linkiin weebii hin jiru. Yoo ergaan itti aanu linkii erge, osoo hin banin dura LetCheck keessatti sakatta’i.'
      )
    );
  } else if (isReservedDomain) {
    if_clicked_link.push(
      t(
        language,
        'Reserved example domains like example.com show only a standard placeholder page and do not host real login forms.',
        'Doomeeniiwwan fakkeenyaa akka example.com fuula fakkeenyaa qofa agarsiisu malee fuula seensaa dhugaa hin qaban.'
      )
    );
  } else if (status === 'NO KNOWN THREAT') {
    if_clicked_link.push(
      t(
        language,
        primaryHost
          ? `Checked databases reported no match for "${primaryHost}", but confirm the domain spelling and remember that HTTPS does not guarantee legitimacy before signing in.`
          : 'Completed checks found no listed threat, but confirm domain spelling and remember HTTPS alone does not guarantee legitimacy.',
        primaryHost
          ? `Kuusaan ragaa "${primaryHost}" irratti balaa hin arganne; garuu osoo hin seenin qubee doomeenii mirkaneeffadhu (HTTPS qofti amanamummaa hin mirkaneessu).`
          : 'Qorannoon balaa hin arganne; garuu qubee doomeenii mirkaneeffadhu (HTTPS qofti amanamummaa hin mirkaneessu).'
      ),
      t(
        language,
        'If the page unexpectedly triggered a download, notification prompt, or urgent login screen, save a screenshot first, then close the tab and clear site data.',
        'Yoo fuulli sun osoo hin eegin buufata faayilaa ykn seensa ariifachiisaa gaafate dura suuraa (screenshot) olkaa’iitii fuulicha cufi.'
      )
    );
  } else if (status === 'MALICIOUS' || hasDangerousUrl) {
    if_clicked_link.push(
      t(
        language,
        impersonatedBrand
          ? `Take a screenshot of the address bar if needed for reporting, then close the page immediately—it may imitate ${impersonatedBrand}.`
          : primaryHost
            ? `Save a screenshot of "${primaryHost}" for reporting if needed, then close the tab immediately without allowing downloads or notifications.`
            : 'Close the page immediately without typing anything or allowing browser downloads or notifications.',
        impersonatedBrand
          ? `Yoo barbaachise suuraa teessoo olkaa’iitii fuulicha hatattamaan cufi—${impersonatedBrand} fakkeessuu danda’a.`
          : 'Suuraa teessoo olkaa’iitii fuulicha hatattamaan cufi; waan tokkollee hin barreessin.'
      ),
      t(
        language,
        'Remove any downloaded file or app from that page right away and run a full device security scan.',
        'Faayila ykn appii fuula sana irraa bu’e kamiyyuu haqiitii sakatta’a nageenya meeshaa gaggeessi.'
      )
    );
  } else {
    if_clicked_link.push(
      t(
        language,
        hasUrls
          ? 'Preserve a screenshot of the link and page if needed, then close the unverified tab without logging in or downloading files.'
          : 'If you tapped a contact link in the message, save screenshots and stop interacting until you verify the sender independently.',
        hasUrls
          ? 'Yoo barbaachise suuraa linkichaa olkaa’iitii osoo hin seenin fuulicha cufi.'
          : 'Yoo linkii haasaa keessaa tuqxe suuraa olkaa’iitii hanga mirkaneeffattutti quunnamtii dhaabi.'
      )
    );
  }

  // 5. Recovery: If already paid money (tailored ONLY to payment/financial risk or explicit paid_money selection)
  if (isBenignEverydayText || isReservedDomain) {
    if_paid_money.push(
      t(
        language,
        'No payment request appears in this text. If you sent money in a separate message and feel unsure, keep your receipt and contact your bank or mobile-money provider right away.',
        'Barreeffama kana keessa gaaffiin kaffaltii hin jiru. Yoo ergaa biraa keessatti maallaqa ergitee shakkite, nagahee olkaa’iitii baankii keetti bilbili.'
      )
    );
  } else if (hasIrreversiblePay || isInvestmentOrBusiness) {
    if_paid_money.push(
      t(
        language,
        'Preserve all transaction IDs, wallet addresses, emails, and chat screenshots before deleting anything, and refuse any follow-up "tax", "gas", or "unlock" fee.',
        'Osoo waan tokko hin haqin dura ragaalee kaffaltii (transaction ID), teessoo waletii, fi suuraa haasaa olkaa’i; kaffaltii dabalataa kamiyyuu hin ergin.'
      ),
      t(
        language,
        'Contact your bank, card issuer, or exchange fraud team immediately with your saved transaction records to ask about freezing or reversing the payment.',
        'Ragaalee olkeewwatte waliin Baankii kee, dhaabbata kaardii, ykn eksicheenjii keetti hatattamaan bilbilii kaffaltii dhaabsisuuf gaafadhu.'
      )
    );
  } else if (moneyMayBeSent) {
    if_paid_money.push(
      t(
        language,
        'Save screenshots of the messages, email addresses, payment receipts, and transaction IDs before blocking or deleting the contact.',
        'Osoo hin haqin ykn hin cufin dura suuraa ergaa, imeelii, nagahee kaffaltii, fi transaction ID olkaa’i.'
      ),
      t(
        language,
        'Call your bank, mobile-money provider, or card issuer right away with those transaction IDs to report fraud and request a dispute, chargeback, or transfer recall.',
        'Baankii kee, tajaajila maallaqa mobaayilaa, ykn dhaabbata kaardii ragaa kaffaltii waliin hatattamaan bilbilii kaffalticha deebisiisuuf gaafadhu.'
      )
    );
  } else {
    if_paid_money.push(
      t(
        language,
        'If you sent money after viewing this item and suspect fraud, keep your payment receipt, transaction ID, and message screenshots, then contact your bank or mobile-money provider immediately.',
        'Yoo kana booda maallaqa ergitee shakkite, nagahee kaffaltii fi suuraa ergaa olkaa’iitii hatattamaan baankii keetti bilbili.'
      )
    );
  }

  // 6. Recovery: If shared password, PIN, OTP, or personal info
  if (isBenignEverydayText || isReservedDomain) {
    if_shared_credentials.push(
      t(
        language,
        'No password, PIN, or OTP request appears in this text. If you shared login details elsewhere, change that password via the official app and turn on two-factor authentication (2FA).',
        'Barreeffama kana keessa gaaffiin jecha icciitii, PIN, ykn OTP hin jiru. Yoo bakka biraatti qoodde garuu karaa appii sirriitiin jijjiiriitii 2FA bani.'
      )
    );
  } else if (isInvestmentOrBusiness) {
    if_shared_credentials.push(
      t(
        language,
        'If you shared a wallet seed phrase or private key, move remaining funds to a brand-new wallet immediately and save screenshots of the phishing site before closing it.',
        'Yoo jecha deebii waletii (seed phrase) qooddeetta ta’e maallaqa hafe gara waletii haaraatti hatattamaan dabarsi.'
      ),
      t(
        language,
        'Reset your password on any connected exchange and email account and turn on app-based two-factor authentication (2FA).',
        'Eksicheenjii fi imeelii itti hidhame irratti jecha icciitii jijjiiriitii 2FA bani.'
      )
    );
  } else if (credentialsMayBeExposed || affectedScenario === 'shared_credentials') {
    if_shared_credentials.push(
      t(
        language,
        impersonatedBrand
          ? `Reset your real ${impersonatedBrand} password immediately through the official app or typed website—and change it on any other account using the same password.`
          : 'Reset your password immediately through the official app or typed website, log out active sessions, and turn on two-factor authentication (2FA).',
        impersonatedBrand
          ? `Karaa appii ykn weebsaayitii ${impersonatedBrand} sirriitiin jecha icciitii hatattamaan jijjiiri.`
          : 'Karaa appii ykn weebsaayitii sirriitiin jecha icciitii hatattamaan jijjiiriitii mirkaneessa sadarkaa lamaa (2FA) bani.'
      ),
      t(
        language,
        'If you shared a bank PIN, OTP, card number, or national ID photo, save screenshots of the request and call your bank or mobile-money provider immediately to freeze the account or replace the card.',
        'Yoo PIN baankii, OTP, lakkoofsa kaardii, ykn waraqaa eenyummaa qoodde, suuraa gaaffichaa olkaa’iitii hatattamaan baankii keetti bilbili.'
      )
    );
  } else {
    if_shared_credentials.push(
      t(
        language,
        'This item did not ask directly for a password or OTP. Only reset credentials or contact your bank if you actually entered login or card details on an unverified page.',
        'Ergaan kun kallattiin jecha icciitii ykn OTP hin gaafanne; yoo fuula hin mirkanoofne irratti galchite qofa jecha icciitii jijjiiri.'
      )
    );
  }

  // Merge & strictly deduplicate AI-tailored points with deterministic fallback
  const mergeUnique = (
    aiList: string[] | undefined,
    fallbackList: string[],
    limit = 4,
    preferFallbackFirst = false
  ) => {
    const validAi = (aiList ?? [])
      .map((s) => s.trim())
      .filter((s) => s.length > 8);
    const merged: string[] = [];
    const seen = new Set<string>();
    const ordered = preferFallbackFirst
      ? [...fallbackList, ...validAi]
      : [...validAi, ...fallbackList];
    for (const item of ordered) {
      const key = normalizeForDedup(item);
      if (key && !seen.has(key) && merged.length < limit) {
        seen.add(key);
        merged.push(item);
      }
    }
    return merged;
  };

  const sanitizedAiDoThis = (aiAdvice?.do_this ?? []).filter(
    (s) =>
      !/\b(?:delete|remove|erase)\b.{0,40}\b(?:immediately|right away|now|message|email|sms|text|link)\b/i.test(
        s
      ) || /\b(?:before|save|screenshot|evidence|preserve|record)\b/i.test(s)
  );

  const isRiskStatus = status === 'MALICIOUS' || status === 'SUSPICIOUS';
  const advice_details: PracticalAdviceSections = {
    do_not_do: mergeUnique(aiAdvice?.do_not_do, do_not_do, 4),
    do_this: mergeUnique(sanitizedAiDoThis, do_this, 4, isRiskStatus),
    how_to_verify: mergeUnique(aiAdvice?.how_to_verify, how_to_verify, 4),
    if_clicked_link: mergeUnique(aiAdvice?.if_clicked_link, if_clicked_link, 3),
    if_paid_money: mergeUnique(aiAdvice?.if_paid_money, if_paid_money, 3),
    if_shared_credentials: mergeUnique(
      aiAdvice?.if_shared_credentials,
      if_shared_credentials,
      3
    ),
  };

  const recommended_actions = mergeUnique(
    aiAdvice?.recommended_actions,
    [
      ...advice_details.do_not_do.slice(0, 2),
      ...advice_details.do_this.slice(0, 2),
      ...advice_details.how_to_verify.slice(0, 1),
    ],
    5
  );

  // Strict context-aware recovery ordering:
  // Only include payment recovery if moneyMayBeSent or paid_money selected;
  // Only include password reset if credentialsMayBeExposed or shared_credentials selected!
  let recoveryPool: string[];
  if (affectedScenario === 'paid_money') {
    recoveryPool = advice_details.if_paid_money;
  } else if (affectedScenario === 'shared_credentials') {
    recoveryPool = advice_details.if_shared_credentials;
  } else if (affectedScenario === 'clicked_link') {
    recoveryPool = [
      ...advice_details.if_clicked_link,
      ...(credentialsMayBeExposed ? advice_details.if_shared_credentials.slice(0, 1) : []),
    ];
  } else {
    recoveryPool = [
      ...(hasUrls || status === 'MALICIOUS' ? advice_details.if_clicked_link.slice(0, 1) : []),
      ...(moneyMayBeSent ? advice_details.if_paid_money.slice(0, 1) : []),
      ...(credentialsMayBeExposed ? advice_details.if_shared_credentials.slice(0, 1) : []),
    ];
    if (recoveryPool.length === 0) {
      recoveryPool = advice_details.if_clicked_link.slice(0, 1);
    }
  }

  const actions_if_already_affected = mergeUnique(
    aiAdvice?.actions_if_already_affected,
    recoveryPool.filter(Boolean),
    4
  );

  return {
    advice_details,
    recommended_actions,
    actions_if_already_affected,
  };
}
