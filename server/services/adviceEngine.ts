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
  aiAdvice?: Partial<PracticalAdviceSections> & {
    recommended_actions?: string[];
    actions_if_already_affected?: string[];
  };
}

export function buildPracticalAdvice(input: AdviceSynthesisInput): {
  advice_details: PracticalAdviceSections;
  recommended_actions: string[];
  actions_if_already_affected: string[];
} {
  const { status, subType, language, hasUrls, indicatorCodes, aiAdvice } = input;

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

  const do_not_do: string[] = [];
  const do_this: string[] = [];
  const how_to_verify: string[] = [];
  const if_clicked_link: string[] = [];
  const if_paid_money: string[] = [];
  const if_shared_credentials: string[] = [];

  // 1. What NOT to do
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
        'Do not pay any registration, training, equipment, clearance, or activation fee upfront.',
        'Kaffaltii galmee, leenjii, meeshaa, ykn mirkaneessaa kamiyyuu duraan hin kaffalin.'
      )
    );
  }
  if (hasCredentialRequest || status === 'MALICIOUS' || status === 'SUSPICIOUS') {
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
  if (do_not_do.length === 0) {
    do_not_do.push(
      t(
        language,
        'Do not treat a clean initial check as a guarantee of safety — never rush into payments or sharing personal documents.',
        'Qorannoon jalqabaa rakkoon hin argamne jechuun guutummaatti amanamaa dha jechuu miti — kaffaltii ykn ragaa dhuunfaa kennuuf hin ariifatin.'
      )
    );
  }

  // 2. What TO do
  if (isJobOrScholarship) {
    do_this.push(
      t(
        language,
        'Request a written offer letter or contract naming the legal company, official address, and pay terms before sharing personal documents.',
        'Osoo ragaa dhuunfaa hin ergin dura xalayaa qacarrii barreeffamaa maqaa dhaabbataa seeraa fi haala kaffaltii ibsu gaafadhu.'
      ),
      t(
        language,
        'Stop communicating immediately if the recruiter refuses basic verification or pushes you toward paid tasks/deposits.',
        'Qacaramaan mirkaneessa bu’uuraa dide ykn kaffaltii duraa gaafate quunnamtii hatattamaan dhaabi.'
      )
    );
  } else if (isInvestmentOrBusiness) {
    do_this.push(
      t(
        language,
        'Ask for verifiable company registration and independent regulatory licensing before putting any money in.',
        'Maallaqa kamiyyuu galchuu dura galmee dhaabbataa fi hayyama to’annoo seeraa mirkanaa’uu danda’u gaafadhu.'
      ),
      t(
        language,
        'Test whether you can step away for 48 hours without penalty — legitimate investments do not disappear overnight.',
        'Adabbii tokko malee sa’aatii 48f turtee yaaduu danda’uu kee ilaali — invastimantiin dhugaa guyyaa tokkotti hin badu.'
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
        'Type the official organization website directly into your browser instead of using links inside messages.',
        'Linkii ergaa keessaa fayyadamuu mannaa teessoo weebsaayitii dhaabbataa sirrii mataa keetiin biraawuzarii keessatti barreessi.'
      ),
      t(
        language,
        'If unsure, ask a trusted friend or contact the organization’s official support line before taking any action.',
        'Yoo shakkite tarkaanfii fudhachuu dura nama amantu mariisisi ykn tajaajila maamiltootaa dhaabbatichaa sirrii bilbili.'
      )
    );
  }

  // 3. How to independently verify
  if (isJobOrScholarship) {
    how_to_verify.push(
      t(
        language,
        'Search the company name independently and open its official Careers page to verify the job ID and recruiter email domain.',
        'Maqaa dhaabbatichaa ofiin barbaadii fuula hojii (Careers) sirrii irraa lakkoofsa hojii fi imeelii qacaraa mirkaneeffadhu.'
      ),
      t(
        language,
        'Check whether the sender email ends in the company’s real domain rather than a free Gmail/Yahoo address or lookalike domain.',
        'Imeeliin ergaa dhufe doomeenii dhaabbataa dhugaa qabaachuu isaa mirkaneeffadhu (Gmail/Yahoo ykn doomeenii fakkeessoo miti).'
      )
    );
  } else if (isInvestmentOrBusiness) {
    how_to_verify.push(
      t(
        language,
        'Look up the platform name in your country’s financial regulator registry or consumer fraud warnings.',
        'Maqaa dhaabbata invastimantii galmee to’annoo faayinaansii biyya keetii ykn akeekkachiisa gowwoomsaa keessatti sakatta’i.'
      ),
      t(
        language,
        'Search the exact company name plus words like "scam", "withdrawal problem", or "complaints" in an independent search engine.',
        'Maqaa dhaabbatichaa jechoota akka "scam" ykn "complaints" jedhan waliin barbaacha weebii irratti sakatta’i.'
      )
    );
  } else {
    how_to_verify.push(
      t(
        language,
        'Contact the sender or brand only using phone numbers or websites from an official app, bank card back, or government registry.',
        'Dhaabbaticha lakkoofsa bilbilaa ykn weebsaayitii appii sirrii, dugda kaardii baankii, ykn galmee mootummaa irra jiru qofaan quunnami.'
      ),
      t(
        language,
        'Compare the exact spelling of the web domain letter-by-letter against the real company website.',
        'Qubee doomeenii weebsaayitii kanaa qubee-qubeedhaan weebsaayitii dhaabbata dhugaa waliin wal bira qabi.'
      )
    );
  }

  // 4. If already clicked the link
  if_clicked_link.push(
    t(
      language,
      'Close the page immediately without typing anything or allowing browser notifications/downloads.',
      'Fuulicha hatattamaan cufi; waan tokkollee hin barreessin, beeksisa ykn buufata faayilaas hin hayyamin.'
    ),
    t(
      language,
      'If a file downloaded or an app was installed, delete it right away and run a trusted device security/antivirus scan.',
      'Yoo faayilli bu’e ykn appiin fe’ame hatattamaan haqiitii sakatta’a nageenya meeshaa (antivirus) gaggeessi.'
    ),
    t(
      language,
      'Clear your browser cookies/site data for that domain if you interacted with the page.',
      'Yoo fuulicha irratti cuqaaste kuusaa biraawuzarii (cookies) doomeenii sanaa qulqulleessi.'
    )
  );

  // 5. If already paid money
  if_paid_money.push(
    t(
      language,
      'Contact your bank, mobile-money provider, or card issuer immediately to report fraud and ask to block, freeze, or reverse the transaction.',
      'Baankii kee, tajaajila maallaqa mobaayilaa, ykn dhaabbata kaardii hatattamaan bilbilii kaffalticha dhaabuu ykn deebisuuf gargaarsa gaafadhu.'
    ),
    t(
      language,
      'Save screenshots of all messages, receipts, account numbers, wallet addresses, and phone numbers, and file a report with local cybercrime or consumer authorities.',
      'Suuraa ergaawwanii, ragaalee kaffaltii, lakkoofsa herregaa fi bilbilaa olkaa’iitii poolisii saayibarii ykn qaama dhimmi ilaallatutti gabaasi.'
    ),
    t(
      language,
      'Watch out for "recovery scammers" who claim they can get your money back for an extra fee.',
      'Gowwoomsitoota "maallaqa kee siif deebisna" jedhanii kaffaltii dabalataa gaafatan irraa of eegi.'
    )
  );

  // 6. If disclosed password, PIN, or OTP
  if_shared_credentials.push(
    t(
      language,
      'Reset the password immediately through the official app or website — and change it on any other account that used the same password.',
      'Karaa appii ykn weebsaayitii sirriitiin jecha icciitii hatattamaan jijjiiri — herrega biraa jecha icciitii walfakkaatu fayyadamus jijjiiri.'
    ),
    t(
      language,
      'Log out / revoke all active sessions in your account security settings and enable two-factor authentication (2FA).',
      'Kallattii seensa herregaa (active sessions) hunda keessaa baasiitii mirkaneessa sadarkaa lamaa (2FA) bani.'
    ),
    t(
      language,
      'If a bank PIN, card detail, or mobile-money OTP was shared, call your bank or mobile-money provider immediately to freeze the account or card.',
      'Yoo PIN baankii, odeeffannoo kaardii, ykn OTP maallaqa mobaayilaa qoodde, herrega ykn kaardii cufuuf hatattamaan baankii keetti bilbili.'
    )
  );

  // Merge AI-tailored points gracefully (deduplicated, bounded)
  const mergeUnique = (aiList: string[] | undefined, fallbackList: string[], limit = 4) => {
    const validAi = (aiList ?? [])
      .map((s) => s.trim())
      .filter((s) => s.length > 8);
    const merged: string[] = [];
    for (const item of [...validAi, ...fallbackList]) {
      if (
        !merged.some((m) => m.toLowerCase() === item.toLowerCase()) &&
        merged.length < limit
      ) {
        merged.push(item);
      }
    }
    return merged;
  };

  const advice_details: PracticalAdviceSections = {
    do_not_do: mergeUnique(aiAdvice?.do_not_do, do_not_do, 4),
    do_this: mergeUnique(aiAdvice?.do_this, do_this, 4),
    how_to_verify: mergeUnique(aiAdvice?.how_to_verify, how_to_verify, 4),
    if_clicked_link: hasUrls
      ? mergeUnique(aiAdvice?.if_clicked_link, if_clicked_link, 3)
      : mergeUnique(aiAdvice?.if_clicked_link, if_clicked_link.slice(0, 2), 3),
    if_paid_money: mergeUnique(aiAdvice?.if_paid_money, if_paid_money, 3),
    if_shared_credentials: mergeUnique(
      aiAdvice?.if_shared_credentials,
      if_shared_credentials,
      3
    ),
  };

  const recommended_actions = mergeUnique(
    aiAdvice?.recommended_actions,
    [...advice_details.do_not_do.slice(0, 2), ...advice_details.do_this.slice(0, 2), ...advice_details.how_to_verify.slice(0, 1)],
    5
  );

  const actions_if_already_affected = mergeUnique(
    aiAdvice?.actions_if_already_affected,
    [
      advice_details.if_shared_credentials[0],
      advice_details.if_paid_money[0],
      advice_details.if_clicked_link[0],
    ].filter(Boolean),
    4
  );

  return {
    advice_details,
    recommended_actions,
    actions_if_already_affected,
  };
}
