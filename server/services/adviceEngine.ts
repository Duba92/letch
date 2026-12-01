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
  const hasDangerousUrl =
    indicatorCodes.includes('DANGEROUS_SCHEME') ||
    indicatorCodes.includes('IP_ADDRESS_URL') ||
    indicatorCodes.includes('PUNYCODE_OR_HOMOGRAPH') ||
    indicatorCodes.includes('AT_CREDENTIAL_TRICK') ||
    Boolean(impersonatedBrand);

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
  if (isBenignEverydayText) {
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
  }

  // 2. What TO do
  if (isBenignEverydayText) {
    do_this.push(
      t(
        language,
        'Treat this as ordinary everyday text, advice, or a blessing — no scam action is required.',
        'Kana akka barreeffama idilee, gorsaa, ykn eebbaatti fudhadhu — tarkaanfiin balaa barbaachisu hin jiru.'
      ),
      t(
        language,
        'If an unknown person sent it and later switches to offering easy money, jobs, or links, pause and check the new message here.',
        'Yoo namni hin beekamne ergee boodarra garuu maallaqa salphaa, hojii, ykn linkii sitti erge, ergaa haaraa sana asitti sakatta’i.'
      )
    );
  } else if (isJobOrScholarship) {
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
  if (isBenignEverydayText) {
    how_to_verify.push(
      t(
        language,
        'There is no website link, phone number, or payment claim in this text to verify separately.',
        'Barreeffama kana keessa linkiin weebii, lakkoofsi bilbilaa, ykn gaaffiin kaffaltii addatti mirkanaa’u hin jiru.'
      ),
      t(
        language,
        'If this message came from someone claiming to be a friend or relative, confirm it is really them if they ever start asking for favors or money.',
        'Yoo ergaan kun nama fira ykn michuu ofiin jedhu irraa dhufe, yoo boodarra gargaarsa maallaqaa gaafatan dhugumaan isaan ta’uu mirkaneeffadhu.'
      )
    );
  } else if (isJobOrScholarship) {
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

  // 4. Result-aware recovery: If already clicked the link / interacted
  if (isBenignEverydayText) {
    if_clicked_link.push(
      t(
        language,
        'There is no web link in this text. If the sender later shares a link in a follow-up message, paste it into LetCheck before opening it.',
        'Barreeffama kana keessa linkiin weebii hin jiru. Yoo ergaan itti aanu linkii erge, osoo hin banin dura LetCheck keessatti sakatta’i.'
      )
    );
  } else if (status === 'NO KNOWN THREAT') {
    if_clicked_link.push(
      t(
        language,
        primaryHost
          ? `Checked databases did not flag "${primaryHost}", but confirm the address bar matches the real site spelling and uses HTTPS before signing in.`
          : 'Completed checks found no listed threat, so confirm the address bar spelling and HTTPS lock before entering any personal details.',
        primaryHost
          ? `Kuusaan ragaa "${primaryHost}" irratti balaa hin galmeessine, garuu osoo hin seenin qubee teessoo fi HTTPS sirrii ta’uu mirkaneeffadhu.`
          : 'Qorannoon xumurame balaa hin arganne; garuu odeeffannoo galchuu dura qubee teessoo fi HTTPS mirkaneeffadhu.'
      ),
      t(
        language,
        'If the page unexpectedly prompted for a download, browser notification permission, or an urgent login, close the tab and clear site data.',
        'Yoo fuulli sun osoo hin eegin buufata faayilaa, hayyama beeksisaa, ykn seensa ariifachiisaa gaafate fuulicha cufi.'
      )
    );
  } else if (status === 'MALICIOUS' || hasDangerousUrl) {
    if_clicked_link.push(
      t(
        language,
        impersonatedBrand
          ? `Close the page immediately—it appears to imitate ${impersonatedBrand}. Do not type passwords or card details on that domain.`
          : primaryHost
            ? `Close "${primaryHost}" immediately and do not allow browser notifications, downloads, or pop-ups.`
            : 'Close the page immediately without typing anything or allowing browser notifications or downloads.',
        impersonatedBrand
          ? `Fuulicha hatattamaan cufi—${impersonatedBrand} fakkeessuu danda’a. Jecha icciitii ykn kaardii irratti hin barreessin.`
          : 'Fuulicha hatattamaan cufi; waan tokkollee hin barreessin, beeksisa ykn buufata faayilaas hin hayyamin.'
      ),
      t(
        language,
        'Delete any file or app downloaded from that page right away, disconnect briefly if needed, and run a full device antivirus/security scan.',
        'Faayila ykn appii fuula sana irraa bu’e kamiyyuu hatattamaan haqiitii sakatta’a nageenya meeshaa (antivirus) gaggeessi.'
      ),
      t(
        language,
        impersonatedBrand
          ? `Clear browser cookies/site data for that lookalike site and reset your real ${impersonatedBrand} password if you interacted with a login form.`
          : 'Clear your browser cookies and site permissions for that address, and change any password you entered there.',
        'Kuusaa biraawuzarii (cookies) fi hayyama fuula sanaa haqi; yoo jecha icciitii galchiteetta ta’e hatattamaan jijjiiri.'
      )
    );
  } else if (isInvestmentOrBusiness) {
    if_clicked_link.push(
      t(
        language,
        'Close the investment or trading portal and disconnect any crypto wallet or browser extension you connected to it.',
        'Fuula invastimantii ykn daldalaa cufi; yoo waletii kiriiptoo walitti hidheera ta’e hatattamaan addaan kuti.'
      ),
      t(
        language,
        'Revoke any token approvals from your wallet security settings and do not install remote-support apps (like AnyDesk or TeamViewer) if asked.',
        'Hayyama tookenii waletii kee keessaa haqi; appii to’annoo fagoo (akka AnyDesk) akka fe’tu yoo gaafatamte hin fe’in.'
      )
    );
  } else if (isJobOrScholarship) {
    if_clicked_link.push(
      t(
        language,
        hasUrls
          ? 'Close the job/application form immediately before uploading your ID, resume, or payment details, and clear site data.'
          : 'If you tapped a recruiter chat link (such as WhatsApp or Telegram), stop replying and block the contact.',
        hasUrls
          ? 'Osoo waraqaa eenyummaa ykn kaffaltii hin galchin fuula iyyannoo hojii sana cufi; kuusaa biraawuzarii qulqulleessi.'
          : 'Yoo linkii haasaa qacaraa (WhatsApp/Telegram) tuqxe deebii kennuu dhaabiitii nama sana cufi (block).'
      ),
      t(
        language,
        'If you installed any onboarding app or APK sent by the recruiter, uninstall it immediately and run a device security scan.',
        'Yoo appii ykn APK qacaraan erge fe’teetta ta’e hatattamaan haqiitii sakatta’a nageenya meeshaa gaggeessi.'
      )
    );
  } else {
    if_clicked_link.push(
      t(
        language,
        hasUrls
          ? 'Close the unverified page immediately without logging in, installing files, or granting browser permissions.'
          : 'Stop interacting with the message link or phone contact until you independently verify the sender.',
        hasUrls
          ? 'Osoo hin seenin, faayila hin buusin, ykn hayyama hin kennin fuula hin mirkanoofne sana hatattamaan cufi.'
          : 'Hanga ergaa kana karaa sirriitiin mirkaneeffattutti linkii ykn lakkoofsa bilbilaa keessa jiru fayyadamuu dhaabi.'
      ),
      t(
        language,
        'Clear browser cookies/site data for the visited site and run a quick security scan if anything downloaded.',
        'Kuusaa biraawuzarii (cookies) fuula daawwatameef qulqulleessi; yoo wanti bu’e jiraate sakatta’a nageenyaa gaggeessi.'
      )
    );
  }

  // 5. Result-aware recovery: If already paid money
  if (hasIrreversiblePay || isInvestmentOrBusiness) {
    if_paid_money.push(
      t(
        language,
        'Stop sending any additional "withdrawal", "tax", "gas", or "unlock" fees—fraudulent platforms invent extra fees after an initial deposit.',
        'Kaffaltii dabalataa "baasuu", "gibira", ykn "banuu" jedhame kamiyyuu hin ergin—gowwoomsaan kaffaltii duraa booda kaffaltii biroo gaafata.'
      ),
      t(
        language,
        'If you funded the transfer via bank, card, or exchange, contact their fraud team immediately with the wallet address or transaction ID to attempt a freeze.',
        'Yoo baankii, kaardii, ykn eksicheenjii irraa ergite garee gowwoomsaa isaaniitti hatattamaan teessoo waletii fi ragaa ergaa waliin bilbili.'
      ),
      t(
        language,
        'Save transaction hashes, wallet addresses, and chat screenshots to report to cybercrime authorities—and ignore "recovery agents" charging upfront fees.',
        'Ragaa ergaa (hash), teessoo waletii fi suuraa haasaa olkaa’iitii qaama seeraatti gabaasi—namoota "kaffaltii xiqqaan siif deebisna" jedhan hin amanin.'
      )
    );
  } else if (hasUpfrontFee || isJobOrScholarship) {
    if_paid_money.push(
      t(
        language,
        'Refuse any follow-up payment for "onboarding badges", "training", or "equipment"—real employers never charge applicants to work.',
        'Kaffaltii itti aanu "leenjii", "meeshaa", ykn "mirkaneessaa" jedhamu didi—qacaraa dhugaan hojjettoota hin kaffalchiisu.'
      ),
      t(
        language,
        'Call your bank, mobile-money provider, or card issuer right away to report an employment scam and request a chargeback or transfer recall.',
        'Gowwoomsaa hojii gabaasuu fi kaffaltii deebisiisuuf baankii kee, tajaajila maallaqa mobaayilaa, ykn dhaabbata kaardii hatattamaan bilbili.'
      ),
      t(
        language,
        'Keep screenshots of the job posting, recruiter contact, and payment receipt to file a police/cybercrime report and report the listing on the job platform.',
        'Suuraa beeksisa hojii, bilbila qacaraa, fi ragaa kaffaltii olkaa’iitii poolisii saayibariitti gabaasi.'
      )
    );
  } else if (isBenignEverydayText) {
    if_paid_money.push(
      t(
        language,
        'No payment request appears in this text. If you sent money after a follow-up conversation and now feel unsure, contact your bank or mobile-money provider right away.',
        'Barreeffama kana keessa gaaffiin kaffaltii hin jiru. Yoo ergaa biraa booda maallaqa ergitee shakkite, hatattamaan baankii ykn tajaajila maallaqa mobaayilaa keetti bilbili.'
      )
    );
  } else if (status === 'NO KNOWN THREAT') {
    if_paid_money.push(
      t(
        language,
        'No external threat database flagged this item, but if the payment was unauthorized or you never received what you paid for, contact your bank or card issuer to dispute it.',
        'Kuusaan ragaa balaa kana hin agarsiisne; garuu kaffaltichi hayyama kee malee ta’e ykn tajaajilli hin kennamne yoo ta’e baankii keetti mormii dhiyeessi.'
      ),
      t(
        language,
        'Keep your invoice/receipt and monitor your bank or mobile-money statement for any unexpected repeat charges.',
        'Nagahee kaffaltii olkaa’iitii baankii ykn maallaqa mobaayilaa kee irratti kaffaltiin hin eegamne akka hin uumamne hordofi.'
      )
    );
  } else {
    if_paid_money.push(
      t(
        language,
        'Contact your bank, mobile-money provider, or card issuer immediately to report fraud and ask to block, freeze, or reverse the transaction.',
        'Baankii kee, tajaajila maallaqa mobaayilaa, ykn dhaabbata kaardii hatattamaan bilbilii kaffalticha dhaabuu ykn deebisuuf gargaarsa gaafadhu.'
      ),
      t(
        language,
        'If you entered card numbers on an unverified page, ask your bank to cancel and replace the card to prevent follow-up charges.',
        'Yoo lakkoofsa kaardii fuula hin mirkanoofne irratti galchiteetta ta’e kaardicha cufuun kan haaraa akka siif kennan baankii gaafadhu.'
      ),
      t(
        language,
        'Save all messages, receipts, and recipient account details to file a report—and watch out for "recovery scammers" asking for extra fees.',
        'Ergaawwan, ragaalee kaffaltii fi lakkoofsa herregaa olkaa’iitii gabaasi—gowwoomsitoota "maallaqa deebisna" jedhan irraa of eegi.'
      )
    );
  }

  // 6. Result-aware recovery: If disclosed password, PIN, OTP, or personal info
  if (isInvestmentOrBusiness) {
    if_shared_credentials.push(
      t(
        language,
        'If you shared a wallet seed/recovery phrase or private key, move remaining funds to a brand-new wallet immediately—that wallet is permanently compromised.',
        'Yoo jecha deebii waletii (seed phrase) ykn furtuu dhuunfaa qooddeetta ta’e maallaqa hafe gara waletii haaraatti hatattamaan dabarsi.'
      ),
      t(
        language,
        'Change your password and enable app-based two-factor authentication (2FA) on any crypto exchange and email account linked to that login.',
        'Eksicheenjii kiriiptoo fi imeelii itti hidhame irratti jecha icciitii jijjiiriitii mirkaneessa sadarkaa lamaa (2FA) bani.'
      ),
      t(
        language,
        'If you uploaded government ID photos for "KYC verification", monitor your email, phone SIM, and financial accounts for unauthorized activity.',
        'Yoo suuraa waraqaa eenyummaa ergiteetta ta’e imeelii, SIM bilbilaa, fi herrega maallaqaa kee sochii hin eegamneef hordofi.'
      )
    );
  } else if (isBenignEverydayText) {
    if_shared_credentials.push(
      t(
        language,
        'No password, PIN, or OTP request appears in this text. If you shared sensitive details in a separate message, change that password and enable two-factor authentication (2FA).',
        'Barreeffama kana keessa gaaffiin jecha icciitii, PIN, ykn OTP hin jiru. Yoo ergaa biraa keessatti odeeffannoo dhuunfaa qoodde, jecha icciitii jijjiiriitii 2FA bani.'
      )
    );
  } else if (status === 'NO KNOWN THREAT' && !hasCredentialRequest && !hasPiiRequest) {
    if_shared_credentials.push(
      t(
        language,
        'No scam signals were detected, but if you typed a password on an unfamiliar site or reused an important password, change it via the official app or website as a precaution.',
        'Mallattoon gowwoomsaa hin argamne; garuu of eeggannoof jecha icciitii weebsaayitii haaraa irratti galchite yoo jiraate karaa appii sirriitiin jijjiiri.'
      ),
      t(
        language,
        'Turn on two-factor authentication (2FA) and avoid reusing the same password across email, banking, and other accounts.',
        'Mirkaneessa sadarkaa lamaa (2FA) baniitii jecha icciitii tokko herrega hedduuf hin fayyadamin.'
      )
    );
  } else {
    if_shared_credentials.push(
      t(
        language,
        impersonatedBrand
          ? `Reset your real ${impersonatedBrand} password immediately through the official app or website—and change it on any other account using the same password.`
          : 'Reset the password immediately through the official app or website — and change it on any other account that used the same password.',
        impersonatedBrand
          ? `Karaa appii ykn weebsaayitii ${impersonatedBrand} sirriitiin jecha icciitii hatattamaan jijjiiri — herrega biraa jecha walfakkaatu qabus jijjiiri.`
          : 'Karaa appii ykn weebsaayitii sirriitiin jecha icciitii hatattamaan jijjiiri — herrega biraa jecha icciitii walfakkaatu fayyadamus jijjiiri.'
      ),
      t(
        language,
        'Log out / revoke all active sessions in your account security settings and enable two-factor authentication (2FA).',
        'Kallattii seensa herregaa (active sessions) hunda keessaa baasiitii mirkaneessa sadarkaa lamaa (2FA) bani.'
      ),
      t(
        language,
        hasPiiRequest || isJobOrScholarship
          ? 'If you shared a bank PIN, OTP, card number, or national ID photo, call your bank or mobile-money provider immediately to freeze the account and watch for identity misuse.'
          : 'If a bank PIN, card detail, or mobile-money OTP was shared, call your bank or mobile-money provider immediately to freeze the account or card.',
        hasPiiRequest || isJobOrScholarship
          ? 'Yoo PIN baankii, OTP, lakkoofsa kaardii, ykn waraqaa eenyummaa qoodde, herrega cufuuf hatattamaan baankii keetti bilbili.'
          : 'Yoo PIN baankii, odeeffannoo kaardii, ykn OTP maallaqa mobaayilaa qoodde, herrega ykn kaardii cufuuf hatattamaan baankii keetti bilbili.'
      )
    );
  }

  // Merge AI-tailored points gracefully (deduplicated, bounded)
  const mergeUnique = (
    aiList: string[] | undefined,
    fallbackList: string[],
    limit = 4
  ) => {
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

  // Order actions_if_already_affected dynamically by scenario/risk context
  const prioritizedRecovery =
    affectedScenario === 'paid_money'
      ? [
          ...advice_details.if_paid_money.slice(0, 2),
          advice_details.if_shared_credentials[0],
          advice_details.if_clicked_link[0],
        ]
      : affectedScenario === 'shared_credentials'
        ? [
            ...advice_details.if_shared_credentials.slice(0, 2),
            advice_details.if_paid_money[0],
            advice_details.if_clicked_link[0],
          ]
        : affectedScenario === 'clicked_link'
          ? [
              ...advice_details.if_clicked_link.slice(0, 2),
              advice_details.if_shared_credentials[0],
              advice_details.if_paid_money[0],
            ]
          : hasIrreversiblePay || hasUpfrontFee || isPayment || isInvestmentOrBusiness
            ? [
                advice_details.if_paid_money[0],
                advice_details.if_shared_credentials[0],
                advice_details.if_clicked_link[0],
              ]
            : hasCredentialRequest
              ? [
                  advice_details.if_shared_credentials[0],
                  advice_details.if_clicked_link[0],
                  advice_details.if_paid_money[0],
                ]
              : [
                  advice_details.if_clicked_link[0],
                  advice_details.if_paid_money[0],
                  advice_details.if_shared_credentials[0],
                ];

  const actions_if_already_affected = mergeUnique(
    aiAdvice?.actions_if_already_affected,
    prioritizedRecovery.filter(Boolean),
    4
  );

  return {
    advice_details,
    recommended_actions,
    actions_if_already_affected,
  };
}
