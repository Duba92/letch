import type { InputSubType, Language, RiskClassification } from '../types/letcheck';

export interface TranslationStrings {
  brand: string;
  slogan: string;
  nav: {
    beKnow: string;
    backToChecker: string;
  };
  beKnowPage: {
    title: string;
    subtitle: string;
  };
  hero: {
    heading: string;
    description: string;
    languageLabel: string;
  };
  checker: {
    title: string;
    subtitle: string;
    scopeSummary: string;
    universalLabel: string;
    universalPlaceholder: string;
    submitButton: string;
    checkingButton: string;
    checkingProgressNote: string;
    clearButton: string;
    sensitiveWarning: string;
    seeExampleToggle: string;
    hideExampleToggle: string;
    examplesInstruction: string;
    validationEmpty: string;
    detectedLabel: string;
    subTypes: Record<InputSubType, string>;
  };
  results: {
    classifications: Record<RiskClassification, { label: string; tagline: string }>;
    riskLevelLabel: string;
    checkedAtLabel: string;
    detectedTypeLabel: string;
    copyReport: string;
    copiedReport: string;
    copyFailedNote: string;
    startNewCheck: string;
    overallRiskTitle: string;
    whatFoundTitle: string;
    sourcesCheckedLabel: string;
    noExternalMatch: string;
    couldNotVerifyLabel: string;
    whyDangerousTitle: string;
    noDangerSigns: string;
    noDangerSignsIncomplete: string;
    riskRationaleLabel: string;
    whatToDoNextTitle: string;
    doNotTitle: string;
    doThisTitle: string;
    verifyTitle: string;
    affectedTitle: string;
    affectedSubtitle: string;
    affectedTabs: {
      clicked_link: string;
      paid_money: string;
      shared_credentials: string;
    };
    refreshAdviceButton: string;
    refreshingAdvice: string;
    adviceUpdatedNote: string;
    technicalDetailsToggle: string;
    privacyBannerTitle: string;
    privacyBannerBody: string;
  };
  howItWorks: {
    title: string;
    subtitle: string;
    steps: Array<{ num: string; title: string; body: string }>;
  };
  riskGuide: {
    title: string;
    subtitle: string;
    items: Array<{ status: RiskClassification; title: string; body: string }>;
  };
  privacySection: {
    title: string;
    subtitle: string;
    points: Array<{ title: string; body: string }>;
  };
  footer: {
    tagline: string;
    note: string;
  };
}

export const TRANSLATIONS: Record<Language, TranslationStrings> = {
  en: {
    brand: 'LetCheck',
    slogan: 'Check Before You Trust.',
    nav: {
      beKnow: 'Be Know',
      backToChecker: 'Back to Checker',
    },
    beKnowPage: {
      title: 'Be Know',
      subtitle:
        'Understand how LetCheck checks suspicious links and messages, what each risk level means, and how your privacy stays protected.',
    },
    hero: {
      heading: "Not sure it's safe? LetCheck it.",
      description:
        'Check suspicious links, online jobs, messages and money-making opportunities before you trust them.',
      languageLabel: 'Language',
    },
    checker: {
      title: 'What would you like to check?',
      subtitle:
        'Just paste it below. LetCheck automatically detects links, messages, jobs, investments, and payment requests.',
      scopeSummary: 'Checks: Web links · Jobs · Messages · Payments',
      universalLabel: 'Paste anything suspicious to check',
      universalPlaceholder:
        'Paste a suspicious link, message, job offer or payment request here...',
      submitButton: 'Check Now',
      checkingButton: 'Checking for safety signs...',
      checkingProgressNote:
        'Inspecting link structure without opening it, querying threat feeds, and reviewing scam signals...',
      clearButton: 'Clear',
      sensitiveWarning:
        'Wait: Your text looks like it contains a PIN, password, OTP, or card number. Please remove private secrets before checking.',
      seeExampleToggle: 'See an example',
      hideExampleToggle: 'Hide examples',
      examplesInstruction: 'Choose a sample below to test how LetCheck works:',
      validationEmpty:
        'Please paste a link, message, job offer, or payment request to check.',
      detectedLabel: 'Detected',
      subTypes: {
        website_url: 'Website URL',
        sms: 'Text / short message',
        whatsapp: 'WhatsApp message',
        telegram: 'Telegram message',
        email: 'Email message',
        online_job: 'Online job offer',
        remote_work: 'Remote job offer',
        freelance_offer: 'Freelance opportunity',
        scholarship: 'Scholarship opportunity',
        investment_offer: 'Investment offer',
        online_business: 'Online business opportunity',
        payment_request: 'Payment request',
        other_opportunity: 'General message or text',
      },
    },
    results: {
      classifications: {
        MALICIOUS: {
          label: 'MALICIOUS',
          tagline: 'Danger confirmed. Do not click, reply, or send any money.',
        },
        SUSPICIOUS: {
          label: 'SUSPICIOUS',
          tagline:
            'Warning signs found. Be very careful and verify independently before acting.',
        },
        'NO KNOWN THREAT': {
          label: 'NO KNOWN THREAT',
          tagline:
            'No known danger found in completed checks, but still stay cautious.',
        },
        UNKNOWN: {
          label: 'UNKNOWN',
          tagline:
            'Could not verify safely because required checks could not finish or details were missing.',
        },
      },
      riskLevelLabel: 'Risk level',
      checkedAtLabel: 'Checked',
      detectedTypeLabel: 'Detected',
      copyReport: 'Copy Report',
      copiedReport: 'Copied',
      copyFailedNote: 'Clipboard blocked here — please select and copy the text manually.',
      startNewCheck: 'Start New Check',
      overallRiskTitle: 'Overall risk',
      whatFoundTitle: 'What LetCheck found',
      sourcesCheckedLabel: 'Sources checked',
      noExternalMatch:
        'No outside safety database returned a confirmed match for this text.',
      couldNotVerifyLabel: 'What could not be verified automatically:',
      whyDangerousTitle: 'Why it may be dangerous',
      noDangerSigns:
        'No strong scam warning signs were found in the completed checks.',
      noDangerSignsIncomplete:
        'Required analysis could not finish completely, so LetCheck cannot confirm that warning signs are absent.',
      riskRationaleLabel: 'Why this result was assigned',
      whatToDoNextTitle: 'What you should do next',
      doNotTitle: 'Do NOT do this',
      doThisTitle: 'Do this instead',
      verifyTitle: 'How to double-check it yourself',
      affectedTitle: 'Already clicked, paid, or shared information?',
      affectedSubtitle:
        'Pick what happened to see clear steps you can take right now.',
      affectedTabs: {
        clicked_link: 'I clicked a link',
        paid_money: 'I already paid money',
        shared_credentials: 'I shared a password, PIN, or OTP',
      },
      refreshAdviceButton: 'Tailor steps to my situation',
      refreshingAdvice: 'Updating steps...',
      adviceUpdatedNote: 'Steps updated for your situation.',
      technicalDetailsToggle: 'Show technical check details',
      privacyBannerTitle: 'Private details masked',
      privacyBannerBody:
        'Your text appeared to include a secret code or card-like number. It was hidden before checking and is never saved.',
    },
    howItWorks: {
      title: 'Simple Safety Checks in Seconds',
      subtitle:
        'You do not need technical knowledge. Just paste what you received and get clear next steps.',
      steps: [
        {
          num: '01',
          title: 'Paste Anything Suspicious',
          body: 'Drop in a website link, WhatsApp or SMS message, job offer, freelance gig, investment pitch, or payment request.',
        },
        {
          num: '02',
          title: 'Automatic Scam & Link Checks',
          body: 'LetCheck inspects web addresses without opening them, checks live phishing lists, and looks for upfront fees, OTP traps, and urgency pressure.',
        },
        {
          num: '03',
          title: 'Clear Plain-Language Advice',
          body: 'See what was verified, why something looks risky, and exactly what to do next—even if you already clicked or paid.',
        },
      ],
    },
    riskGuide: {
      title: 'What the Four Risk Results Mean',
      subtitle:
        'LetCheck never guesses certainty. Every check ends with one clear status.',
      items: [
        {
          status: 'MALICIOUS',
          title: 'Malicious',
          body: 'A trusted safety database confirmed this link or sender is linked to scams or harmful pages.',
        },
        {
          status: 'SUSPICIOUS',
          title: 'Suspicious',
          body: 'Clear warning signs were found, such as upfront job fees, requests for OTP codes, or lookalike websites.',
        },
        {
          status: 'NO KNOWN THREAT',
          title: 'No Known Threat',
          body: 'Completed checks found no listed danger. Still be careful—brand-new scams may not be reported yet.',
        },
        {
          status: 'UNKNOWN',
          title: 'Unknown',
          body: 'Not enough information was provided, or external safety checks could not be completed.',
        },
      ],
    },
    privacySection: {
      title: 'Built to Protect Your Privacy',
      subtitle:
        'Check suspicious offers safely without creating an account or exposing your device.',
      points: [
        {
          title: 'Suspicious Links Are Never Opened',
          body: 'LetCheck checks web addresses safely without ever visiting the website.',
        },
        {
          title: 'No Account or Saved History',
          body: 'Everything is checked immediately without sign-up and is not stored in a database.',
        },
        {
          title: 'Honest About What Is Unverified',
          body: 'If something cannot be confirmed automatically, LetCheck tells you clearly instead of guessing.',
        },
      ],
    },
    footer: {
      tagline: 'LetCheck — Check Before You Trust.',
      note: 'Independent safety advice. Never share passwords, PINs, or OTP codes with anyone.',
    },
  },
  om: {
    brand: 'LetCheck',
    slogan: 'Osoo Hin Amanin Dura Sakatta’i.',
    nav: {
      beKnow: 'Be Know',
      backToChecker: 'Gara Sakatta’iinsaatti Deebi’i',
    },
    beKnowPage: {
      title: 'Be Know',
      subtitle:
        'Akkaataa LetCheck linkii fi ergaawwan shakkisiisoo itti qoratu, hiika sadarkaa balaa, fi akkamitti iccitiin kee eegamu hubadhu.',
    },
    hero: {
      heading: 'Nageenya isaa shakkitee? LetCheckiin sakatta’i.',
      description:
        'Linkiiwwan shakkisiisoo, hojii toora interneetii, ergaawwan fi carraawwan maallaqaa osoo hin amanin dura qoradhu.',
      languageLabel: 'Afaan',
    },
    checker: {
      title: 'Maal sakatta’uu barbaadda?',
      subtitle:
        'Armaan gaditti maxxansi qofa. LetCheck linkii, ergaa, hojii, invastimantii, ykn gaaffii kaffaltii ofumaan adda baasa.',
      scopeSummary: 'Sakatta’a: Linkii · Hojii · Ergaa · Kaffaltii',
      universalLabel: 'Waan shakkisiisaa kamiyyuu asitti maxxansi',
      universalPlaceholder:
        'Linkii shakkisiisaa, ergaa, carraa hojii ykn gaaffii kaffaltii asitti maxxansi...',
      submitButton: 'Amma Sakatta’i',
      checkingButton: 'Mallattoolee balaa qorachaa jira...',
      checkingProgressNote:
        'Caasaa linkii osoo hin banin, kuusaa ragaa balaa alaa, fi mallattoolee gowwoomsaa qorachaa jira...',
      clearButton: 'Haqi',
      sensitiveWarning:
        'Dhaabbadhu: Barreeffamni kee PIN, jecha icciitii, OTP ykn lakkoofsa kaardii fakkaata. Osoo hin qoratin dura haqi.',
      seeExampleToggle: 'Fakkeenya ilaali',
      hideExampleToggle: 'Fakkeenya dhoksi',
      examplesInstruction: 'Akkaataa LetCheck hojjetu ilaaluuf fakkeenya tokko filadhu:',
      validationEmpty:
        'Mee linkii, ergaa, carraa hojii, ykn gaaffii kaffaltii sakatta’amu maxxansi.',
      detectedLabel: 'Gosa argame',
      subTypes: {
        website_url: 'Linkii weebsaayitii',
        sms: 'Ergaa gabaabaa',
        whatsapp: 'Ergaa WhatsApp',
        telegram: 'Ergaa Telegram',
        email: 'Imeelii',
        online_job: 'Carraa hojii interneetii',
        remote_work: 'Carraa hojii fagoo',
        freelance_offer: 'Carraa Freelance',
        scholarship: 'Carraa barumsaa',
        investment_offer: 'Affeerraa invastimantii',
        online_business: 'Carraa daldalaa',
        payment_request: 'Gaaffii kaffaltii',
        other_opportunity: 'Barreeffama waliigalaa',
      },
    },
    results: {
      classifications: {
        MALICIOUS: {
          label: 'MALICIOUS',
          tagline: 'Balaan mirkanaa’eera. Hin tuqin, deebii hin kennin, maallaqas hin ergin.',
        },
        SUSPICIOUS: {
          label: 'SUSPICIOUS',
          tagline:
            'Mallattoon balaa argameera. Osoo hin mirkaneeffatin tarkaanfii hin fudhatin.',
        },
        'NO KNOWN THREAT': {
          label: 'NO KNOWN THREAT',
          tagline:
            'Qorannoo xumurame keessatti balaan hin argamne, garuu ammas of eeggannoo godhi.',
        },
        UNKNOWN: {
          label: 'UNKNOWN',
          tagline:
            'Ragaan gahaan waan hin jirreef ykn qorannoon alaa waan hin xumuramneef mirkanaa’uu hin dandeenye.',
        },
      },
      riskLevelLabel: 'Sadarkaa balaa',
      checkedAtLabel: 'Yeroo qorannoo',
      detectedTypeLabel: 'Gosa argame',
      copyReport: 'Gabaasa Garagalchi',
      copiedReport: 'Garagalfameera',
      copyFailedNote: 'Garagalchuun otomaatikii hin danda’amne; harkaan garagalchi.',
      startNewCheck: 'Qorannoo Haaraa Jalqabi',
      overallRiskTitle: 'Balaa waliigalaa',
      whatFoundTitle: 'Waan LetCheck argate',
      sourcesCheckedLabel: 'Maddoota qorataman',
      noExternalMatch:
        'Kuusaan ragaa nageenyaa alaa barreeffama kana irratti balaa galmaa’e hin arganne.',
      couldNotVerifyLabel: 'Waan otomaatikiin mirkanaa’uu hin dandeenye:',
      whyDangerousTitle: 'Maaliif balaa qabaachuu danda’a',
      noDangerSigns:
        'Qorannoo xumurame keessatti mallattoon gowwoomsaa cimaan hin argamne.',
      noDangerSignsIncomplete:
        'Qorannoon barbaachisaan guutummaatti waan hin xumuramneef mallattoon balaa hin jiru jechuun hin danda’amu.',
      riskRationaleLabel: 'Maaliif bu’aan kun kenname',
      whatToDoNextTitle: 'Waan itti aansee gochuu qabdu',
      doNotTitle: 'Kana hin godhin',
      doThisTitle: 'Kana godhi',
      verifyTitle: 'Akkamitti ofiin mirkaneeffatta',
      affectedTitle: 'Duraan linkii tuqxee, kaffaltee, ykn odeeffannoo qooddeettaa?',
      affectedSubtitle:
        'Tarkaanfii hatattamaa fudhachuu qabdu ilaaluuf waan sirra gahe filadhu.',
      affectedTabs: {
        clicked_link: 'Linkii tuqeera',
        paid_money: 'Maallaqa kaffaleera',
        shared_credentials: 'Jecha icciitii, PIN ykn OTP qoodeera',
      },
      refreshAdviceButton: 'Gorsa haala kootiif qopheessi',
      refreshingAdvice: 'Haalaan qopheessaa jira...',
      adviceUpdatedNote: 'Tarkaanfiiwwan haala filatteef qophaa’an.',
      technicalDetailsToggle: 'Bal’ina qorannoo teeknikaa agarsiisi',
      privacyBannerTitle: 'Odeeffannoon cimaan dhokfameera',
      privacyBannerBody:
        'Galteen kee koodii icciitii ykn lakkoofsa kaardii fakkaata ture. Qorannoo dura dhokfameera; hin kuufamus.',
    },
    howItWorks: {
      title: 'Sakatta’insa Nageenyaa Salphaa Sekondii Keessatti',
      subtitle:
        'Beekumsi teeknikaa hin barbaachisu. Waan sitti dhufe maxxansiitii gorsa ifaa argadhu.',
      steps: [
        {
          num: '01',
          title: 'Waan Shakkisiisaa Kamiyyuu Maxxansi',
          body: 'Linkii, ergaa WhatsApp ykn SMS, carraa hojii, freelance, invastimantii, ykn gaaffii kaffaltii bakka tokkotti galchi.',
        },
        {
          num: '02',
          title: 'Qorannoo Balaa Otomaatikii',
          body: 'LetCheck linkii osoo hin banin qorata, kuusaa balaa sakatta’a, akkasumas kaffaltii duraa fi saamicha OTP adda baasa.',
        },
        {
          num: '03',
          title: 'Gorsa Afaan Salphaan',
          body: 'Waan mirkanaa’e, maaliif akka shakkisiisu, fi yoo duraan tuqxe ykn kaffalte maal gochuu akka qabdu sitti hima.',
        },
      ],
    },
    riskGuide: {
      title: 'Hiika Sadarkaalee Balaa Afran',
      subtitle:
        'LetCheck hin tilmaamu. Qorannoon hundi bu’aa ifaa tokko siif kenna.',
      items: [
        {
          status: 'MALICIOUS',
          title: 'Malicious (Balaa Mirkanaa’e)',
          body: 'Maddi ragaa nageenyaa amanamaan linkiin ykn ergaan kun gowwoomsaa wajjin wal qabachuu mirkaneesseera.',
        },
        {
          status: 'SUSPICIOUS',
          title: 'Suspicious (Shakkisiisaa)',
          body: 'Mallattooleen balaa ifaan argamaniiru — akka kaffaltii hojii duraa, gaaffii OTP, ykn weebsaayitii fakkeessaa.',
        },
        {
          status: 'NO KNOWN THREAT',
          title: 'No Known Threat (Balaan Hin Argamne)',
          body: 'Qorannoo xumurame keessatti balaan hin argamne. Ta’us of eeggannoo godhi — gowwoomsaan haaraan hin gabaafamne jiraachuu danda’a.',
        },
        {
          status: 'UNKNOWN',
          title: 'Unknown (Hin Beekamu)',
          body: 'Ragaan gahaan hin kennamne ykn qorannoon nageenyaa alaa xumuramuu hin dandeenye.',
        },
      ],
    },
    privacySection: {
      title: 'Icciitii Kee Eeguuf Kan Ijaarame',
      subtitle:
        'Herrega osoo hin banin carraawwan shakkisiisoo sodaa malee sakatta’i.',
      points: [
        {
          title: 'Linkiiwwan Matumaa Hin Banaman',
          body: 'LetCheck weebsaayitii shakkisiisaa osoo hin daawwatin teessoo qofa qorata.',
        },
        {
          title: 'Galmee fi Seenaa Hin Qabu',
          body: 'Galmeen hin barbaachisu. Wanti galchitu kuusaa keessa hin taa’u.',
        },
        {
          title: 'Waan Hin Mirkanaa’in Ifatti Hima',
          body: 'Yoo wanti tokko otomaatikiin mirkanaa’uu baate, LetCheck tilmaamuu mannaa ifatti sitti hima.',
        },
      ],
    },
    footer: {
      tagline: 'LetCheck — Osoo Hin Amanin Dura Sakatta’i.',
      note: 'Gorsa nageenyaa walabaa. Jecha icciitii, PIN, ykn koodii OTP eenyuufiyyuu hin qoodin.',
    },
  },
};
