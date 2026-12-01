import type {
  AnalysisSourceItem,
  InputSubType,
  Language,
  RiskClassification,
  RiskLevel,
  ThreatIntelCheckResult,
  UrlAnalysisSummary,
} from '../../src/types/letcheck.ts';
import type { DeterministicSignal } from './contentSignals.ts';

export interface RiskEngineInput {
  mode: 'url' | 'text';
  subType: InputSubType;
  language: Language;
  rawTextLength: number;
  urlAnalyses: UrlAnalysisSummary[];
  threatIntelResults: ThreatIntelCheckResult[];
  deterministicSignals: DeterministicSignal[];
  aiSignals: string[];
  aiAvailable: boolean;
  aiErrorReason?: string;
  isNonTransactionalText?: boolean;
}

export interface RiskEngineDecision {
  status: RiskClassification;
  risk_level: RiskLevel;
  risk_rationale: string;
  analysis_mode: 'full' | 'partial_verification' | 'limited_local';
  verified_evidence: string[];
  suspicious_indicators: string[];
  unverified_information: string[];
  sources: AnalysisSourceItem[];
}

const DNS_PROVIDER_NAME = 'Google Public DNS Lookup';

function t(lang: Language, en: string, om: string): string {
  return lang === 'om' ? om : en;
}

function mapThreatResultToSource(
  item: ThreatIntelCheckResult
): AnalysisSourceItem {
  if (item.status === 'threat_found') {
    return {
      name: item.provider,
      type: 'threat_intel',
      status: 'threat_found',
      verdictLabel: 'MATCH',
      checkedAt: item.checkedAt,
      note: item.details,
    };
  }
  if (item.status === 'checked_clean') {
    return {
      name: item.provider,
      type: 'threat_intel',
      status: 'checked',
      verdictLabel: item.provider === DNS_PROVIDER_NAME ? 'CHECKED' : 'NO MATCH',
      checkedAt: item.checkedAt,
      note: item.details,
    };
  }
  if (item.status === 'not_checked' || item.status === 'skipped') {
    return {
      name: item.provider,
      type: 'threat_intel',
      status: 'not_checked',
      verdictLabel: 'NOT CHECKED',
      checkedAt: item.checkedAt,
      note: item.details,
    };
  }
  if (item.status === 'unavailable') {
    return {
      name: item.provider,
      type: 'threat_intel',
      status: 'unavailable',
      verdictLabel: 'UNAVAILABLE',
      checkedAt: item.checkedAt,
      note: item.details,
    };
  }
  return {
    name: item.provider,
    type: 'threat_intel',
    status: 'failed',
    verdictLabel: 'ERROR',
    checkedAt: item.checkedAt,
    note: item.details,
  };
}

export function evaluateRisk(input: RiskEngineInput): RiskEngineDecision {
  const {
    mode,
    language,
    rawTextLength,
    urlAnalyses,
    threatIntelResults,
    deterministicSignals,
    aiSignals,
    aiAvailable,
    aiErrorReason,
    isNonTransactionalText = false,
  } = input;

  const nowIso = new Date().toISOString();
  const verified_evidence: string[] = [];
  const suspicious_indicators: string[] = [];
  const unverified_information: string[] = [];
  const sources: AnalysisSourceItem[] = [];

  // 1. Collect URL structural findings & invalid/reserved URL notes
  const validUrls = urlAnalyses.filter((u) => u.isValidPublicUrl);
  const invalidUrls = urlAnalyses.filter((u) => !u.isValidPublicUrl);
  const allReservedDomains =
    validUrls.length > 0 && validUrls.every((u) => Boolean(u.isReservedDomain));

  let criticalUrlFindingCount = 0;
  let highUrlFindingCount = 0;
  let mediumUrlFindingCount = 0;
  let lowUrlFindingCount = 0;

  for (const url of urlAnalyses) {
    if (!url.isValidPublicUrl && url.validationError) {
      unverified_information.push(url.validationError);
    }
    if (url.isValidPublicUrl && url.registeredDomain) {
      verified_evidence.push(
        t(
          language,
          `Parsed domain structure: hostname "${url.hostname}", registered domain "${url.registeredDomain}"${url.subdomain ? `, subdomain "${url.subdomain}"` : ''}.`,
          `Caasaa doomeenii qorame: hostname "${url.hostname}", doomeenii galmaa’e "${url.registeredDomain}".`
        )
      );
    }
    for (const f of url.findings) {
      const label = `${f.title}: ${f.detail}`;
      if (f.severity === 'info') {
        if (
          f.code === 'RESERVED_EXAMPLE_DOMAIN' ||
          f.code === 'EXAMPLE_DOMAIN_BRAND_REFERENCE'
        ) {
          verified_evidence.push(label);
        } else {
          // Transport security notes (like unencrypted HTTP) go into unverified/notes or non-phishing warnings
          unverified_information.push(label);
        }
        continue;
      }

      suspicious_indicators.push(label);
      if (f.severity === 'critical') criticalUrlFindingCount++;
      else if (f.severity === 'high') highUrlFindingCount++;
      else if (f.severity === 'medium') mediumUrlFindingCount++;
      else lowUrlFindingCount++;
    }
  }

  sources.push({
    name: 'LetCheck URL & Domain Structure Analyzer (PSL)',
    type: 'url_analyzer',
    status: 'checked',
    verdictLabel: 'CHECKED',
    checkedAt: nowIso,
    note:
      urlAnalyses.length > 0
        ? t(
            language,
            `Inspected ${urlAnalyses.length} link(s) locally with Public Suffix List domain parsing without visiting or crawling them.`,
            `Linkii ${urlAnalyses.length} osoo hin banin naannoo keessatti Public Suffix List fayyadamuun qorame.`
          )
        : t(
            language,
            'No web links were present in the submitted content.',
            'Barreeffama ergame keessa linkiin weebii hin turre.'
          ),
  });

  // 2. Collect Threat Intel & DNS results (separating DNS infrastructure from threat feeds)
  const threatMatches = threatIntelResults.filter(
    (r) => r.status === 'threat_found'
  );
  const cleanChecks = threatIntelResults.filter(
    (r) => r.status === 'checked_clean'
  );
  const notCheckedResults = threatIntelResults.filter(
    (r) => r.status === 'not_checked' || r.status === 'skipped'
  );
  const unavailableOrErrorChecks = threatIntelResults.filter(
    (r) => r.status === 'unavailable' || r.status === 'error'
  );

  // Actual phishing/malware threat feeds (excludes DNS lookup)
  const threatFeedResults = threatIntelResults.filter(
    (r) => r.provider !== DNS_PROVIDER_NAME
  );
  const threatFeedMatches = threatFeedResults.filter(
    (r) => r.status === 'threat_found'
  );
  const threatFeedClean = threatFeedResults.filter(
    (r) => r.status === 'checked_clean'
  );
  const threatFeedFailedOrUnavail = threatFeedResults.filter(
    (r) => r.status === 'unavailable' || r.status === 'error'
  );

  for (const item of threatIntelResults) {
    sources.push(mapThreatResultToSource(item));
  }

  for (const match of threatMatches) {
    verified_evidence.push(
      t(
        language,
        `${match.provider} [MATCH at ${match.checkedAt}]: flagged "${match.target}" (${match.threatTypes.join(', ')}).`,
        `${match.provider} [MATCH]: "${match.target}" irratti balaa mirkaneesse (${match.threatTypes.join(', ')}).`
      )
    );
  }

  for (const clean of cleanChecks) {
    if (clean.threatTypes.includes('DNS_NXDOMAIN')) {
      mediumUrlFindingCount++;
      suspicious_indicators.push(clean.details);
    } else if (clean.threatTypes.includes('DNS_PRIVATE_IP_RESOLUTION')) {
      highUrlFindingCount++;
      suspicious_indicators.push(clean.details);
    } else if (clean.threatTypes.includes('DNS_NOERROR_EMPTY')) {
      unverified_information.push(clean.details);
    }

    verified_evidence.push(
      t(
        language,
        `${clean.provider} [${clean.provider === DNS_PROVIDER_NAME ? 'CHECKED' : 'NO MATCH'}]: ${clean.details}`,
        `${clean.provider}: ${clean.details}`
      )
    );
  }

  for (const skipped of notCheckedResults) {
    unverified_information.push(
      t(
        language,
        `${skipped.provider} [NOT CHECKED]: ${skipped.details}`,
        `${skipped.provider} [HIN QORATAMNE]: ${skipped.details}`
      )
    );
  }

  for (const unavail of unavailableOrErrorChecks) {
    unverified_information.push(
      t(
        language,
        `${unavail.provider} [${unavail.status === 'unavailable' ? 'UNAVAILABLE' : 'ERROR'}]: could not verify "${unavail.target}" — ${unavail.details}`,
        `${unavail.provider}: "${unavail.target}" mirkaneessuu hin dandeenye — ${unavail.details}`
      )
    );
  }

  // 3. Collect Deterministic Content Signals + AI Extracted Indicators
  let criticalContentCount = 0;
  let highContentCount = 0;
  let mediumContentCount = 0;
  let lowContentCount = 0;

  if (mode === 'text') {
    for (const sig of deterministicSignals) {
      if (sig.severity === 'info') {
        // Weak contextual note (e.g. generic greeting) — not a suspicious indicator by itself
        unverified_information.push(sig.message);
        continue;
      }

      suspicious_indicators.push(sig.message);
      if (sig.severity === 'critical') criticalContentCount++;
      else if (sig.severity === 'high') highContentCount++;
      else if (sig.severity === 'medium') mediumContentCount++;
      else lowContentCount++;
    }

    sources.push({
      name: 'LetCheck Scam Pattern Engine',
      type: 'content_engine',
      status: 'checked',
      verdictLabel: 'CHECKED',
      checkedAt: nowIso,
      note: t(
        language,
        'Scanned text locally for advance-fee traps, credential requests, unrealistic job promises, injection payloads, and high-risk payment demands.',
        'Barreeffamni mallattoolee kaffaltii duraa, saamicha OTP/PIN, waadaa hojii sobaa, fi karaa kaffaltii balaa qabuuf qorame.'
      ),
    });
  }

  let meaningfulAiSignalsCount = 0;
  for (const aiSignal of aiSignals) {
    const trimmed = aiSignal.trim();
    if (
      trimmed &&
      !suspicious_indicators.some(
        (existing) => existing.toLowerCase() === trimmed.toLowerCase()
      )
    ) {
      suspicious_indicators.push(trimmed);
      meaningfulAiSignalsCount++;
    }
  }

  sources.push({
    name: 'Gemini Structured Analysis',
    type: 'ai_interpreter',
    status: aiAvailable ? 'checked' : 'unavailable',
    verdictLabel: aiAvailable ? 'CHECKED' : 'UNAVAILABLE',
    checkedAt: nowIso,
    note: aiAvailable
      ? t(
          language,
          'Interpreted submitted content and verified backend signals into structured explanations and practical guidance.',
          'Barreeffama ergamee fi argannoowwan qorannoo gara gorsaa fi mallattoolee ifaatti hiike.'
        )
      : t(
          language,
          `AI interpretation was unavailable${aiErrorReason ? ` (${aiErrorReason})` : ''}; deterministic rules and available threat intelligence ran instead.`,
          'Hiikni AI yeroof hin argamne; bu’aan kun qorannoo teeknikaa naannoo fi ragaa jiru irratti hundaa’a.'
        ),
  });

  // Always disclose what cannot be verified automatically
  if (mode === 'text') {
    if (isNonTransactionalText && validUrls.length === 0) {
      unverified_information.push(
        t(
          language,
          'General text contains no web links, payment instructions, or organizational claims to verify.',
          'Barreeffamni waliigalaa kun linkii weebii, ajaja kaffaltii, ykn himannaa dhaabbataa mirkaneeffamu hin qabu.'
        )
      );
    } else {
      unverified_information.push(
        t(
          language,
          'LetCheck does not verify business registration records, government licenses, or whether the sender truly belongs to the named organization.',
          'LetCheck galmee daldalaa, hayyama mootummaa, ykn ergaan sun dhugumaan dhaabbata maqaan isaa dhahame irraa ta’uu isaa hin mirkaneessu.'
        )
      );
    }
  }
  if (validUrls.length > 0 && !allReservedDomains) {
    unverified_information.push(
      t(
        language,
        'LetCheck never visits or crawls submitted links, so live webpage content, hidden forms, and brand-new scam pages may not appear in reputation databases yet.',
        'LetCheck linkiiwwan ergaman kallattiin hin banu; kanaaf qabiyyeen fuula weebii ykn fuulli sobaa haaraan kuusaa ragaa keessa jiraachuu dhiisuu danda’a.'
      )
    );
  }

  // 4. Transparent Deterministic Classification Logic
  const totalSuspiciousWeight =
    criticalUrlFindingCount * 3 +
    highUrlFindingCount * 2 +
    mediumUrlFindingCount * 2 +
    lowUrlFindingCount * 1 +
    criticalContentCount * 3 +
    highContentCount * 2 +
    mediumContentCount * 2 +
    lowContentCount * 1 +
    (meaningfulAiSignalsCount >= 2 ? 2 : meaningfulAiSignalsCount);

  const actionableIndicatorCount =
    criticalUrlFindingCount +
    highUrlFindingCount +
    mediumUrlFindingCount +
    lowUrlFindingCount +
    criticalContentCount +
    highContentCount +
    mediumContentCount +
    lowContentCount +
    meaningfulAiSignalsCount;

  const hasStrongNonLowIndicator =
    criticalUrlFindingCount > 0 ||
    highUrlFindingCount > 0 ||
    mediumUrlFindingCount > 0 ||
    criticalContentCount > 0 ||
    highContentCount > 0 ||
    mediumContentCount > 0;

  let status: RiskClassification = 'UNKNOWN';
  let risk_level: RiskLevel = 'UNKNOWN';
  let risk_rationale = '';

  if (threatMatches.length > 0) {
    status = 'MALICIOUS';
    risk_level = 'CRITICAL';
    risk_rationale = t(
      language,
      `Assigned MALICIOUS (CRITICAL) because ${threatMatches.length} trusted threat-intelligence source(s) returned a confirmed threat match (${threatMatches.map((m) => m.provider).join(', ')}).`,
      `Sadarkaan MALICIOUS (CRITICAL) kenname sababiin isaas maddi ragaa balaa amanamaan (${threatMatches.map((m) => m.provider).join(', ')}) balaa mirkaneesseera.`
    );
  } else if (mode === 'url' && validUrls.length === 0 && invalidUrls.length > 0) {
    if (criticalUrlFindingCount > 0) {
      status = 'SUSPICIOUS';
      risk_level = 'HIGH';
      risk_rationale = t(
        language,
        'Assigned SUSPICIOUS (HIGH) because the input uses a dangerous non-web scheme (such as javascript:, data:, or file:) capable of executing scripts or accessing local files.',
        'Sadarkaan SUSPICIOUS (HIGH) kenname sababiin isaas sarara iskiriipitii ykn faayila keessaa balaa qabu fayyadama.'
      );
    } else {
      status = 'UNKNOWN';
      risk_level = 'UNKNOWN';
      risk_rationale = t(
        language,
        'Assigned UNKNOWN because the input could not be parsed as a valid public website URL or points to a private/internal address.',
        'Sadarkaan UNKNOWN kenname sababiin isaas galteen kun gara teessoo weebsaayitii uummataa sirriitti hiikamuu hin dandeenye.'
      );
    }
  } else if (mode === 'url' && allReservedDomains && totalSuspiciousWeight < 2) {
    status = 'UNKNOWN';
    risk_level = 'UNKNOWN';
    risk_rationale = t(
      language,
      'Assigned UNKNOWN because the address uses an IANA-reserved example or test domain (such as example.com) rather than a live public website. Any brand terms in this address do not indicate a live phishing site.',
      'Sadarkaan UNKNOWN kenname sababiin isaas teessoon kun doomeenii fakkeenyaa ykn qorannoo addatti qabame (akka example.com) malee weebsaayitii dhugaa miti.'
    );
  } else if (
    criticalUrlFindingCount >= 1 ||
    criticalContentCount >= 1 ||
    highUrlFindingCount >= 1 ||
    highContentCount >= 1 ||
    totalSuspiciousWeight >= 2 ||
    (actionableIndicatorCount >= 2 && hasStrongNonLowIndicator)
  ) {
    status = 'SUSPICIOUS';
    if (
      criticalUrlFindingCount > 0 ||
      criticalContentCount > 0 ||
      totalSuspiciousWeight >= 4 ||
      highUrlFindingCount + highContentCount >= 2
    ) {
      risk_level = 'HIGH';
      risk_rationale = t(
        language,
        `Assigned SUSPICIOUS (HIGH) because ${actionableIndicatorCount} strong heuristic or structural warning indicator(s) were detected (such as upfront fees, credential requests, script injection, or multiple high-risk domain signals).`,
        `Sadarkaan SUSPICIOUS (HIGH) kenname sababiin isaas mallattooleen balaa cimaan ${actionableIndicatorCount} argamaniiru.`
      );
    } else {
      risk_level = 'MEDIUM';
      risk_rationale = t(
        language,
        `Assigned SUSPICIOUS (MEDIUM) because ${actionableIndicatorCount} meaningful suspicious indicator(s) were detected without a confirmed external threat-database match.`,
        `Sadarkaan SUSPICIOUS (MEDIUM) kenname sababiin isaas mallattooleen shakkisiisoo ${actionableIndicatorCount} osoo kuusaa ragaa alaa keessatti hin mirkanaa’in argamaniiru.`
      );
    }
  } else if (mode === 'url') {
    if (threatFeedClean.length >= 1) {
      status = 'NO KNOWN THREAT';
      risk_level = 'LOW';
      risk_rationale = t(
        language,
        `Assigned NO KNOWN THREAT (LOW) because ${threatFeedClean.length} external threat-intelligence feed(s) checked returned NO MATCH and no strong structural phishing signals were found. Remember: NO KNOWN THREAT is not a guarantee of safety.`,
        `Sadarkaan NO KNOWN THREAT (LOW) kenname sababiin isaas kuusaan ragaa balaa alaa ${threatFeedClean.length} balaa hin arganne; garuu kun wabii guutuu miti.`
      );
    } else {
      status = 'UNKNOWN';
      risk_level = 'UNKNOWN';
      unverified_information.unshift(
        t(
          language,
          'Required external threat-intelligence feeds timed out, failed, or were unavailable, so URL reputation could not be verified.',
          'Kuusaawwan ragaa balaa alaa barbaachisan yeroo keessatti deebii kennuu waan dadhabaniif ykn waan hin argamneef nageenyi linkichaa mirkanaa’uu hin dandeenye.'
        )
      );
      risk_rationale = t(
        language,
        'Assigned UNKNOWN because required external threat-intelligence feeds failed, timed out, or were unavailable. DNS resolution alone does not verify a site is safe from scams.',
        'Sadarkaan UNKNOWN kenname sababiin isaas tajaajilli qorannoo balaa alaa kufuu ykn yeroo darbuu isaatiini.'
      );
    }
  } else {
    // mode === 'text'
    if (isNonTransactionalText && validUrls.length === 0 && meaningfulAiSignalsCount === 0) {
      status = 'NO KNOWN THREAT';
      risk_level = 'LOW';
      risk_rationale = t(
        language,
        'Assigned NO KNOWN THREAT (LOW) because the text appears to be ordinary non-transactional communication (such as general advice, a greeting, or a blessing) with no links, payment requests, or scam indicators.',
        'Sadarkaan NO KNOWN THREAT (LOW) kenname sababiin isaas barreeffamni kun ergaa idilee (akka gorsaa ykn eebbaa) linkii fi gaaffii kaffaltii hin qabne waan ta’eef.'
      );
    } else if (rawTextLength < 15 || !aiAvailable) {
      status = 'UNKNOWN';
      risk_level = 'UNKNOWN';
      if (rawTextLength < 15) {
        unverified_information.unshift(
          t(
            language,
            'The submitted text is too short to evaluate reliably.',
            'Barreeffamni ergame qorannoo amansiisaa geggeessuuf baay’ee gabaabaa dha.'
          )
        );
        risk_rationale = t(
          language,
          'Assigned UNKNOWN because the submission is too brief to distinguish legitimate context from a scam reliably.',
          'Sadarkaan UNKNOWN kenname sababiin isaas barreeffamni ergame baay’ee gabaabaa waan ta’eef.'
        );
      } else {
        unverified_information.unshift(
          t(
            language,
            'Language and context analysis could not be completed because the AI interpreter was unavailable; deterministic rules found no strong scam patterns, so safety remains unverified.',
            'Qorannoon qabiyyee tajaajila AI dhabamuu irraa kan ka’e xumuramuu hin dandeenye; mallattoon cimaan naannoo keessatti hin argamne garuu nageenyi hin mirkanoofne.'
          )
        );
        risk_rationale = t(
          language,
          'Assigned UNKNOWN because the AI context interpreter was unavailable and deterministic rules alone cannot prove an ambiguous message is legitimate.',
          'Sadarkaan UNKNOWN kenname sababiin isaas tajaajilli AI waan hin argamneef qorannoon guutuu xumuramuu hin dandeenye.'
        );
      }
    } else if (
      validUrls.length > 0 &&
      !allReservedDomains &&
      threatFeedResults.length > 0 &&
      threatFeedClean.length === 0 &&
      threatFeedMatches.length === 0
    ) {
      status = 'UNKNOWN';
      risk_level = 'UNKNOWN';
      unverified_information.unshift(
        t(
          language,
          'This message contains a link whose threat-intelligence reputation could not be verified.',
          'Ergaan kun linkii nageenyi isaa kuusaa ragaa balaa alaa irraa hin mirkanoofne of keessaa qaba.'
        )
      );
      risk_rationale = t(
        language,
        'Assigned UNKNOWN because the embedded URL could not be verified by external threat-intelligence feeds.',
        'Sadarkaan UNKNOWN kenname sababiin isaas linkiin ergaa keessa jiru kuusaa ragaa balaa alaa irraa hin mirkanoofne.'
      );
    } else {
      status = 'NO KNOWN THREAT';
      risk_level = 'LOW';
      risk_rationale = t(
        language,
        'Assigned NO KNOWN THREAT (LOW) because deterministic scam checks, AI context review, and any available link checks found no strong fraud indicators. Remember: this does not verify the sender is authentic.',
        'Sadarkaan NO KNOWN THREAT (LOW) kenname sababiin isaas qorannoon godhame mallattoo gowwoomsaa cimaa hin arganne; garuu kun eenyummaa ergaa sanaa guutummaatti hin mirkaneessu.'
      );
    }
  }

  let analysis_mode: 'full' | 'partial_verification' | 'limited_local' = 'full';
  if (
    (threatFeedResults.length > 0 &&
      threatFeedClean.length === 0 &&
      threatFeedMatches.length === 0) ||
    (mode === 'text' && !aiAvailable)
  ) {
    analysis_mode = 'limited_local';
  } else if (
    threatFeedFailedOrUnavail.length > 0 ||
    unavailableOrErrorChecks.length > 0 ||
    !aiAvailable ||
    allReservedDomains
  ) {
    analysis_mode = 'partial_verification';
  }

  return {
    status,
    risk_level,
    risk_rationale,
    analysis_mode,
    verified_evidence,
    suspicious_indicators,
    unverified_information,
    sources,
  };
}
