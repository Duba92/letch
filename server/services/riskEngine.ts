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
  analysis_mode: 'full' | 'partial_verification' | 'limited_local';
  verified_evidence: string[];
  suspicious_indicators: string[];
  unverified_information: string[];
  sources: AnalysisSourceItem[];
}

function t(lang: Language, en: string, om: string): string {
  return lang === 'om' ? om : en;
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

  const verified_evidence: string[] = [];
  const suspicious_indicators: string[] = [];
  const unverified_information: string[] = [];
  const sources: AnalysisSourceItem[] = [];

  // 1. Collect URL structural findings & invalid URL notes
  const validUrls = urlAnalyses.filter((u) => u.isValidPublicUrl);
  const invalidUrls = urlAnalyses.filter((u) => !u.isValidPublicUrl);

  let criticalUrlFindingCount = 0;
  let highUrlFindingCount = 0;
  let mediumUrlFindingCount = 0;

  for (const url of urlAnalyses) {
    if (!url.isValidPublicUrl && url.validationError) {
      unverified_information.push(url.validationError);
    }
    for (const f of url.findings) {
      const label = `${f.title}: ${f.detail}`;
      if (f.severity === 'critical') {
        criticalUrlFindingCount++;
        suspicious_indicators.push(label);
      } else if (f.severity === 'high') {
        highUrlFindingCount++;
        suspicious_indicators.push(label);
      } else if (f.severity === 'medium') {
        mediumUrlFindingCount++;
        suspicious_indicators.push(label);
      } else {
        suspicious_indicators.push(label);
      }
    }
  }

  sources.push({
    name: 'LetCheck URL & Domain Structure Analyzer',
    type: 'url_analyzer',
    status: 'checked',
    note:
      urlAnalyses.length > 0
        ? t(
            language,
            `Inspected ${urlAnalyses.length} link(s) locally without visiting or crawling them.`,
            `Linkii ${urlAnalyses.length} osoo hin banin naannoo keessaatti qorame.`
          )
        : t(
            language,
            'No web links were present in the submitted content.',
            'Barreeffama ergame keessa linkiin weebii hin turre.'
          ),
  });

  // 2. Collect Threat Intel results (strictly factual, never fabricated)
  const threatMatches = threatIntelResults.filter(
    (r) => r.status === 'threat_found'
  );
  const cleanChecks = threatIntelResults.filter(
    (r) => r.status === 'checked_clean'
  );
  const unavailableChecks = threatIntelResults.filter(
    (r) => r.status === 'unavailable' || r.status === 'error'
  );

  for (const match of threatMatches) {
    verified_evidence.push(
      t(
        language,
        `${match.provider} flagged "${match.target}" (${match.threatTypes.join(', ')}).`,
        `${match.provider} "${match.target}" irratti balaa mirkaneesse (${match.threatTypes.join(', ')}).`
      )
    );
    sources.push({
      name: match.provider,
      type: 'threat_intel',
      status: 'threat_found',
      note: match.details,
    });
  }

  for (const clean of cleanChecks) {
    if (clean.threatTypes.includes('DNS_NXDOMAIN')) {
      mediumUrlFindingCount++;
      suspicious_indicators.push(clean.details);
    }
    verified_evidence.push(
      t(
        language,
        `${clean.provider}: ${clean.details}`,
        `${clean.provider}: ${clean.details}`
      )
    );
    sources.push({
      name: clean.provider,
      type: 'threat_intel',
      status: 'checked',
      note: clean.details,
    });
  }

  for (const unavail of unavailableChecks) {
    unverified_information.push(
      t(
        language,
        `${unavail.provider} could not verify "${unavail.target}": ${unavail.details}`,
        `${unavail.provider} "${unavail.target}" mirkaneessuu hin dandeenye: ${unavail.details}`
      )
    );
    sources.push({
      name: unavail.provider,
      type: 'threat_intel',
      status: unavail.status === 'unavailable' ? 'unavailable' : 'failed',
      note: unavail.details,
    });
  }

  // 3. Collect Deterministic Content Signals + AI Extracted Indicators
  let criticalContentCount = 0;
  let highContentCount = 0;
  let mediumContentCount = 0;

  if (mode === 'text') {
    for (const sig of deterministicSignals) {
      suspicious_indicators.push(sig.message);
      if (sig.severity === 'critical') criticalContentCount++;
      else if (sig.severity === 'high') highContentCount++;
      else mediumContentCount++;
    }

    sources.push({
      name: 'LetCheck Scam Pattern Engine',
      type: 'content_engine',
      status: 'checked',
      note: t(
        language,
        `Scanned text for advance-fee fraud, credential harvesting, urgency pressure, and risky payment channels.`,
        `Barreeffamni mallattoolee kaffaltii duraa, saamicha OTP/PIN, ariifannaa fi karaa kaffaltii balaa qabuuf qorame.`
      ),
    });
  }

  for (const aiSignal of aiSignals) {
    const trimmed = aiSignal.trim();
    if (
      trimmed &&
      !suspicious_indicators.some(
        (existing) => existing.toLowerCase() === trimmed.toLowerCase()
      )
    ) {
      suspicious_indicators.push(trimmed);
    }
  }

  sources.push({
    name: 'Gemini Structured Analysis',
    type: 'ai_interpreter',
    status: aiAvailable ? 'checked' : 'unavailable',
    note: aiAvailable
      ? t(
          language,
          'Interpreted submitted text and backend findings into structured indicators and practical safety advice.',
          'Barreeffama ergamee fi argannoowwan qorannoo gara gorsaa fi mallattoolee ifaatti hiike.'
        )
      : t(
          language,
          `AI interpretation was unavailable${aiErrorReason ? ` (${aiErrorReason})` : ''}; results rely strictly on deterministic checks and available threat intelligence.`,
          'Hiikni AI yeroof hin argamne; bu’aan kun qorannoo teeknikaa naannoo fi ragaa jiru qofa irratti hundaa’a.'
        ),
  });

  // Always remind about what cannot be verified automatically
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
  if (validUrls.length > 0) {
    unverified_information.push(
      t(
        language,
        'LetCheck never visits or crawls submitted links, so live webpage content, hidden forms, and brand-new scam pages may not appear in reputation databases yet.',
        'LetCheck linkiiwwan ergaman kallattiin hin banu; kanaaf qabiyyeen fuula weebii ykn fuulli sobaa haaraan kuusaa ragaa keessa jiraachuu dhiisuu danda’a.'
      )
    );
  }

  // 4. Transparent Deterministic Classification Logic
  const totalThreatIntelSucceeded = cleanChecks.length;
  const totalThreatIntelAttempted = threatIntelResults.length;
  const allThreatIntelFailedOrUnavailable =
    totalThreatIntelAttempted > 0 &&
    threatMatches.length === 0 &&
    totalThreatIntelSucceeded === 0;

  const totalSuspiciousWeight =
    criticalUrlFindingCount * 3 +
    highUrlFindingCount * 2 +
    mediumUrlFindingCount +
    criticalContentCount * 3 +
    highContentCount * 2 +
    mediumContentCount +
    (aiSignals.length >= 2 ? 2 : aiSignals.length);

  let status: RiskClassification = 'UNKNOWN';
  let risk_level: RiskLevel = 'UNKNOWN';

  if (threatMatches.length > 0) {
    status = 'MALICIOUS';
    risk_level = 'CRITICAL';
  } else if (mode === 'url' && validUrls.length === 0 && invalidUrls.length > 0) {
    // Dangerous script scheme like javascript: is SUSPICIOUS/HIGH; plain invalid input is UNKNOWN
    if (criticalUrlFindingCount > 0) {
      status = 'SUSPICIOUS';
      risk_level = 'HIGH';
    } else {
      status = 'UNKNOWN';
      risk_level = 'UNKNOWN';
    }
  } else if (
    criticalUrlFindingCount >= 1 ||
    criticalContentCount >= 1 ||
    highUrlFindingCount >= 1 ||
    totalSuspiciousWeight >= 2 ||
    suspicious_indicators.length >= 2
  ) {
    status = 'SUSPICIOUS';
    if (criticalUrlFindingCount > 0 || criticalContentCount > 0 || totalSuspiciousWeight >= 4) {
      risk_level = 'HIGH';
    } else {
      risk_level = 'MEDIUM';
    }
  } else if (mode === 'url') {
    if (totalThreatIntelSucceeded >= 1) {
      status = 'NO KNOWN THREAT';
      risk_level = 'LOW';
    } else {
      status = 'UNKNOWN';
      risk_level = 'UNKNOWN';
      unverified_information.unshift(
        t(
          language,
          'Required external threat-intelligence checks were unavailable or failed, so safety could not be verified.',
          'Qorannoon ragaa balaa alaa barbaachisaa ta’e waan hin argamneef ykn waan kufee jiruuf nageenyi mirkanaa’uu hin dandeenye.'
        )
      );
    }
  } else {
    // mode === 'text'
    if (isNonTransactionalText && validUrls.length === 0 && aiSignals.length === 0) {
      status = 'NO KNOWN THREAT';
      risk_level = 'LOW';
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
      } else if (!aiAvailable) {
        unverified_information.unshift(
          t(
            language,
            'Language & context analysis could not be completed because the AI interpreter was unavailable.',
            'Qorannoon qabiyyee barreeffamaa tajaajila AI dhabamuu irraa kan ka’e xumuramuu hin dandeenye.'
          )
        );
      }
    } else if (
      validUrls.length > 0 &&
      allThreatIntelFailedOrUnavailable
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
    } else {
      status = 'NO KNOWN THREAT';
      risk_level = 'LOW';
    }
  }

  let analysis_mode: 'full' | 'partial_verification' | 'limited_local' = 'full';
  if (
    (totalThreatIntelAttempted > 0 && totalThreatIntelSucceeded === 0 && threatMatches.length === 0) ||
    (mode === 'text' && !aiAvailable)
  ) {
    analysis_mode = 'limited_local';
  } else if (unavailableChecks.length > 0 || !aiAvailable) {
    analysis_mode = 'partial_verification';
  }

  return {
    status,
    risk_level,
    analysis_mode,
    verified_evidence,
    suspicious_indicators,
    unverified_information,
    sources,
  };
}
