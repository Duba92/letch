import type {
  AnalysisReport,
  InputSubType,
  Language,
  RiskClassification,
  ThreatIntelCheckResult,
  UrlAnalysisSummary,
} from '../../src/types/letcheck.ts';
import { buildPracticalAdvice } from './adviceEngine.ts';
import { classifySubmission } from './contentClassifier.ts';
import {
  detectDeterministicContentSignals,
  detectSensitiveCredentialsInSubmission,
} from './contentSignals.ts';
import { interpretSubmissionWithGemini } from './geminiAnalyzer.ts';
import { evaluateRisk } from './riskEngine.ts';
import { ThreatIntelService } from './threatIntel.ts';
import { analyzeUrlStructure, extractUrlsFromText } from './urlAnalyzer.ts';

function t(lang: Language, en: string, om: string): string {
  return lang === 'om' ? om : en;
}

function buildAuthoritativeSummary(params: {
  status: RiskClassification;
  language: Language;
  mode: 'url' | 'text';
  aiSummary?: string;
  aiAvailable: boolean;
  indicatorCount: number;
  threatMatchCount: number;
  cleanFeedCount: number;
  isNonTransactionalText?: boolean;
  isReservedDomain?: boolean;
}): string {
  const {
    status,
    language,
    mode,
    aiSummary,
    aiAvailable,
    indicatorCount,
    threatMatchCount,
    cleanFeedCount,
    isNonTransactionalText = false,
    isReservedDomain = false,
  } = params;

  if (status === 'MALICIOUS') {
    const prefix = t(
      language,
      `Trusted threat intelligence confirmed a known security threat (${threatMatchCount} match). Preserve screenshots for reporting, and do not open links, reply, or send money.`,
      `Maddi ragaa balaa amanamaan balaa beekamaa mirkaneesseera (argannoo ${threatMatchCount}). Suuraa olkaa’i; linkii hin banin, deebii hin kennin, maallaqas hin ergin.`
    );
    return aiSummary ? `${prefix} ${aiSummary}` : prefix;
  }

  if (status === 'UNKNOWN') {
    if (isReservedDomain) {
      return t(
        language,
        'This link uses an IANA-reserved example or test domain (such as example.com), not a live public website. Even if brand terms appear in the subdomain, this is not a confirmed live phishing site.',
        'Linkiin kun doomeenii fakkeenyaa ykn qorannoo addatti qabame (akka example.com) fayyadama malee weebsaayitii uummataa dhugaa miti.'
      );
    }
    if (mode === 'url' && cleanFeedCount === 0 && indicatorCount === 0) {
      return t(
        language,
        'LetCheck could not verify this link because required external threat-intelligence feeds were unavailable, timed out, or the web address could not be parsed. Treat it with caution until verified independently.',
        'Tajaajilli qorannoo balaa alaa barbaachisaa ta’e waan hin argamneef ykn teessoon weebii waan hin mirkanoofneef LetCheck linkii kana mirkaneessuu hin dandeenye. Hanga ofiin mirkaneeffattutti of eeggannoo godhi.'
      );
    }
    return t(
      language,
      'Available evidence was insufficient or verification services were unavailable to assess this submission reliably. Do not send money or share sensitive details until you verify it through an official channel.',
      'Ragaan jiru gahaa miti ykn tajaajilli mirkaneessaa yeroof hin argamne. Hanga karaa sirriitiin mirkaneeffattutti maallaqa ykn ragaa dhuunfaa hin qoodin.'
    );
  }

  if (status === 'SUSPICIOUS') {
    if (aiAvailable && aiSummary) {
      return aiSummary;
    }
    return t(
      language,
      `LetCheck detected ${indicatorCount} heuristic warning indicator(s) commonly seen in online scams or phishing. Preserve screenshots before deleting and verify independently before taking action.`,
      `LetCheck mallattoolee shakkisiisoo gowwoomsaa toora interneetii keessatti mul’atan ${indicatorCount} argateera. Tarkaanfii kamuu fudhachuu dura suuraa olkaa’iitii ofiin mirkaneeffadhu.`
    );
  }

  // NO KNOWN THREAT
  if (isNonTransactionalText) {
    if (aiAvailable && aiSummary) {
      return aiSummary;
    }
    return t(
      language,
      'This looks like everyday text, general advice, or a blessing with no web links, payment requests, or scam warning signs detected.',
      'Kun barreeffama idilee, gorsa waliigalaa, ykn eebba linkii weebii, gaaffii kaffaltii, fi mallattoo gowwoomsaa hin qabne fakkaata.'
    );
  }

  const cautionNote = t(
    language,
    'NO KNOWN THREAT does not mean verified safe — it is not a guarantee of safety, as new or private scams may not appear in security databases yet, and HTTPS does not prove a website is legitimate.',
    'Bu’aan kun nageenya guutuu mirkaneessa jechuu miti — gowwoomsaan haaraan kuusaa ragaa keessa jiraachuu dhiisuu danda’a; HTTPS qoftis amanamummaa hin mirkaneessu.'
  );
  if (aiAvailable && aiSummary) {
    return `${aiSummary} ${cautionNote}`;
  }
  return t(
    language,
    `Completed checks found no listed threat or strong red flags. ${cautionNote}`,
    `Qorannoon jiru xumuramee ragaan balaa galmaa’e hin argamne. ${cautionNote}`
  );
}

export interface PipelineDependencies {
  threatIntel?: ThreatIntelService;
  interpretWithAi?: typeof interpretSubmissionWithGemini;
}

export async function runUrlCheckPipeline(
  rawUrl: string,
  language: Language = 'en',
  deps: PipelineDependencies = {}
): Promise<AnalysisReport> {
  const threatIntel = deps.threatIntel ?? new ThreatIntelService();
  const interpretWithAi = deps.interpretWithAi ?? interpretSubmissionWithGemini;

  const urlAnalysis = analyzeUrlStructure(rawUrl, language);
  const urlAnalyses: UrlAnalysisSummary[] = [urlAnalysis];

  let threatIntelResults: ThreatIntelCheckResult[] = [];
  if (urlAnalysis.isValidPublicUrl && urlAnalysis.normalizedUrl && urlAnalysis.hostname) {
    threatIntelResults = await threatIntel.checkUrls([
      {
        normalizedUrl: urlAnalysis.normalizedUrl,
        hostname: urlAnalysis.hostname,
        isReservedDomain: urlAnalysis.isReservedDomain,
      },
    ]);
  }

  const aiResult =
    urlAnalysis.isValidPublicUrl && !urlAnalysis.isReservedDomain
      ? await interpretWithAi({
          mode: 'url',
          subType: 'website_url',
          language,
          sanitizedInput: urlAnalysis.normalizedUrl ?? rawUrl,
          urlAnalyses,
          threatIntelResults,
          deterministicSignals: [],
        })
      : {
          available: false,
          errorReason: urlAnalysis.isReservedDomain
            ? 'Reserved example or special-use domain; live website interpretation skipped.'
            : 'Invalid or non-public URL.',
        };

  const riskDecision = evaluateRisk({
    mode: 'url',
    subType: 'website_url',
    language,
    rawTextLength: rawUrl.trim().length,
    urlAnalyses,
    threatIntelResults,
    deterministicSignals: [],
    aiSignals: aiResult.data?.suspicious_indicators ?? [],
    aiAvailable: aiResult.available,
    aiErrorReason: aiResult.errorReason,
  });

  if (aiResult.data?.unverified_claims) {
    for (const claim of aiResult.data.unverified_claims) {
      if (
        claim.trim() &&
        !riskDecision.unverified_information.some(
          (u) => u.toLowerCase() === claim.trim().toLowerCase()
        )
      ) {
        riskDecision.unverified_information.push(claim.trim());
      }
    }
  }

  const indicatorCodes = urlAnalysis.findings.map((f) => f.code);
  const advice = buildPracticalAdvice({
    status: riskDecision.status,
    subType: 'website_url',
    language,
    hasUrls: true,
    indicatorCodes,
    extractedUrls: urlAnalysis.normalizedUrl ? [urlAnalysis.normalizedUrl] : [],
    impersonatedBrand: urlAnalysis.impersonatedBrand,
    isReservedDomain: urlAnalysis.isReservedDomain,
    aiAdvice: aiResult.data,
  });

  const cleanFeedCount = threatIntelResults.filter(
    (r) =>
      r.status === 'checked_clean' &&
      r.provider !== 'Google Public DNS Lookup'
  ).length;

  const summary = buildAuthoritativeSummary({
    status: riskDecision.status,
    language,
    mode: 'url',
    aiSummary: aiResult.data?.summary,
    aiAvailable: aiResult.available,
    indicatorCount: riskDecision.suspicious_indicators.length,
    threatMatchCount: threatIntelResults.filter(
      (r) => r.status === 'threat_found'
    ).length,
    cleanFeedCount,
    isReservedDomain: urlAnalysis.isReservedDomain,
  });

  return {
    status: riskDecision.status,
    risk_level: riskDecision.risk_level,
    risk_rationale: riskDecision.risk_rationale,
    summary,
    verified_evidence: riskDecision.verified_evidence,
    suspicious_indicators: riskDecision.suspicious_indicators,
    unverified_information: riskDecision.unverified_information,
    recommended_actions: advice.recommended_actions,
    actions_if_already_affected: advice.actions_if_already_affected,
    sources: riskDecision.sources,
    advice_details: advice.advice_details,
    metadata: {
      input_type: 'website_url',
      language,
      checked_at: new Date().toISOString(),
      analysis_mode: riskDecision.analysis_mode,
      extracted_urls: urlAnalysis.normalizedUrl ? [urlAnalysis.normalizedUrl] : [],
      url_analyses: urlAnalyses,
      threat_intel_checks: threatIntelResults,
      privacy_warning_triggered: detectSensitiveCredentialsInSubmission(rawUrl).triggered,
    },
  };
}

export async function runTextCheckPipeline(
  params: {
    content: string;
    subType: InputSubType;
    language?: Language;
    senderInfo?: string;
  },
  deps: PipelineDependencies = {}
): Promise<AnalysisReport> {
  const language = params.language ?? 'en';
  const threatIntel = deps.threatIntel ?? new ThreatIntelService();
  const interpretWithAi = deps.interpretWithAi ?? interpretSubmissionWithGemini;

  const combinedText = params.senderInfo?.trim()
    ? `Sender context: ${params.senderInfo.trim()}\n\n${params.content}`
    : params.content;

  const contentSignals = detectDeterministicContentSignals(
    combinedText,
    params.subType,
    language
  );

  const extractedUrls = extractUrlsFromText(combinedText);
  const urlAnalyses = extractedUrls.map((u) => analyzeUrlStructure(u, language));
  const validTargets = urlAnalyses
    .filter((u) => u.isValidPublicUrl && u.normalizedUrl && u.hostname)
    .map((u) => ({
      normalizedUrl: u.normalizedUrl as string,
      hostname: u.hostname as string,
      isReservedDomain: u.isReservedDomain,
    }));

  const threatIntelResults =
    validTargets.length > 0 ? await threatIntel.checkUrls(validTargets) : [];

  const aiResult =
    combinedText.trim().length >= 15 || contentSignals.isNonTransactionalText
      ? await interpretWithAi({
          mode: 'text',
          subType: params.subType,
          language,
          sanitizedInput: contentSignals.sanitizedForModel,
          urlAnalyses,
          threatIntelResults,
          deterministicSignals: contentSignals.signals,
        })
      : { available: false, errorReason: 'Input too short.' };

  const riskDecision = evaluateRisk({
    mode: 'text',
    subType: params.subType,
    language,
    rawTextLength: params.content.trim().length,
    urlAnalyses,
    threatIntelResults,
    deterministicSignals: contentSignals.signals,
    aiSignals: aiResult.data?.suspicious_indicators ?? [],
    aiAvailable: aiResult.available,
    aiErrorReason: aiResult.errorReason,
    isNonTransactionalText: contentSignals.isNonTransactionalText,
  });

  if (aiResult.data?.unverified_claims) {
    for (const claim of aiResult.data.unverified_claims) {
      if (
        claim.trim() &&
        !riskDecision.unverified_information.some(
          (u) => u.toLowerCase() === claim.trim().toLowerCase()
        )
      ) {
        riskDecision.unverified_information.push(claim.trim());
      }
    }
  }

  const indicatorCodes = [
    ...contentSignals.signals.map((s) => s.code),
    ...urlAnalyses.flatMap((u) => u.findings.map((f) => f.code)),
  ];

  const allReserved =
    urlAnalyses.length > 0 && urlAnalyses.every((u) => Boolean(u.isReservedDomain));

  const advice = buildPracticalAdvice({
    status: riskDecision.status,
    subType: params.subType,
    language,
    hasUrls: extractedUrls.length > 0,
    indicatorCodes,
    extractedUrls,
    impersonatedBrand:
      urlAnalyses.find((u) => u.impersonatedBrand)?.impersonatedBrand ?? null,
    isNonTransactionalText: contentSignals.isNonTransactionalText,
    isReservedDomain: allReserved,
    aiAdvice: aiResult.data,
  });

  const cleanFeedCount = threatIntelResults.filter(
    (r) =>
      r.status === 'checked_clean' &&
      r.provider !== 'Google Public DNS Lookup'
  ).length;

  const summary = buildAuthoritativeSummary({
    status: riskDecision.status,
    language,
    mode: 'text',
    aiSummary: aiResult.data?.summary,
    aiAvailable: aiResult.available,
    indicatorCount: riskDecision.suspicious_indicators.length,
    threatMatchCount: threatIntelResults.filter(
      (r) => r.status === 'threat_found'
    ).length,
    cleanFeedCount,
    isNonTransactionalText: contentSignals.isNonTransactionalText,
    isReservedDomain: allReserved,
  });

  return {
    status: riskDecision.status,
    risk_level: riskDecision.risk_level,
    risk_rationale: riskDecision.risk_rationale,
    summary,
    verified_evidence: riskDecision.verified_evidence,
    suspicious_indicators: riskDecision.suspicious_indicators,
    unverified_information: riskDecision.unverified_information,
    recommended_actions: advice.recommended_actions,
    actions_if_already_affected: advice.actions_if_already_affected,
    sources: riskDecision.sources,
    advice_details: advice.advice_details,
    metadata: {
      input_type: params.subType,
      language,
      checked_at: new Date().toISOString(),
      analysis_mode: riskDecision.analysis_mode,
      extracted_urls: extractedUrls,
      url_analyses: urlAnalyses,
      threat_intel_checks: threatIntelResults,
      privacy_warning_triggered: contentSignals.privacyWarningTriggered,
    },
  };
}

export async function runAutoCheckPipeline(
  rawContent: string,
  language: Language = 'en',
  deps: PipelineDependencies = {}
): Promise<AnalysisReport> {
  const classification = classifySubmission(rawContent);
  if (classification.mode === 'url') {
    return runUrlCheckPipeline(rawContent, language, deps);
  }
  return runTextCheckPipeline(
    {
      content: rawContent,
      subType: classification.subType,
      language,
    },
    deps
  );
}
