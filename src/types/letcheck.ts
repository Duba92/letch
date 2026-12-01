export type RiskClassification =
  | 'MALICIOUS'
  | 'SUSPICIOUS'
  | 'NO KNOWN THREAT'
  | 'UNKNOWN';

export type RiskLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';

export type Language = 'en' | 'om';

export type PrimaryCategory =
  | 'website_url'
  | 'message'
  | 'online_job'
  | 'freelance_offer'
  | 'investment_offer'
  | 'payment_request'
  | 'other_opportunity';

export type InputSubType =
  | 'website_url'
  | 'sms'
  | 'whatsapp'
  | 'telegram'
  | 'email'
  | 'online_job'
  | 'remote_work'
  | 'freelance_offer'
  | 'scholarship'
  | 'investment_offer'
  | 'online_business'
  | 'payment_request'
  | 'other_opportunity';

export type ProviderCheckStatus =
  | 'threat_found'
  | 'checked_clean'
  | 'unavailable'
  | 'error'
  | 'not_checked'
  | 'skipped';

export interface ThreatIntelCheckResult {
  provider: string;
  target: string;
  status: ProviderCheckStatus;
  threatTypes: string[];
  details: string;
  checkedAt: string;
  rawDnsStatus?: number;
  dnsRecords?: string[];
}

export interface UrlStructureFinding {
  code: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  title: string;
  detail: string;
}

export interface UrlAnalysisSummary {
  rawInput: string;
  normalizedUrl: string | null;
  hostname: string | null;
  registeredDomain?: string | null;
  subdomain?: string | null;
  publicSuffix?: string | null;
  isReservedDomain?: boolean;
  reservedDomainType?: 'example' | 'test' | 'invalid' | 'internal' | null;
  scheme: string | null;
  isValidPublicUrl: boolean;
  validationError?: string;
  isIpAddress: boolean;
  isShortener: boolean;
  hasPunycodeOrNonAscii: boolean;
  hasAtSymbol: boolean;
  subdomainDepth: number;
  impersonatedBrand: string | null;
  redirectParamsDetected: string[];
  suspiciousTld: string | null;
  findings: UrlStructureFinding[];
}

export interface PracticalAdviceSections {
  do_not_do: string[];
  do_this: string[];
  how_to_verify: string[];
  if_clicked_link: string[];
  if_paid_money: string[];
  if_shared_credentials: string[];
}

export interface AnalysisSourceItem {
  name: string;
  type: 'threat_intel' | 'url_analyzer' | 'content_engine' | 'ai_interpreter';
  status: 'checked' | 'threat_found' | 'unavailable' | 'failed' | 'not_checked';
  verdictLabel?: 'MATCH' | 'NO MATCH' | 'ERROR' | 'UNAVAILABLE' | 'NOT CHECKED' | 'CHECKED';
  checkedAt?: string;
  note: string;
}

export interface AnalysisReport {
  status: RiskClassification;
  risk_level: RiskLevel;
  risk_rationale?: string;
  summary: string;
  verified_evidence: string[];
  suspicious_indicators: string[];
  unverified_information: string[];
  recommended_actions: string[];
  actions_if_already_affected: string[];
  sources: AnalysisSourceItem[];
  advice_details: PracticalAdviceSections;
  metadata: {
    input_type: InputSubType;
    language: Language;
    checked_at: string;
    analysis_mode: 'full' | 'partial_verification' | 'limited_local';
    extracted_urls: string[];
    url_analyses: UrlAnalysisSummary[];
    threat_intel_checks: ThreatIntelCheckResult[];
    privacy_warning_triggered: boolean;
  };
}

export interface CheckUrlRequest {
  url: string;
  language?: Language;
}

export interface CheckTextRequest {
  content: string;
  subType?: InputSubType;
  language?: Language;
  senderInfo?: string;
}

export interface GenerateAdviceRequest {
  status: RiskClassification;
  inputType: InputSubType;
  indicators: string[];
  language?: Language;
  affectedScenario?: 'clicked_link' | 'paid_money' | 'shared_credentials' | 'none';
}
