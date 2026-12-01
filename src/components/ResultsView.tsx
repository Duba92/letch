import {
  AlertOctagon,
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ClipboardCopy,
  HelpCircle,
  Loader2,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import type { TranslationStrings } from '../i18n/translations';
import type {
  AnalysisReport,
  Language,
  PracticalAdviceSections,
  RiskClassification,
} from '../types/letcheck';

interface ResultsViewProps {
  report: AnalysisReport;
  t: TranslationStrings;
  language: Language;
  onNewCheck: () => void;
}

type AffectedTab = 'clicked_link' | 'paid_money' | 'shared_credentials';

function pickDefaultAffectedTab(report: AnalysisReport): AffectedTab {
  const combinedIndicators = report.suspicious_indicators.join(' ').toLowerCase();
  const subType = report.metadata.input_type;

  if (
    report.metadata.privacy_warning_triggered ||
    /\b(otp|pin|password|passcode|seed\s*phrase|recovery\s*phrase|cvv|national\s*id|passport)\b/i.test(
      combinedIndicators
    )
  ) {
    return 'shared_credentials';
  }

  if (
    subType === 'payment_request' ||
    subType === 'investment_offer' ||
    subType === 'online_business' ||
    /\b(fee|registration|deposit|usdt|trc20|erc20|bitcoin|crypto|gift\s*card|wire|payment)\b/i.test(
      combinedIndicators
    )
  ) {
    return 'paid_money';
  }

  if (
    report.metadata.extracted_urls.length > 0 ||
    subType === 'website_url'
  ) {
    return 'clicked_link';
  }

  if (
    subType === 'online_job' ||
    subType === 'remote_work' ||
    subType === 'freelance_offer' ||
    subType === 'scholarship'
  ) {
    return 'paid_money';
  }

  if (
    subType === 'sms' ||
    subType === 'whatsapp' ||
    subType === 'telegram' ||
    subType === 'email'
  ) {
    return 'shared_credentials';
  }

  return 'clicked_link';
}

function getClassificationStyles(status: RiskClassification) {
  switch (status) {
    case 'MALICIOUS':
      return {
        container: 'bg-red-50 border-red-200',
        titleText: 'text-red-900',
        bodyText: 'text-red-800',
        icon: <AlertOctagon className="w-7 h-7 text-red-600 shrink-0" aria-hidden="true" />,
      };
    case 'SUSPICIOUS':
      return {
        container: 'bg-amber-50 border-amber-200',
        titleText: 'text-amber-950',
        bodyText: 'text-amber-900',
        icon: <AlertTriangle className="w-7 h-7 text-amber-600 shrink-0" aria-hidden="true" />,
      };
    case 'NO KNOWN THREAT':
      return {
        container: 'bg-emerald-50 border-emerald-200',
        titleText: 'text-emerald-950',
        bodyText: 'text-emerald-900',
        icon: <ShieldCheck className="w-7 h-7 text-emerald-600 shrink-0" aria-hidden="true" />,
      };
    case 'UNKNOWN':
    default:
      return {
        container: 'bg-slate-100 border-slate-300',
        titleText: 'text-slate-900',
        bodyText: 'text-slate-700',
        icon: <HelpCircle className="w-7 h-7 text-slate-600 shrink-0" aria-hidden="true" />,
      };
  }
}

function formatPlainTextReport(report: AnalysisReport): string {
  const lines = [
    `LETCHECK SAFETY REPORT — Check Before You Trust`,
    `Overall risk: ${report.status} (${report.risk_level})`,
    `Detected type: ${report.metadata.input_type} | Checked: ${report.metadata.checked_at}`,
    '',
    `SUMMARY:`,
    report.summary,
    ...(report.risk_rationale ? ['', `RISK RATIONALE:`, report.risk_rationale] : []),
    '',
    `WHAT LETCHECK FOUND:`,
    ...(report.verified_evidence.length
      ? report.verified_evidence.map((e) => `- ${e}`)
      : ['- No confirmed match from external safety databases.']),
    '',
    `WHY IT MAY BE DANGEROUS:`,
    ...(report.suspicious_indicators.length
      ? report.suspicious_indicators.map((i) => `- ${i}`)
      : [
          report.status === 'UNKNOWN' ||
          report.metadata.analysis_mode === 'limited_local'
            ? '- Required analysis could not finish completely, so warning signs could not be ruled out.'
            : '- No strong danger signs detected in completed checks.',
        ]),
    '',
    `NOT VERIFIED AUTOMATICALLY:`,
    ...(report.unverified_information.length
      ? report.unverified_information.map((u) => `- ${u}`)
      : ['- None']),
    '',
    `DO NOT DO THIS:`,
    ...report.advice_details.do_not_do.map((a) => `- ${a}`),
    '',
    `DO THIS INSTEAD:`,
    ...report.advice_details.do_this.map((a) => `- ${a}`),
    '',
    `HOW TO DOUBLE-CHECK IT YOURSELF:`,
    ...report.advice_details.how_to_verify.map((a) => `- ${a}`),
    '',
    `IF YOU ALREADY CLICKED, PAID, OR SHARED INFORMATION:`,
    ...report.actions_if_already_affected.map((a) => `- ${a}`),
    '',
    `SOURCES CHECKED:`,
    ...report.sources.map(
      (s) =>
        `- ${s.name} [${s.verdictLabel ?? s.status.toUpperCase()}${s.checkedAt ? ` @ ${s.checkedAt}` : ''}]: ${s.note}`
    ),
  ];
  return lines.join('\n');
}

export function ResultsView({
  report,
  t,
  language,
  onNewCheck,
}: ResultsViewProps) {
  const [copied, setCopied] = useState(false);
  const [copyError, setCopyError] = useState(false);
  const [affectedTab, setAffectedTab] = useState<AffectedTab>(() =>
    pickDefaultAffectedTab(report)
  );
  const [customAdvice, setCustomAdvice] = useState<PracticalAdviceSections | null>(null);
  const [isRefreshingAdvice, setIsRefreshingAdvice] = useState(false);
  const [adviceUpdated, setAdviceUpdated] = useState(false);
  const [adviceError, setAdviceError] = useState<string | null>(null);

  useEffect(() => {
    setAffectedTab(pickDefaultAffectedTab(report));
    setCustomAdvice(null);
    setAdviceUpdated(false);
    setAdviceError(null);
    setCopyError(false);
  }, [report]);

  useEffect(() => {
    setCustomAdvice(null);
    setAdviceUpdated(false);
    setAdviceError(null);
  }, [language]);

  const styles = getClassificationStyles(report.status);
  const statusCopy = t.results.classifications[report.status];
  const bannerTagline =
    report.status === 'UNKNOWN' && report.unverified_information[0]
      ? report.unverified_information[0]
      : statusCopy.tagline;
  const activeAdvice = customAdvice ?? report.advice_details;

  const formattedTime = new Date(report.metadata.checked_at).toLocaleString(
    'en-US',
    { dateStyle: 'medium', timeStyle: 'short' }
  );

  const handleCopy = async () => {
    const plainText = formatPlainTextReport(report);
    setCopyError(false);
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(plainText);
      } else {
        throw new Error('Clipboard API unavailable');
      }
      setCopied(true);
      setTimeout(() => setCopied(false), 2500);
    } catch {
      try {
        const textarea = document.createElement('textarea');
        textarea.value = plainText;
        textarea.setAttribute('readonly', '');
        textarea.style.position = 'fixed';
        textarea.style.opacity = '0';
        document.body.appendChild(textarea);
        textarea.select();
        const ok = document.execCommand('copy');
        document.body.removeChild(textarea);
        if (ok) {
          setCopied(true);
          setTimeout(() => setCopied(false), 2500);
          return;
        }
      } catch {
        // Fallback copy blocked
      }
      setCopyError(true);
    }
  };

  const handleTailorAdvice = async () => {
    setIsRefreshingAdvice(true);
    setAdviceUpdated(false);
    setAdviceError(null);
    try {
      const response = await fetch('/api/generate-advice', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          status: report.status,
          inputType: report.metadata.input_type,
          indicators: report.suspicious_indicators.slice(0, 10),
          language,
          affectedScenario: affectedTab,
        }),
      });
      if (response.ok) {
        const data = (await response.json()) as {
          advice_details?: PracticalAdviceSections;
        };
        if (data.advice_details) {
          setCustomAdvice(data.advice_details);
          setAdviceUpdated(true);
        }
      } else {
        setAdviceError(
          language === 'om'
            ? 'Gorsa haalaan qopheessuun yeroof hin danda’amne.'
            : 'Could not refresh tailored steps right now.'
        );
      }
    } catch {
      setAdviceError(
        language === 'om'
          ? 'Rakkoon neetworkii uumameera.'
          : 'Network error while updating steps.'
      );
    } finally {
      setIsRefreshingAdvice(false);
    }
  };

  const currentAffectedSteps =
    affectedTab === 'clicked_link'
      ? activeAdvice.if_clicked_link
      : affectedTab === 'paid_money'
        ? activeAdvice.if_paid_money
        : activeAdvice.if_shared_credentials;

  return (
    <section
      aria-live="polite"
      className="bg-white rounded-2xl border border-slate-200 shadow-xl shadow-slate-950/15 overflow-hidden"
    >
      {/* 1. Overall Risk Banner */}
      <div className={`p-6 sm:p-8 border-b ${styles.container}`}>
        <div className="flex flex-col lg:flex-row lg:items-start lg:justify-between gap-5">
          <div className="flex items-start gap-4">
            <div className="mt-0.5">{styles.icon}</div>
            <div>
              <p className="text-xs font-semibold text-slate-600 mb-1">
                {t.results.overallRiskTitle}
              </p>
              <h2
                className={`text-2xl sm:text-3xl font-extrabold tracking-tight ${styles.titleText}`}
              >
                {statusCopy.label}
              </h2>
              <p className={`mt-1.5 text-sm sm:text-base font-medium ${styles.bodyText}`}>
                {bannerTagline}
              </p>
              <div className="mt-3 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs font-medium text-slate-600 tabular-nums">
                <span>
                  {t.results.detectedTypeLabel}:{' '}
                  <strong className="text-slate-900">
                    {t.checker.subTypes[report.metadata.input_type]}
                  </strong>
                </span>
                <span aria-hidden="true">·</span>
                <span>
                  {t.results.riskLevelLabel}:{' '}
                  <strong className="text-slate-900">{report.risk_level}</strong>
                </span>
                <span aria-hidden="true">·</span>
                <span>
                  {t.results.checkedAtLabel}: {formattedTime}
                </span>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex items-center gap-2 px-4 py-2.5 min-h-[44px] rounded-xl border border-slate-300 bg-white hover:bg-slate-50 text-slate-800 text-sm font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900"
            >
              {copied ? (
                <>
                  <Check className="w-4 h-4 text-emerald-600 shrink-0" aria-hidden="true" />
                  <span>{t.results.copiedReport}</span>
                </>
              ) : (
                <>
                  <ClipboardCopy className="w-4 h-4 shrink-0" aria-hidden="true" />
                  <span>{t.results.copyReport}</span>
                </>
              )}
            </button>

            <button
              type="button"
              onClick={onNewCheck}
              className="inline-flex items-center gap-2 px-4 py-2.5 min-h-[44px] rounded-xl bg-[#0B172A] hover:bg-[#132542] text-white text-sm font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500"
            >
              <RotateCcw className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>{t.results.startNewCheck}</span>
            </button>
            {copyError && (
              <p className="w-full text-xs text-slate-700 mt-1">{t.results.copyFailedNote}</p>
            )}
          </div>
        </div>
      </div>

      {/* Main Simple-Language Results Body */}
      <div className="p-6 sm:p-8 space-y-8">
        {report.metadata.privacy_warning_triggered && (
          <div className="flex items-start gap-3 p-4 rounded-xl border border-amber-300 bg-amber-50 text-amber-900 text-sm">
            <ShieldAlert className="w-5 h-5 mt-0.5 text-amber-600 shrink-0" aria-hidden="true" />
            <div>
              <p className="font-semibold">{t.results.privacyBannerTitle}</p>
              <p className="mt-0.5 text-amber-800">{t.results.privacyBannerBody}</p>
            </div>
          </div>
        )}

        {/* 2. What LetCheck found */}
        <div>
          <h3 className="text-lg font-bold text-slate-900 mb-2">
            {t.results.whatFoundTitle}
          </h3>
          <p className="text-slate-700 text-base leading-relaxed break-words">
            {report.summary}
          </p>
          {report.risk_rationale && (
            <p className="mt-2.5 text-sm text-slate-600 leading-relaxed break-words">
              <strong className="text-slate-800">{t.results.riskRationaleLabel}:</strong>{' '}
              {report.risk_rationale}
            </p>
          )}

          <div className="mt-4 grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="p-4 rounded-xl border border-slate-200 bg-slate-50/70">
              {report.verified_evidence.length > 0 ? (
                <ul className="space-y-2 text-sm text-slate-700 leading-relaxed break-words">
                  {report.verified_evidence.map((item, idx) => (
                    <li key={idx} className="flex items-start gap-2">
                      <CheckCircle2
                        className="w-4 h-4 text-emerald-600 mt-0.5 shrink-0"
                        aria-hidden="true"
                      />
                      <span className="min-w-0 break-words">{item}</span>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-sm text-slate-600 leading-relaxed">
                  {t.results.noExternalMatch}
                </p>
              )}
            </div>

            <div className="p-4 rounded-xl border border-slate-200 bg-slate-50/70">
              <p className="text-xs font-bold text-slate-700 mb-2">
                {t.results.couldNotVerifyLabel}
              </p>
              <ul className="space-y-2 text-sm text-slate-600 leading-relaxed break-words">
                {report.unverified_information.map((item, idx) => (
                  <li key={idx} className="break-words">• {item}</li>
                ))}
              </ul>
            </div>
          </div>

          {/* Transparent Scannable Source Summary Strip */}
          {report.sources.length > 0 && (
            <div className="mt-4 pt-4 border-t border-slate-200/80">
              <p className="text-xs font-bold text-slate-700 mb-2">
                {t.results.sourcesCheckedLabel}
              </p>
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs text-slate-600">
                {report.sources.map((src, idx) => {
                  const badge =
                    src.verdictLabel ??
                    (src.status === 'threat_found'
                      ? 'MATCH'
                      : src.status === 'checked'
                        ? 'CHECKED'
                        : src.status === 'not_checked'
                          ? 'NOT CHECKED'
                          : src.status === 'unavailable'
                            ? 'UNAVAILABLE'
                            : 'ERROR');
                  return (
                    <span key={idx} className="inline-flex items-center gap-1.5">
                      <span className="font-medium text-slate-800">{src.name}:</span>
                      <span
                        className={`font-mono font-semibold ${
                          src.status === 'threat_found'
                            ? 'text-red-700'
                            : src.status === 'checked'
                              ? 'text-emerald-700'
                              : 'text-slate-500'
                        }`}
                      >
                        {badge}
                      </span>
                    </span>
                  );
                })}
              </div>
            </div>
          )}
        </div>

        {/* 3. Why it may be dangerous */}
        <div className="pt-6 border-t border-slate-200">
          <h3 className="text-lg font-bold text-slate-900 mb-3 flex items-center gap-2">
            <AlertTriangle className="w-5 h-5 text-amber-600 shrink-0" aria-hidden="true" />
            <span>{t.results.whyDangerousTitle}</span>
          </h3>
          {report.suspicious_indicators.length > 0 ? (
            <ul className="space-y-2.5 text-sm sm:text-base text-slate-800 leading-relaxed">
              {report.suspicious_indicators.map((item, idx) => (
                <li
                  key={idx}
                  className="p-3.5 rounded-xl border border-amber-200/80 bg-amber-50/40 break-words"
                >
                  {item}
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm sm:text-base text-slate-600 leading-relaxed">
              {report.status === 'UNKNOWN' ||
              report.metadata.analysis_mode === 'limited_local'
                ? t.results.noDangerSignsIncomplete
                : t.results.noDangerSigns}
            </p>
          )}
        </div>

        {/* 4. What you should do next */}
        <div className="pt-6 border-t border-slate-200">
          <h3 className="text-lg font-bold text-slate-900 mb-4">
            {t.results.whatToDoNextTitle}
          </h3>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="p-5 rounded-xl border border-red-200/80 bg-red-50/40">
              <h4 className="text-base font-bold text-red-950 mb-3 flex items-center gap-2">
                <XCircle className="w-5 h-5 text-red-600 shrink-0" aria-hidden="true" />
                <span>{t.results.doNotTitle}</span>
              </h4>
              <ul className="space-y-2.5 text-sm text-slate-800 leading-relaxed">
                {activeAdvice.do_not_do.map((step, idx) => (
                  <li key={idx} className="flex items-start gap-2.5">
                    <span className="font-mono text-xs font-semibold text-red-700 mt-1 tabular-nums">
                      {String(idx + 1).padStart(2, '0')}
                    </span>
                    <span>{step}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="p-5 rounded-xl border border-emerald-200/80 bg-emerald-50/40">
              <h4 className="text-base font-bold text-emerald-950 mb-3 flex items-center gap-2">
                <CheckCircle2 className="w-5 h-5 text-emerald-600 shrink-0" aria-hidden="true" />
                <span>{t.results.doThisTitle}</span>
              </h4>
              <ul className="space-y-2.5 text-sm text-slate-800 leading-relaxed">
                {activeAdvice.do_this.map((step, idx) => (
                  <li key={idx} className="flex items-start gap-2.5">
                    <span className="font-mono text-xs font-semibold text-emerald-700 mt-1 tabular-nums">
                      {String(idx + 1).padStart(2, '0')}
                    </span>
                    <span>{step}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>

          <div className="mt-6">
            <h4 className="text-sm font-bold text-slate-900 mb-3">
              {t.results.verifyTitle}
            </h4>
            <ol className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
              {activeAdvice.how_to_verify.map((step, idx) => (
                <li
                  key={idx}
                  className="flex items-start gap-3 p-4 rounded-xl border border-slate-200 bg-slate-50/60 text-sm text-slate-800 leading-relaxed"
                >
                  <span className="font-mono text-xs font-bold text-slate-600 mt-0.5 tabular-nums">
                    {String(idx + 1).padStart(2, '0')}.
                  </span>
                  <span>{step}</span>
                </li>
              ))}
            </ol>
          </div>
        </div>

        {/* 5. What to do if the user already clicked, paid, or shared information */}
        <div className="pt-6 border-t border-slate-200">
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 mb-4">
            <div>
              <h3 className="text-lg font-bold text-slate-900">
                {t.results.affectedTitle}
              </h3>
              <p className="text-sm text-slate-600">{t.results.affectedSubtitle}</p>
            </div>
            <button
              type="button"
              onClick={handleTailorAdvice}
              disabled={isRefreshingAdvice}
              className="inline-flex items-center gap-2 px-3.5 py-2 min-h-[40px] rounded-lg border border-slate-300 bg-white hover:bg-slate-50 text-xs font-semibold text-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900"
            >
              {isRefreshingAdvice && (
                <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0" aria-hidden="true" />
              )}
              <span>
                {isRefreshingAdvice
                  ? t.results.refreshingAdvice
                  : t.results.refreshAdviceButton}
              </span>
            </button>
          </div>

          <div
            role="tablist"
            aria-label={t.results.affectedTitle}
            className="flex flex-wrap gap-2 mb-4"
          >
            {(
              [
                'clicked_link',
                'paid_money',
                'shared_credentials',
              ] as AffectedTab[]
            ).map((tab) => {
              const active = affectedTab === tab;
              return (
                <button
                  key={tab}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => {
                    setAffectedTab(tab);
                    setAdviceUpdated(false);
                  }}
                  className={`px-3.5 py-2 min-h-[44px] rounded-xl text-xs sm:text-sm font-semibold border transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 ${
                    active
                      ? 'bg-[#0B172A] text-white border-[#0B172A]'
                      : 'bg-slate-50 text-slate-700 border-slate-200 hover:bg-slate-100'
                  }`}
                >
                  {t.results.affectedTabs[tab]}
                </button>
              );
            })}
          </div>

          <div
            role="tabpanel"
            className="p-5 rounded-xl border border-slate-200 bg-slate-50/70"
          >
            {adviceUpdated && (
              <p className="text-xs font-semibold text-emerald-700 mb-3">
                {t.results.adviceUpdatedNote}
              </p>
            )}
            {adviceError && (
              <p className="text-xs font-semibold text-red-700 mb-3">
                {adviceError}
              </p>
            )}
            <ul className="space-y-3 text-sm text-slate-800 leading-relaxed">
              {currentAffectedSteps.map((step, idx) => (
                <li key={idx} className="flex items-start gap-3">
                  <span className="font-mono text-xs font-bold text-slate-700 mt-0.5 tabular-nums">
                    {String(idx + 1).padStart(2, '0')}
                  </span>
                  <span>{step}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>

        {/* Unobtrusive collapsible technical details for auditability */}
        <details className="pt-4 border-t border-slate-200 group">
          <summary className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-500 hover:text-slate-800 cursor-pointer select-none">
            <ChevronDown
              className="w-4 h-4 transition-transform group-open:rotate-180"
              aria-hidden="true"
            />
            <span>{t.results.technicalDetailsToggle}</span>
          </summary>
          <div className="mt-4 grid grid-cols-1 md:grid-cols-2 gap-3">
            {report.sources.map((src, idx) => {
              const badge =
                src.verdictLabel ??
                (src.status === 'threat_found'
                  ? 'MATCH'
                  : src.status === 'checked'
                    ? 'CHECKED'
                    : src.status === 'not_checked'
                      ? 'NOT CHECKED'
                      : src.status === 'unavailable'
                        ? 'UNAVAILABLE'
                        : 'ERROR');
              const srcTime = src.checkedAt
                ? new Date(src.checkedAt).toLocaleTimeString('en-US', {
                    hour: '2-digit',
                    minute: '2-digit',
                    second: '2-digit',
                  })
                : null;
              return (
                <div
                  key={idx}
                  className="p-3.5 rounded-xl border border-slate-200 bg-slate-50/60 flex flex-col gap-1"
                >
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-semibold text-slate-900">{src.name}</span>
                    <span
                      className={`font-mono font-semibold ${
                        src.status === 'threat_found'
                          ? 'text-red-700'
                          : src.status === 'checked'
                            ? 'text-emerald-700'
                            : 'text-slate-500'
                      }`}
                    >
                      {badge}
                    </span>
                  </div>
                  <p className="text-xs text-slate-600 leading-relaxed">{src.note}</p>
                  {srcTime && (
                    <p className="text-[11px] font-mono text-slate-400 tabular-nums">
                      {srcTime}
                    </p>
                  )}
                </div>
              );
            })}
          </div>
        </details>
      </div>
    </section>
  );
}
