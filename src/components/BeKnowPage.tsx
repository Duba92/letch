import {
  AlertOctagon,
  AlertTriangle,
  ArrowLeft,
  HelpCircle,
  Languages,
  Lock,
  ShieldCheck,
} from 'lucide-react';
import type { TranslationStrings } from '../i18n/translations';
import type { Language, RiskClassification } from '../types/letcheck';

interface BeKnowPageProps {
  t: TranslationStrings;
  language: Language;
  onLanguageChange: (lang: Language) => void;
  onBackToChecker: () => void;
}

function getGuideStatusStyles(status: RiskClassification) {
  switch (status) {
    case 'MALICIOUS':
      return {
        dotText: 'text-red-700',
        border: 'border-red-200 bg-red-50/50',
        icon: <AlertOctagon className="w-4 h-4 text-red-600 shrink-0" aria-hidden="true" />,
      };
    case 'SUSPICIOUS':
      return {
        dotText: 'text-amber-700',
        border: 'border-amber-200 bg-amber-50/50',
        icon: <AlertTriangle className="w-4 h-4 text-amber-600 shrink-0" aria-hidden="true" />,
      };
    case 'NO KNOWN THREAT':
      return {
        dotText: 'text-emerald-700',
        border: 'border-emerald-200 bg-emerald-50/50',
        icon: <ShieldCheck className="w-4 h-4 text-emerald-600 shrink-0" aria-hidden="true" />,
      };
    case 'UNKNOWN':
    default:
      return {
        dotText: 'text-slate-700',
        border: 'border-slate-200 bg-slate-50',
        icon: <HelpCircle className="w-4 h-4 text-slate-600 shrink-0" aria-hidden="true" />,
      };
  }
}

export function BeKnowPage({
  t,
  language,
  onLanguageChange,
  onBackToChecker,
}: BeKnowPageProps) {
  return (
    <div>
      {/* Dark Navy Page Header */}
      <div className="bg-gradient-to-b from-[#081121] via-[#0B172A] to-[#0F1F3A] text-white py-10 sm:py-14">
        <div className="max-w-5xl mx-auto px-4 sm:px-6">
          <div className="flex flex-wrap items-center justify-between gap-4 mb-6">
            <button
              type="button"
              onClick={onBackToChecker}
              className="inline-flex items-center gap-2 px-3.5 py-2 min-h-[40px] rounded-lg bg-white/10 hover:bg-white/15 border border-white/15 text-sm font-semibold text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
            >
              <ArrowLeft className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>{t.nav.backToChecker}</span>
            </button>

            <div
              role="group"
              aria-label={t.hero.languageLabel}
              className="inline-flex items-center gap-1 p-1 rounded-xl bg-white/10 border border-white/10"
            >
              <span className="px-2 text-slate-300 inline-flex items-center">
                <Languages className="w-4 h-4" aria-hidden="true" />
              </span>
              <button
                type="button"
                onClick={() => onLanguageChange('en')}
                aria-pressed={language === 'en'}
                aria-label="English"
                title="English"
                className={`px-3 py-1.5 min-h-[34px] rounded-lg text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 ${
                  language === 'en'
                    ? 'bg-white text-slate-950'
                    : 'text-slate-200 hover:text-white'
                }`}
              >
                EN
              </button>
              <button
                type="button"
                onClick={() => onLanguageChange('om')}
                aria-pressed={language === 'om'}
                aria-label="Afaan Oromoo"
                title="Afaan Oromoo"
                className={`px-3 py-1.5 min-h-[34px] rounded-lg text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 ${
                  language === 'om'
                    ? 'bg-white text-slate-950'
                    : 'text-slate-200 hover:text-white'
                }`}
              >
                Or
              </button>
            </div>
          </div>

          <h1 className="text-3xl sm:text-4xl font-extrabold tracking-tight text-white [text-wrap:balance]">
            {t.beKnowPage.title}
          </h1>
          <p className="mt-3 text-base sm:text-lg text-slate-300 leading-relaxed max-w-2xl">
            {t.beKnowPage.subtitle}
          </p>
        </div>
      </div>

      {/* 1. How It Works */}
      <section
        id="how-it-works"
        className="max-w-5xl mx-auto px-4 sm:px-6 py-12 sm:py-16"
      >
        <div className="max-w-2xl mb-8">
          <h2 className="text-2xl sm:text-3xl font-bold text-slate-900 tracking-tight">
            {t.howItWorks.title}
          </h2>
          <p className="mt-2 text-slate-600 text-base">
            {t.howItWorks.subtitle}
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          {t.howItWorks.steps.map((step) => (
            <div
              key={step.num}
              className="p-6 rounded-2xl bg-white border border-slate-200"
            >
              <span className="font-mono text-xs font-bold text-emerald-700 tabular-nums">
                {step.num}
              </span>
              <h3 className="mt-2 text-lg font-bold text-slate-900">
                {step.title}
              </h3>
              <p className="mt-2 text-sm text-slate-600 leading-relaxed">
                {step.body}
              </p>
            </div>
          ))}
        </div>
      </section>

      {/* 2. Risk Levels */}
      <section
        id="risk-levels"
        className="bg-white border-y border-slate-200 py-12 sm:py-16"
      >
        <div className="max-w-5xl mx-auto px-4 sm:px-6">
          <div className="max-w-2xl mb-8">
            <h2 className="text-2xl sm:text-3xl font-bold text-slate-900 tracking-tight">
              {t.riskGuide.title}
            </h2>
            <p className="mt-2 text-slate-600 text-base">
              {t.riskGuide.subtitle}
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            {t.riskGuide.items.map((item) => {
              const s = getGuideStatusStyles(item.status);
              return (
                <div
                  key={item.status}
                  className={`p-5 rounded-2xl border ${s.border}`}
                >
                  <div className="flex items-center gap-2.5">
                    {s.icon}
                    <h3 className={`text-sm font-bold tracking-tight ${s.dotText}`}>
                      {item.title}
                    </h3>
                  </div>
                  <p className="mt-2 text-sm text-slate-700 leading-relaxed">
                    {item.body}
                  </p>
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* 3. Privacy */}
      <section
        id="privacy"
        className="max-w-5xl mx-auto px-4 sm:px-6 py-12 sm:py-16"
      >
        <div className="max-w-2xl mb-8">
          <h2 className="text-2xl sm:text-3xl font-bold text-slate-900 tracking-tight flex items-center gap-2.5">
            <Lock className="w-6 h-6 text-slate-700 shrink-0" aria-hidden="true" />
            <span>{t.privacySection.title}</span>
          </h2>
          <p className="mt-2 text-slate-600 text-base">
            {t.privacySection.subtitle}
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          {t.privacySection.points.map((pt, idx) => (
            <div
              key={idx}
              className="p-6 rounded-2xl bg-white border border-slate-200"
            >
              <h3 className="text-base font-bold text-slate-900">
                {pt.title}
              </h3>
              <p className="mt-2 text-sm text-slate-600 leading-relaxed">
                {pt.body}
              </p>
            </div>
          ))}
        </div>

        <div className="mt-10">
          <button
            type="button"
            onClick={onBackToChecker}
            className="inline-flex items-center gap-2 px-5 py-3 min-h-[44px] rounded-xl bg-[#0B172A] hover:bg-[#132542] text-white text-sm font-semibold transition-colors whitespace-nowrap cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500"
          >
            <ArrowLeft className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>{t.nav.backToChecker}</span>
          </button>
        </div>
      </section>
    </div>
  );
}
