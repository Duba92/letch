import { Languages } from 'lucide-react';
import { motion } from 'motion/react';
import { type FormEvent, useRef, useState } from 'react';
import { BeKnowPage } from './components/BeKnowPage';
import { CheckerForm } from './components/CheckerForm';
import { Header } from './components/Header';
import { LetCheckLogo } from './components/LetCheckLogo';
import { ResultsView } from './components/ResultsView';
import type { ExampleScenario } from './data/examples';
import { TRANSLATIONS } from './i18n/translations';
import type { AnalysisReport, Language } from './types/letcheck';

type ActivePage = 'checker' | 'be-know';

export default function App() {
  const [activePage, setActivePage] = useState<ActivePage>('checker');
  const [language, setLanguage] = useState<Language>('en');
  const [inputValue, setInputValue] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [report, setReport] = useState<AnalysisReport | null>(null);

  const topAnchorRef = useRef<HTMLDivElement>(null);
  const t = TRANSLATIONS[language];

  const handleSelectExample = (example: ExampleScenario) => {
    const combined = example.senderInfo
      ? `${example.senderInfo}\n${example.content}`
      : example.content;
    setInputValue(combined);
    setErrorMessage(null);
    setReport(null);
  };

  const handleNewCheck = () => {
    setActivePage('checker');
    setInputValue('');
    setReport(null);
    setErrorMessage(null);
    topAnchorRef.current?.scrollIntoView({ behavior: 'smooth' });
  };

  const handleOpenBeKnow = () => {
    setActivePage((prev) => (prev === 'be-know' ? 'checker' : 'be-know'));
    topAnchorRef.current?.scrollIntoView({ behavior: 'smooth' });
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMessage(null);

    const trimmed = inputValue.trim();
    if (!trimmed) {
      setErrorMessage(t.checker.validationEmpty);
      return;
    }

    setIsLoading(true);
    try {
      const response = await fetch('/api/check', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          content: trimmed,
          language,
        }),
      });

      const data = await response.json();
      if (!response.ok) {
        setErrorMessage(
          typeof data?.error === 'string'
            ? data.error
            : 'Unable to complete the check right now. Please try again.'
        );
        return;
      }

      setReport(data as AnalysisReport);
      topAnchorRef.current?.scrollIntoView({ behavior: 'smooth' });
    } catch {
      setErrorMessage(
        'Network error while reaching the verification server. Please try again.'
      );
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div id="top" ref={topAnchorRef} className="min-h-screen flex flex-col bg-slate-50 text-slate-900">
      <Header
        t={t}
        isBeKnowOpen={activePage === 'be-know'}
        onGoHome={() => {
          setActivePage('checker');
          topAnchorRef.current?.scrollIntoView({ behavior: 'smooth' });
        }}
        onOpenBeKnow={handleOpenBeKnow}
      />

      <main className="flex-1 flex flex-col">
        {activePage === 'be-know' ? (
          <BeKnowPage
            t={t}
            language={language}
            onLanguageChange={setLanguage}
            onBackToChecker={() => {
              setActivePage('checker');
              topAnchorRef.current?.scrollIntoView({ behavior: 'smooth' });
            }}
          />
        ) : (
          <div className="flex-1 bg-gradient-to-b from-[#081121] via-[#0B172A] to-[#0F1F3A] text-white pb-20 pt-8 sm:pt-14">
            <div className="max-w-4xl mx-auto px-4 sm:px-6">
              {/* Hero Toolbar: Slogan + Language Selector */}
              <div className="flex flex-wrap items-center justify-between gap-4 mb-6 sm:mb-8">
                <p className="text-sm font-semibold tracking-wide text-emerald-400">
                  {t.slogan}
                </p>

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
                    onClick={() => setLanguage('en')}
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
                    onClick={() => setLanguage('om')}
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

              {/* Hero Headline & Value Proposition */}
              <div className="max-w-3xl mb-8 sm:mb-10">
                <h1 className="text-3xl sm:text-5xl font-extrabold tracking-tight text-white leading-[1.12] [text-wrap:balance]">
                  {t.hero.heading}
                </h1>
                <p className="mt-4 text-base sm:text-lg text-slate-300 leading-relaxed max-w-2xl">
                  {t.hero.description}
                </p>
              </div>

              {/* Active Workbench: Universal CheckerForm OR ResultsView */}
              <motion.div
                key={report ? 'results' : 'form'}
                initial={{ opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.2 }}
              >
                {report ? (
                  <ResultsView
                    key={report.metadata.checked_at}
                    report={report}
                    t={t}
                    language={language}
                    onNewCheck={handleNewCheck}
                  />
                ) : (
                  <CheckerForm
                    t={t}
                    language={language}
                    inputValue={inputValue}
                    isLoading={isLoading}
                    errorMessage={errorMessage}
                    onInputChange={setInputValue}
                    onSelectExample={handleSelectExample}
                    onSubmit={handleSubmit}
                  />
                )}
              </motion.div>
            </div>
          </div>
        )}
      </main>

      {/* Quiet Footer */}
      <footer className="bg-[#081121] text-slate-300 border-t border-white/10 py-8">
        <div className="max-w-5xl mx-auto px-4 sm:px-6 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 text-sm">
          <div className="inline-flex items-center gap-2.5">
            <LetCheckLogo size={20} />
            <p className="font-semibold text-white">{t.footer.tagline}</p>
          </div>
          <p className="text-slate-400 text-xs sm:text-sm">{t.footer.note}</p>
        </div>
      </footer>
    </div>
  );
}
