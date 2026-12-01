import {
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  Loader2,
  Search,
} from 'lucide-react';
import { type FormEvent, useState } from 'react';
import { EXAMPLE_SCENARIOS, type ExampleScenario } from '../data/examples';
import type { TranslationStrings } from '../i18n/translations';
import type { Language } from '../types/letcheck';

interface CheckerFormProps {
  t: TranslationStrings;
  language: Language;
  inputValue: string;
  isLoading: boolean;
  errorMessage: string | null;
  onInputChange: (val: string) => void;
  onSelectExample: (example: ExampleScenario) => void;
  onSubmit: (e: FormEvent) => void;
}

function looksLikeSecretInput(text: string): boolean {
  if (!text) return false;
  const secretRegex =
    /\b(otp|pin|password|passcode|cvv|cvc|seed\s*phrase)\s*[:=is]+\s*[A-Za-z0-9!@#$%^&*_-]{4,}/i;
  const cardRegex = /\b(?:\d[ -]*?){13,19}\b/;
  return secretRegex.test(text) || cardRegex.test(text);
}

export function CheckerForm({
  t,
  language,
  inputValue,
  isLoading,
  errorMessage,
  onInputChange,
  onSelectExample,
  onSubmit,
}: CheckerFormProps) {
  const [showExamples, setShowExamples] = useState(false);
  const showSensitiveWarning = looksLikeSecretInput(inputValue);

  return (
    <section
      id="checker"
      aria-labelledby="checker-heading"
      className="bg-white rounded-2xl border border-slate-200 shadow-xl shadow-slate-950/15 p-5 sm:p-8"
    >
      <div className="mb-5">
        <h2
          id="checker-heading"
          className="text-xl sm:text-2xl font-bold text-slate-900 tracking-tight"
        >
          {t.checker.title}
        </h2>
        <p className="mt-1.5 text-sm sm:text-base text-slate-600">
          {t.checker.subtitle}
        </p>
        <p className="mt-2 text-xs font-medium text-slate-500">
          {t.checker.scopeSummary}
        </p>
      </div>

      <form onSubmit={onSubmit} className="space-y-4" noValidate>
        <div>
          <label
            htmlFor="letcheck-universal-input"
            className="sr-only"
          >
            {t.checker.universalLabel}
          </label>
          <textarea
            id="letcheck-universal-input"
            rows={5}
            value={inputValue}
            onChange={(e) => onInputChange(e.target.value)}
            placeholder={t.checker.universalPlaceholder}
            className="w-full px-4 py-4 rounded-xl border border-slate-300 bg-slate-50/70 text-slate-900 text-base leading-relaxed placeholder:text-slate-400 focus:bg-white focus:outline-none focus:ring-2 focus:ring-[#0B172A] focus:border-[#0B172A]"
          />
        </div>

        {/* Unobtrusive real-time secret warning */}
        {showSensitiveWarning && (
          <div
            role="alert"
            className="flex items-start gap-2.5 p-3.5 rounded-xl border border-amber-300 bg-amber-50 text-amber-900 text-sm"
          >
            <AlertTriangle className="w-4 h-4 mt-0.5 shrink-0 text-amber-600" aria-hidden="true" />
            <span>{t.checker.sensitiveWarning}</span>
          </div>
        )}

        {/* Validation / API Error Message */}
        {errorMessage && (
          <div
            role="alert"
            className="flex items-start gap-2.5 p-3.5 rounded-xl border border-red-300 bg-red-50 text-red-900 text-sm"
          >
            <AlertTriangle className="w-4 h-4 mt-0.5 shrink-0 text-red-600" aria-hidden="true" />
            <span>{errorMessage}</span>
          </div>
        )}

        {/* Primary Action & Honest Checking Feedback */}
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 pt-1">
          <div className="min-h-[24px] flex items-center gap-3">
            {inputValue.length > 0 && !isLoading && (
              <button
                type="button"
                onClick={() => onInputChange('')}
                className="text-xs sm:text-sm font-semibold text-slate-500 hover:text-slate-900 underline underline-offset-4 py-1 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 rounded whitespace-nowrap shrink-0"
              >
                {t.checker.clearButton}
              </button>
            )}
            {isLoading && (
              <p
                role="status"
                aria-live="polite"
                className="text-xs sm:text-sm text-slate-600"
              >
                {t.checker.checkingProgressNote}
              </p>
            )}
          </div>

          <button
            type="submit"
            disabled={isLoading}
            className="inline-flex items-center justify-center gap-2.5 px-7 py-3.5 min-h-[48px] w-full sm:w-auto rounded-xl bg-[#0B172A] hover:bg-[#132542] disabled:bg-slate-400 text-white font-semibold text-base transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:cursor-not-allowed focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500"
          >
            {isLoading ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin shrink-0" aria-hidden="true" />
                <span>{t.checker.checkingButton}</span>
              </>
            ) : (
              <>
                <Search className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>{t.checker.submitButton}</span>
              </>
            )}
          </button>
        </div>
      </form>

      {/* Small Optional "See an example" Disclosure */}
      <div className="mt-5 pt-4 border-t border-slate-200/80">
        <button
          type="button"
          onClick={() => setShowExamples((prev) => !prev)}
          aria-expanded={showExamples}
          className="inline-flex items-center gap-1.5 text-xs sm:text-sm font-semibold text-slate-600 hover:text-slate-900 py-1 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900 rounded"
        >
          <span>
            {showExamples
              ? t.checker.hideExampleToggle
              : t.checker.seeExampleToggle}
          </span>
          {showExamples ? (
            <ChevronUp className="w-4 h-4" aria-hidden="true" />
          ) : (
            <ChevronDown className="w-4 h-4" aria-hidden="true" />
          )}
        </button>

        {showExamples && (
          <div className="mt-3 p-3.5 rounded-xl border border-slate-200 bg-slate-50">
            <p className="text-xs font-medium text-slate-600 mb-2.5">
              {t.checker.examplesInstruction}
            </p>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              {EXAMPLE_SCENARIOS.map((example) => (
                <button
                  key={example.id}
                  type="button"
                  onClick={() => {
                    onSelectExample(example);
                    setShowExamples(false);
                  }}
                  className="text-left px-3 py-2.5 min-h-[40px] rounded-lg border border-slate-200 bg-white hover:bg-slate-100 text-xs sm:text-sm font-medium text-slate-800 transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-slate-900"
                >
                  {example.label[language]}
                </button>
              ))}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
