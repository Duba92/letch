import { ShieldCheck } from 'lucide-react';
import type { TranslationStrings } from '../i18n/translations';

interface HeaderProps {
  t: TranslationStrings;
  isBeKnowOpen: boolean;
  onGoHome: () => void;
  onOpenBeKnow: () => void;
}

export function Header({
  t,
  isBeKnowOpen,
  onGoHome,
  onOpenBeKnow,
}: HeaderProps) {
  return (
    <header className="bg-[#081121] border-b border-white/10">
      <div className="max-w-6xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-8">
        <a
          href="#top"
          onClick={(e) => {
            e.preventDefault();
            onGoHome();
          }}
          className="inline-flex items-center gap-2.5 text-lg font-bold tracking-tight text-white whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 rounded-md"
        >
          <ShieldCheck className="w-5 h-5 text-emerald-400 shrink-0" aria-hidden="true" />
          <span>{t.brand}</span>
        </a>

        <div className="shrink-0">
          <button
            type="button"
            onClick={onOpenBeKnow}
            aria-pressed={isBeKnowOpen}
            className={`px-4 py-2 min-h-[40px] text-sm font-semibold rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white ${
              isBeKnowOpen
                ? 'bg-white text-slate-950 hover:bg-slate-100'
                : 'text-slate-950 bg-emerald-400 hover:bg-emerald-300'
            }`}
          >
            {t.nav.beKnow}
          </button>
        </div>
      </div>
    </header>
  );
}
