# LetCheck — Check Before You Trust

LetCheck is an AI-assisted online scam detection and practical safety advice web application built for everyday internet users—including job seekers, freelancers, students, and beginners navigating online earning platforms.

Instead of vague warnings, LetCheck separates **verified evidence**, **suspicious indicators**, and **unverified claims**, classifies risk transparently, and provides immediate, situation-specific **DO / DON'T**, **independent verification**, and **already-affected recovery** guidance in **English** and **Afaan Oromo**.

## Key Capabilities

- **Multi-Type Verification**: Check Website URLs, SMS, WhatsApp, Telegram, Emails, Online Jobs, Remote Work, Freelance Offers, Scholarships, Investment Offers, Online Business Pitches, and Payment Requests.
- **Zero-Crawl URL Analysis**: Inspects link syntax, brand impersonation, raw IP literals, Punycode/IDN homographs, `@` credential tricks, URL shorteners, redirect parameters, and blocks private/internal network addresses (SSRF protection) without ever opening or crawling suspicious websites.
- **Modular Threat Intelligence**: Runs out of the box with **OpenPhish Live Feed**, **PhishStats Threat API**, and **Google Public DNS-over-HTTPS** (no extra API keys needed), and automatically adds **Google Safe Browsing API v4** and **abuse.ch URLhaus API** whenever configured. Never fabricates external lookups—if a provider is unreachable, it is marked unverified.
- **Transparent Risk Engine**: Risk classification (`MALICIOUS`, `SUSPICIOUS`, `NO KNOWN THREAT`, `UNKNOWN`) is computed deterministically by backend rules rather than delegated blindly to an LLM.
- **Practical Advice & Recovery Triage**: Tailored step-by-step advice for what not to do, what to do, how to verify independently, and what to do if the user already clicked a link, transferred money, or shared a password/PIN/OTP.
- **Bilingual Support**: Full English (`en`) and Afaan Oromo (`om`) interface and output support.

## Architecture

```text
├── server.ts                          # Express server + Vite middleware + API routes
├── server/
│   ├── middleware/rateLimit.ts        # Sliding-window rate limiter & security headers
│   └── services/
│       ├── urlAnalyzer.ts             # Non-crawling URL parser, SSRF & impersonation checks
│       ├── threatIntel.ts             # OpenPhish, PhishStats, Google DoH, Safe Browsing & URLhaus
│       ├── contentSignals.ts          # Deterministic scam signals & secret redaction
│       ├── geminiAnalyzer.ts          # @google/genai structured JSON interpreter + Zod validation
│       ├── riskEngine.ts              # Deterministic 4-level classification engine
│       ├── adviceEngine.ts            # Bilingual 11-point practical advice synthesizer
│       └── checkOrchestrator.ts       # End-to-end verification pipeline
├── src/
│   ├── App.tsx                        # Responsive React application
│   ├── components/                    # Header, CheckerForm, ResultsView
│   ├── data/examples.ts               # Bilingual demo scenarios
│   ├── i18n/translations.ts           # English & Afaan Oromo UI translations
│   └── types/letcheck.ts              # Shared TypeScript contracts
└── tests/
    └── letcheck.test.ts               # Automated Node test suite
```

## API Endpoints

- `POST /api/check-url` — Analyzes URL structure, queries threat intelligence, and returns structured assessment + practical advice.
- `POST /api/check-message` — Analyzes SMS, WhatsApp, Telegram, or Email messages (including embedded URLs).
- `POST /api/check-opportunity` — Analyzes job, remote work, freelance, scholarship, investment, business, or payment offers.
- `POST /api/generate-advice` — Refines practical safety and recovery steps for a specific situation.
- `GET /api/health` — Returns service health and boolean capability flags (never exposes secrets).

## Environment Variables

LetCheck works immediately with no extra environment variables required. `GEMINI_API_KEY` is provided automatically in the runtime environment to power AI interpretation; all URL reputation and DNS verification feeds work with zero configuration.

## Installation & Local Development

```bash
npm install
npm run dev
```

The server listens on `http://localhost:3000`.

## Testing & Verification

```bash
# Run automated test suite (10 core security & classification test cases)
npm test

# Type-check TypeScript
npm run lint

# Build production frontend bundle
npm run build
```

## Security Controls & Limitations

- **Zero Crawling**: Submitted URLs are never fetched or rendered by the server.
- **Prompt Injection Isolation**: User submissions are wrapped inside `<untrusted_user_submission>` boundaries and validated with Zod schemas; deterministic backend rules control final risk classification.
- **No Sensitive Persistence**: Submissions are processed in memory and not stored in a database. Any detected OTP/PIN/card-like sequences are masked before AI calls.
- **Limitations**:
  - `NO KNOWN THREAT` means checked databases had no listing at the time of inspection—it is **not** a guarantee of safety.
  - LetCheck does not verify corporate registry filings, government licenses, or whether an unconfigured external threat provider would have flagged a link.
  - When external verification providers are unavailable and no clear multi-indicator scam pattern is present, LetCheck returns `UNKNOWN`.
