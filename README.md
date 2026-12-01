# LetCheck — Check Before You Trust

**LetCheck** is a zero-cost, evidence-based online safety checking platform built to help everyday and inexperienced internet users verify suspicious links, online job offers, SMS/WhatsApp/Telegram messages, emails, investment pitches, and payment requests *before* losing money or exposing personal credentials.

Available in **English** and **Afaan Oromoo**, LetCheck pairs **zero-crawl URL & Public Suffix List (PSL) structural analysis**, **multi-source threat intelligence**, and **deterministic scam heuristics** with **structured Gemini plain-language explanations**—while strictly distinguishing **verified facts**, **suspicious indicators**, and **unverified claims**.

---

## Why LetCheck Is Different From Chatbots & Basic URL Checkers

| Ordinary AI Chatbot | Basic URL Checker | **LetCheck** |
| --- | --- | --- |
| Cannot verify live threat lists natively | Only accepts raw URLs (misses scam texts & jobs) | **Universal Auto-Detection** for URLs, SMS/WhatsApp/Telegram/Email, jobs, freelance, crypto, & payments |
| May hallucinate domain ownership or safety | Shows raw blocklist match with no action plan | **Deterministic Risk Engine** separates observed facts, heuristics, & what could *not* be verified |
| Often gives generic "be careful" replies | Cryptic hashes or scores for security experts | **Plain-Language & Context-Gated Recovery Steps** (*"I clicked"*, *"I paid"*, *"I shared OTP/PIN"*) |
| Fails silently or guesses when unsure | May treat DNS or timeouts as clean | **Honest Uncertainty (`UNKNOWN`)** when feeds fail or details are too brief—never fakes safe |
| English-only | English-only | **Full Bilingual UX & Explanations**: English & Afaan Oromoo |

---

## Core Capabilities

- **Single Universal Input (`POST /api/check`)**: Paste any suspicious link (including defanged `hxxps://...` or bare domains in messages), job pitch, payment release notice, or SMS/WhatsApp/email. LetCheck auto-classifies the submission while preserving benign blessings, general advice, and legitimate payment receipts from false alarms.
- **Zero-Crawl URL & PSL Domain Inspection**: Uses `tldts` (Mozilla Public Suffix List) to parse registered domains across multi-part suffixes (`.co.uk`, `.co.ke`), detect IANA RFC 2606/6761 reserved domains (`example.com`, `.test`, `.invalid`), catch boundary-aware brand impersonation, Punycode/IDN homographs, raw IP URLs, `@` credential tricks, URL shorteners, redirect parameters, and non-standard ports, and block SSRF targets (loopback, private CIDRs, link-local metadata, IPv4-mapped IPv6, CGNAT, wildcard DNS-rebinding domains) without ever visiting target URLs.
- **Multi-Source Free Threat Intelligence**:
  - **OpenPhish Community Live Feed** (15-minute server cache)
  - **PhishStats Threat API** (exact URL & host-verified lookups without query-string false positives)
  - **abuse.ch URLhaus API** (`URLHAUS_AUTH_KEY`)
  - **Google Public DNS-over-HTTPS** (`dns.google`, checking `NOERROR`, `NXDOMAIN`, empty answers, `SERVFAIL`, and private-IP rebinding—strictly separated from phishing reputation feeds)
  - *(Optional `GOOGLE_SAFE_BROWSING_API_KEY` supported if provided; zero paid APIs or Google Cloud Web Risk required.)*
- **Deterministic Risk Classification & Source Strip**:
  - **`MALICIOUS` (`CRITICAL`)**: Confirmed match from one or more trusted threat-intelligence feeds.
  - **`SUSPICIOUS` (`HIGH` / `MEDIUM`)**: Strong structural phishing indicators, active script/XSS payloads, prompt-injection manipulation attempts, upfront/refundable/payment-release fee demands, OTP/PIN harvesting, or irreversible payment asks.
  - **`NO KNOWN THREAT` (`LOW`)**: Completed checks found no listed threats or red flags—explicitly noting that this is **not a guarantee of safety** and HTTPS does not prove legitimacy.
  - **`UNKNOWN` (`UNKNOWN`)**: Insufficient details, reserved example domains (`example.com`), or unavailable external feeds/AI needed to verify reliably.
- **Evidence Preservation & Context-Aware Incident Recovery**: Advises saving screenshots, sender handles, and transaction IDs *before* blocking/deleting, and adapts **Already clicked, paid, or shared information?** tabs and recommendations (`POST /api/generate-advice`) specifically to the detected risk and category.

---

## Architecture

```text
├── LICENSE                            # MIT License for LetCheck source code
├── README.md                          # Judge & developer documentation
├── walkthrough.md                     # Security audit summary, dependency audit & PoC verification
├── server.ts                          # Express app factory (createApp), Zod validation & server entry
├── server/
│   ├── middleware/
│   │   └── rateLimit.ts               # Trusted-proxy IP extraction, Upstash/memory stores, CORS & headers
│   └── services/
│       ├── adviceEngine.ts            # Context-gated bilingual safety & recovery synthesizer
│       ├── checkOrchestrator.ts       # Auto, URL, and text verification pipelines
│       ├── contentClassifier.ts       # Auto category classifier (excludes clean card/subscription receipts)
│       ├── contentSignals.ts          # Advance-fee, OTP, task-scam, XSS, prompt-injection & secret redaction
│       ├── geminiAnalyzer.ts          # @google/genai structured analyzer (12s timeout, schema validation)
│       ├── riskEngine.ts              # Deterministic classification & risk rationale engine
│       ├── threatIntel.ts             # OpenPhish, PhishStats, URLhaus, Google DNS (+ optional Safe Browsing)
│       └── urlAnalyzer.ts             # Zero-crawl PSL (tldts), defanged/bare URL extraction & SSRF blocking
├── src/
│   ├── App.tsx                        # Main React 19 SPA (Checker & Be Know routing)
│   ├── components/
│   │   ├── BeKnowPage.tsx             # Dedicated How It Works, Risk Levels & Privacy guide
│   │   ├── CheckerForm.tsx            # Single universal input, clear action & sample scenarios
│   │   ├── Header.tsx                 # Brand & Be Know navigation bar
│   │   └── ResultsView.tsx            # Risk banner, sources strip, rationale, recovery tabs & copy report
│   ├── data/examples.ts               # Bilingual one-click demo scenarios
│   ├── i18n/translations.ts           # Complete English & Afaan Oromoo UI copy
│   └── types/letcheck.ts              # Shared TypeScript contracts
└── tests/
    └── letcheck.test.ts               # 31 automated unit, security, HTTP, Upstash & benchmark tests
```

---

## Live Verification & Benchmark Results

All metrics below are measured directly from the repository test suite (`npm test`) and dependency scanner (`bun audit`):

- **Automated Test Suite**: **31 total — 31 passing, 0 failing, 0 skipped**.
- **30-Case Labelled Evaluation Benchmark (`Test 27`)**:
  - `N = 30` (`15` scam/phishing positives, `15` legitimate/benign negatives)
  - `TP = 15`, `FP = 0`, `TN = 15`, `FN = 0`
  - **Precision**: `100.0%` | **Recall**: `100.0%` | **False Positive Rate**: `0.0%` | **False Negative Rate**: `0.0%`
  - **Simulated External API Failure Recovery**: `4 / 4` outage scenarios (`100.0%` fallback success)
  - *(Note: Benchmark reflects LetCheck's curated deterministic + stubbed-provider regression corpus; real-world zero-day recall remains bounded by external threat-feed coverage and LetCheck's zero-crawl privacy model.)*
- **Dependency Security Audit (`bun audit`)**: **0 known vulnerabilities** across **264 scanned packages**.

---

## Hackathon Demo Scenarios (7 Verified Scenarios)

1. **Fake Remote Job Offer** (`SUSPICIOUS` / `HIGH`): High pay (`$45/hour`) + instant hire + refundable `$35` USDT registration fee via Telegram/WhatsApp.
2. **Suspicious Phishing URL** (`SUSPICIOUS` / `HIGH`): `https://paypa1-account-restore.top/login?redirect=https://evil-collect.xyz` — triggers PayPal typosquat detection, `.top` high-abuse TLD, open redirect parameter, and live `NXDOMAIN` DNS check.
3. **Legitimate Website** (`NO KNOWN THREAT` / `LOW`): `https://www.wikipedia.org` — clean OpenPhish, PhishStats, URLhaus, and DNS checks, with explicit caveat that *No Known Threat* is not a guarantee of safety.
4. **Fake Payment Release Request** (`SUSPICIOUS` / `HIGH`): `$2,500 transfer release approved — pay $50 refundable verification and stamp duty fee via Zelle/gift card` — flagged via advance-fee release detection (`payment_request`).
5. **Legitimate Payment Notification** (`NO KNOWN THREAT` / `LOW`): Monthly subscription receipt / card purchase alert with `No action is required` — excluded from false-positive warnings.
6. **AI Provider Unavailable**: Clear scams/URLs are still caught deterministically (`SUSPICIOUS`), while ambiguous messages honestly degrade to `UNKNOWN` (`limited_local`) rather than guessing `NO KNOWN THREAT`.
7. **Threat Intelligence Outage**: Even if `Google Public DNS Lookup` returns `NOERROR`, if OpenPhish/PhishStats/URLhaus fail or time out on a clean-looking URL, LetCheck returns `UNKNOWN`—never faking safety from DNS alone.

---

## API Endpoints

All `/api/*` routes enforce a `32kb` JSON limit, ASCII control-character stripping, origin-aware CORS, security headers (`X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-DNS-Prefetch-Control: off`, `Cache-Control: no-store`, disabled `x-powered-by`), and a per-IP sliding-window rate limit (**30 requests / 60s**).

- `GET /api/health` — Returns service status, non-secret capability flags, and live rate-limiter / Upstash Redis connectivity status (`CONNECTED`, `AUTHENTICATION_ERROR`, `DISCONNECTED`, `CONFIGURED`, or `NOT_CONFIGURED`).
- `POST /api/check` — Auto-classifies `{ content, language }` and runs the full verification pipeline.
- `POST /api/check-url` — URL structure, threat-intel, DNS, and Gemini pipeline (`{ url, language }`).
- `POST /api/check-message` & `POST /api/check-opportunity` — Explicit text/opportunity pipelines (`{ content, subType, language, senderInfo }`).
- `POST /api/generate-advice` — Refreshes situation-specific safety/recovery steps (`{ status, inputType, indicators, language, affectedScenario }`).

---

## Environment Variables (100% Free-Only Setup)

LetCheck requires **zero paid services** or Google Cloud billing. Copy `.env.example` to `.env` for local runs (never commit secrets):

| Variable | Status | Purpose |
| --- | --- | --- |
| `GEMINI_API_KEY` | Recommended (Free Tier) | Enables Gemini structured plain-language interpretation & tailored advice (`gemini-4-hydrogen` with `gemini-3.1-flash-lite` fallback, 12s timeout). |
| `URLHAUS_AUTH_KEY` | Optional (Free Registration) | Enables abuse.ch URLhaus URL and host malware checks. |
| `UPSTASH_REDIS_REST_URL` | Optional (Free Tier) | Upstash HTTPS REST endpoint for shared multi-instance rate limiting. |
| `UPSTASH_REDIS_REST_TOKEN` | Optional (Free Tier) | Standard **read-write** Bearer token for `UPSTASH_REDIS_REST_URL`. Falls back cleanly to in-memory rate limiting if missing or unauthenticated. |
| `TRUST_PROXY` | Optional | Configures Express `trust proxy` (`1` on Cloud Run/Vercel; `true` is safely clamped to `1` to prevent `X-Forwarded-For` spoofing). |
| `APP_URL` / `ALLOWED_ORIGINS` | Optional | Strict origin allowlist (`https://host` with no `*`, paths, or trailing slashes) for CORS policy. |
| `NODE_ENV` / `PORT` | Optional | Runtime mode (`production` serves `dist/`) and HTTP port (default `3000`). |

---

## Quick Start & Deployment

Prerequisites: **Node.js 22+** and `npm`.

```bash
npm install
cp .env.example .env
npm run dev      # Starts Express API + Vite dev server on http://localhost:3000
```

Run verification & production build:

```bash
npm test         # Runs all 31 automated & benchmark tests
npm run lint     # TypeScript type-check (tsc --noEmit)
npm run build    # Builds Vite production bundle to dist/
NODE_ENV=production npm start
```

---

## External API Licensing & Honest Limitations

- **OpenPhish Community Feed**: Used for non-commercial safety checks (15-minute cache); commercial usage requires an OpenPhish Commercial license or disabling `OpenPhishProvider`.
- **Zero-Crawl Privacy Scope**: LetCheck never fetches submitted pages, so live webpage DOMs, JS-obfuscated redirects, business registry filings, and brand-new zero-day scams may not appear in reputation feeds yet.
- **Distributed Rate Limiting**: In `in_memory_fallback` mode if `UPSTASH_REDIS_REST_TOKEN` returns an authentication error or is unconfigured; providing a matching read-write Upstash REST token enables shared multi-instance limiting automatically.

## License

LetCheck source code in this repository is licensed under the [MIT License](./LICENSE). Third-party npm dependencies and external threat-intelligence APIs remain subject to their respective licenses and terms.
