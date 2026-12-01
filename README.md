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
| English-only | English-only | **Full Bilingual UX & Explanations**: English (`EN`) & Afaan Oromoo (`Or`) |

---

## Application Pages

LetCheck is organized into two focused views accessible from the persistent header bar, both supporting instant switching between **English (`EN`)** and **Afaan Oromoo (`Or`)**:

1. **Checker Page (`src/App.tsx`, `CheckerForm.tsx`, `ResultsView.tsx`)** — *Default Home View*
   - **Universal Input Workbench**: Paste any website link, SMS/WhatsApp/Telegram/email message, remote job pitch, crypto/investment offer, or payment request into one field, with a **Clear** button, one-click **See example** scenarios, and an automatic client-side alert if sensitive values (OTP, PIN, password, card digits) are detected before submitting.
   - **Evidence-Based Results View**: Displays the verdict banner (`MALICIOUS`, `SUSPICIOUS`, `NO KNOWN THREAT`, or `UNKNOWN`), **Sources Checked** attribution strip, separated **Verified Findings / Suspicious Indicators / Unverified Claims**, plain-language **Risk Rationale**, **What To Do Next** cards, interactive **Already clicked, paid, or shared information?** recovery tabs (`POST /api/generate-advice`), expandable **Technical Details** (analyzed URLs & PSL domain fields), and one-click **Copy Report**.

   ![LetCheck Checker Page](./docs/screenshots/checker-page.png)

2. **Be Know Page (`src/components/BeKnowPage.tsx`)** — *Safety Education & Transparency Guide*
   - Opened from the header **Be Know** button (with **Back to Checker** navigation and synchronized `EN` / `Or` toggle).
   - **How It Works (`#how-it-works`)**: Step-by-step overview of how LetCheck parses links, runs multi-source checks, and evaluates scam patterns.
   - **Risk Levels (`#risk-levels`)**: Plain-language guide explaining `MALICIOUS`, `SUSPICIOUS`, `NO KNOWN THREAT` (not a safety guarantee), and `UNKNOWN`.
   - **Privacy & Security (`#privacy`)**: Explains zero-crawl link inspection, automatic secret redaction, and no user account/tracking footprint.

   ![LetCheck Be Know Page](./docs/screenshots/be-know-page.png)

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
├── README.md                          # Judge, security & deployment documentation
├── walkthrough.md                     # Security audit summary, dependency audit & PoC verification
├── vercel.json                        # Vercel Hobby rewrites, static caching, Bun build & edge CSP (`frame-ancestors 'self'`)
├── .github/
│   └── workflows/
│       └── ci.yml                     # GitHub Actions CI (Node 22 + Bun frozen-lockfile test, lint, build)
├── scripts/
│   └── verify-production.ts           # Live endpoint smoke verification script (health, check, EN/Or, Upstash, headers)
├── docs/
│   └── screenshots/
│       ├── checker-page.png           # Live screenshot of Checker home page
│       └── be-know-page.png           # Live screenshot of Be Know guide page
├── api/
│   └── index.ts                       # Vercel Serverless Function entrypoint (exports Express app)
├── server.ts                          # Local dev (Vite middleware) & standalone Node HTTP runner
├── server/
│   ├── app.ts                         # Shared Express API factory (createApp) & Zod route validation
│   ├── middleware/
│   │   └── rateLimit.ts               # Vercel/proxy IP extraction, Upstash/memory stores, CORS & CSP
│   └── services/
│       ├── adviceEngine.ts            # Context-gated bilingual safety & recovery synthesizer
│       ├── checkOrchestrator.ts       # Auto, URL, and text verification pipelines
│       ├── contentClassifier.ts       # Auto category classifier (excludes clean card/subscription receipts)
│       ├── contentSignals.ts          # Advance-fee, OTP, task-scam, XSS, prompt-injection & secret redaction
│       ├── geminiAnalyzer.ts          # @google/genai structured analyzer (12s timeout, schema validation)
│       ├── riskEngine.ts              # Deterministic classification & risk rationale engine
│       ├── threatIntel.ts           # OpenPhish, PhishStats, URLhaus, Google DNS (+ optional Safe Browsing)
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
    └── letcheck.test.ts               # 36 automated unit, security, CSP, Vercel, Upstash & benchmark tests
```

---

## Live Verification & Benchmark Results

All automated metrics below come from the **mocked/local regression test suite** (`bun run test`) and dependency scanner (`bun audit`), kept strictly separate from live deployed endpoint verification (`bun run verify:prod <url>`):

- **Automated Test Suite (`bun run test`, Mocked/Local)**: **36 total — 36 passing, 0 failing, 0 skipped**.
- **Dataset A — 30-Case Core Labelled Benchmark (`Test 27`)**:
  - `N = 30` (`15` scam/phishing positives, `15` legitimate/benign negatives)
  - `TP = 15`, `FP = 0`, `TN = 15`, `FN = 0`
  - **Precision**: `100.0%` | **Recall**: `100.0%` | **False Positive Rate**: `0.0%` | **False Negative Rate**: `0.0%`
  - **Simulated External API Failure Recovery**: `4 / 4` outage scenarios (`100.0%` fallback success)
- **Dataset B — 16-Case Extended Multilingual & Edge-Case Benchmark (`Test 33`)**:
  - Covers **Afaan Oromoo** scams/blessings/receipts, **legitimate payment notices**, **URL brand impersonation**, and **URLhaus/HTML-injection malicious inputs**:
  - `N = 16` (`8` positives, `8` negatives)
  - `TP = 8`, `FP = 0`, `TN = 8`, `FN = 0`
  - **Precision**: `100.0%` | **Recall**: `100.0%` | **False Positive Rate**: `0.0%` | **False Negative Rate**: `0.0%`
  - *(Note: Benchmarks reflect LetCheck's curated deterministic + stubbed-provider regression corpora; real-world zero-day recall remains bounded by external threat-feed coverage and LetCheck's zero-crawl privacy model.)*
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

All routes enforce security headers (`Content-Security-Policy` with `script-src 'self'`, `script-src-attr 'none'`, `object-src 'none'`, `base-uri 'self'`, `form-action 'self'`, and standalone `frame-ancestors 'self'` in Vercel production, plus `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-DNS-Prefetch-Control: off`, `Permissions-Policy`, `Cache-Control: no-store`, and disabled `x-powered-by`), while `/api/*` enforces a `32kb` JSON limit, ASCII control-character stripping, origin-aware CORS, and a per-IP sliding-window rate limit (**30 requests / 60s**).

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
| `UPSTASH_REDIS_REST_URL` | Recommended on Vercel (Free Tier) | Upstash HTTPS REST endpoint for shared sliding-window rate limiting across serverless invocations. |
| `UPSTASH_REDIS_REST_TOKEN` | Recommended on Vercel (Free Tier) | Standard **read-write** Bearer token for `UPSTASH_REDIS_REST_URL`. Falls back cleanly to in-memory rate limiting if missing or unauthenticated. |
| `TRUST_PROXY` | Optional | Configures Express `trust proxy` (auto-defaults to `1` on Vercel; `true` is safely clamped to `1` to prevent `X-Forwarded-For` spoofing). |
| `APP_URL` / `ALLOWED_ORIGINS` | Optional | Strict origin allowlist (`https://host` with no `*`, paths, or trailing slashes). On Vercel, `VERCEL_URL`, `VERCEL_BRANCH_URL`, and `VERCEL_PROJECT_PRODUCTION_URL` are allowlisted automatically. |
| `NODE_ENV` / `PORT` | Local / Standalone Only | Runtime mode (`production` serves `dist/`) and HTTP port (`3000`) when running `server.ts` locally. |

Never use `VITE_` prefixes for API keys or Upstash tokens—all external API calls and secrets stay server-side inside Express (`server/app.ts` and `api/index.ts`).

---

## Quick Start & Vercel Hobby Deployment (Zero Cost)

### Local Development

Prerequisites: **Node.js 22.x** and **Bun** (`bun.lock` is the authoritative lockfile).

```bash
bun install --frozen-lockfile
cp .env.example .env
bun run dev      # Starts Express API + Vite dev server on http://localhost:3000
```

Run automated verification & production build:

```bash
bun run test     # Runs all 36 automated unit, security, Vercel & benchmark tests
bun run lint     # TypeScript type-check (tsc --noEmit)
bun run build    # Builds Vite production bundle to dist/
NODE_ENV=production bun run start
```

After deploying to Vercel, run the live production smoke verifier against your real deployed URL:

```bash
bun run verify:prod https://<your-project>.vercel.app
```

### Deploy to Vercel Hobby (Free Plan via GitHub)

1. Push this repository to **GitHub** (triggers `.github/workflows/ci.yml` on `main` pushes and pull requests).
2. Open **Vercel** -> **Add New Project** -> import the GitHub repository.
3. Verify project build settings (Vercel detects `bun.lock` automatically and reads `vercel.json`):
   - **Framework Preset**: `Vite`
   - **Build Command**: `bun run build`
   - **Output Directory**: `dist`
   - **Install Command**: Auto-detected from `bun.lock` (`bun install`)
   - **Node.js Version**: `22.x`
4. Under **Project Settings -> Environment Variables**, configure **Production** and **Preview**:
   - `GEMINI_API_KEY`
   - `UPSTASH_REDIS_REST_URL`
   - `UPSTASH_REDIS_REST_TOKEN`
   - *(Optional)* `URLHAUS_AUTH_KEY`, `ALLOWED_ORIGINS` (only if attaching extra external frontend origins), `TRUST_PROXY=1`
5. Click **Deploy**, then run `bun run verify:prod https://<your-project>.vercel.app` (or open `/api/health`) to verify `status: "ok"`, `capabilities.gemini: true`, `rateLimit.redisStatus: "CONNECTED"`, bilingual `POST /api/check`, and `frame-ancestors 'self'`.

---

## External API Licensing & Honest Limitations

- **OpenPhish Community Feed**: Used for non-commercial safety checks (15-minute cache); commercial usage requires an OpenPhish Commercial license or disabling `OpenPhishProvider`.
- **Zero-Crawl Privacy Scope**: LetCheck never fetches submitted pages, so live webpage DOMs, JS-obfuscated redirects, business registry filings, and brand-new zero-day scams may not appear in reputation feeds yet.
- **Vercel Serverless Hobby Constraints**: Serverless invocations do not share long-lived process memory across cold starts, so `UPSTASH_REDIS_REST_URL` + `UPSTASH_REDIS_REST_TOKEN` are strongly recommended for shared rate limiting; the OpenPhish 15-minute cache is per warm function instance. Function `maxDuration` is capped at `30` seconds in `vercel.json`.

## License

LetCheck source code in this repository is licensed under the [MIT License](./LICENSE). Third-party npm dependencies and external threat-intelligence APIs remain subject to their respective licenses and terms.
