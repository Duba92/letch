# LetCheck — Check Before You Trust

LetCheck is an AI-assisted online scam detection and practical safety advice web application built for everyday internet users—including job seekers, freelancers, students, and beginners navigating online earning platforms.

Users paste any suspicious link, message, job offer, freelance pitch, investment offer, or payment request into a single universal input box. LetCheck automatically classifies the submission, inspects URLs without ever visiting them, queries available threat-intelligence feeds, separates **verified evidence**, **suspicious indicators**, and **unverified claims**, and returns plain-language safety and incident-recovery guidance in **English** and **Afaan Oromo**.

## Key Capabilities

- **Single Universal Input with Auto-Detection**: Automatically identifies standalone website URLs, SMS/WhatsApp/Telegram/email messages, online/remote job offers, freelance offers, scholarships, investment offers, online business pitches, and payment requests (`POST /api/check`). Typed endpoints (`/api/check-url`, `/api/check-message`, `/api/check-opportunity`) are also exposed by the API.
- **Zero-Crawl URL Analysis**: Parses URL syntax locally, checks for brand impersonation, raw IP literals, Punycode/IDN homographs, `@` credential tricks, URL shorteners, non-standard ports, redirect query parameters, and dangerous schemes (`javascript:`, `data:`, `vbscript:`, `file:`), and blocks private/loopback/link-local metadata targets (SSRF protection) without ever fetching or opening submitted URLs.
- **Modular Threat Intelligence**:
  - **Built-in keyless feeds**: OpenPhish Live Feed (15-minute in-memory cache), PhishStats Threat API, and Google Public DNS-over-HTTPS (`dns.google`).
  - **Optional keyed integrations**: Google Safe Browsing API v4 (`GOOGLE_SAFE_BROWSING_API_KEY`) and abuse.ch URLhaus API (`URLHAUS_AUTH_KEY`), automatically activated when their server environment variables are configured.
  - **No fabricated verification**: Unreachable or unconfigured providers are reported as unavailable/unverified rather than clean.
- **Deterministic Risk Engine**: Final classifications (`MALICIOUS`, `SUSPICIOUS`, `NO KNOWN THREAT`, `UNKNOWN`) and risk levels (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `UNKNOWN`) are computed deterministically on the backend—never delegated solely to an LLM.
- **Practical Advice & Incident Triage**: Provides clear **Do NOT do**, **Do this instead**, **How to double-check**, and recovery steps for **I clicked a link**, **I already paid money**, and **I shared a password, PIN, or OTP** (`POST /api/generate-advice`).
- **Bilingual Support & Be Know Guide**: Full **English** (`en`) and **Afaan Oromo** (`om`) support, plus a dedicated **Be Know** reference page covering how LetCheck works, risk levels, and privacy protections.

## Architecture

```text
├── LICENSE                            # MIT License for LetCheck source code
├── README.md                          # Project & API documentation
├── server.ts                          # Express app factory (createApp), API routes & static/Vite server
├── server/
│   ├── middleware/
│   │   └── rateLimit.ts               # Trusted-proxy IP extraction, memory/Upstash stores & security headers
│   └── services/
│       ├── adviceEngine.ts            # Bilingual practical & recovery advice synthesizer
│       ├── checkOrchestrator.ts       # Auto, URL, and text verification pipelines
│       ├── contentClassifier.ts       # Automatic category detection for universal input
│       ├── contentSignals.ts          # Deterministic scam signal detection & secret redaction
│       ├── geminiAnalyzer.ts          # @google/genai structured JSON analyzer + Zod validation
│       ├── riskEngine.ts              # Deterministic 4-level risk classification engine
│       ├── threatIntel.ts             # OpenPhish, PhishStats, Google DNS, Safe Browsing & URLhaus
│       └── urlAnalyzer.ts             # Non-crawling URL structural & SSRF analyzer
├── src/
│   ├── App.tsx                        # Main React application (Checker & Be Know routing)
│   ├── components/
│   │   ├── BeKnowPage.tsx             # Dedicated How It Works, Risk Levels & Privacy page
│   │   ├── CheckerForm.tsx            # Single universal input & collapsible "See an example"
│   │   ├── Header.tsx                 # Top bar with brand & Be Know button
│   │   └── ResultsView.tsx            # Plain-language risk report & incident triage UI
│   ├── data/examples.ts               # English & Afaan Oromo sample scenarios
│   ├── i18n/translations.ts           # English & Afaan Oromo UI copy
│   └── types/letcheck.ts              # Shared TypeScript interfaces
└── tests/
    └── letcheck.test.ts               # Automated Node test suite (node:test)
```

## API Endpoints

All `/api/*` endpoints accept JSON bodies up to `32kb`, enforce a sliding-window rate limit of **30 requests per 60 seconds** per validated client IP (`429 Too Many Requests` with `Retry-After` and `{ error, retryAfterSeconds }`), and return JSON errors (`400` validation/malformed JSON, `413` payload too large, `500` unexpected server error).

### `GET /api/health`
Returns server liveness and non-secret capability flags.
- **Response (`200 OK`)**:
```json
{
  "status": "ok",
  "service": "LetCheck API",
  "capabilities": {
    "gemini": true,
    "openPhish": true,
    "phishStats": true,
    "googleDns": true,
    "googleSafeBrowsing": false,
    "urlhausConfigured": false
  }
}
```

### `POST /api/check`
Primary endpoint used by the UI. Automatically classifies the submission as a URL or text category and runs the full verification pipeline.
- **Request JSON**:
```json
{
  "content": "string (required, trimmed 5..8000 chars)",
  "subType": "optional InputSubType",
  "language": "en | om (optional, default 'en')",
  "senderInfo": "string (optional, max 240 chars)"
}
```
- **Response (`200 OK`)**: Returns an `AnalysisReport`:
```json
{
  "status": "MALICIOUS | SUSPICIOUS | NO KNOWN THREAT | UNKNOWN",
  "risk_level": "CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN",
  "summary": "Plain-language summary",
  "verified_evidence": ["..."],
  "suspicious_indicators": ["..."],
  "unverified_information": ["..."],
  "recommended_actions": ["..."],
  "actions_if_already_affected": ["..."],
  "sources": [{ "name": "...", "type": "threat_intel | url_analyzer | content_engine | ai_interpreter", "status": "checked | threat_found | unavailable | failed", "note": "..." }],
  "advice_details": {
    "do_not_do": ["..."],
    "do_this": ["..."],
    "how_to_verify": ["..."],
    "if_clicked_link": ["..."],
    "if_paid_money": ["..."],
    "if_shared_credentials": ["..."]
  },
  "metadata": {
    "input_type": "website_url | sms | whatsapp | telegram | email | online_job | remote_work | freelance_offer | scholarship | investment_offer | online_business | payment_request | other_opportunity",
    "language": "en | om",
    "checked_at": "ISO-8601 timestamp",
    "analysis_mode": "full | partial_verification | limited_local",
    "extracted_urls": ["..."],
    "url_analyses": [],
    "threat_intel_checks": [],
    "privacy_warning_triggered": false
  }
}
```

### `POST /api/check-url`
Runs the URL structure, threat-intelligence, and Gemini interpretation pipeline for a single URL.
- **Request JSON**: `{ "url": "string (required, trimmed 3..2048 chars)", "language": "en | om (optional)" }`
- **Response (`200 OK`)**: `AnalysisReport`

### `POST /api/check-message`
Runs the text and embedded-URL pipeline for messages (`subType` defaults to `"sms"`).
- **Request JSON**: `{ "content": "string (required, 5..8000 chars)", "subType": "InputSubType (optional)", "language": "en | om (optional)", "senderInfo": "string (optional, max 240 chars)" }`
- **Response (`200 OK`)**: `AnalysisReport`

### `POST /api/check-opportunity`
Runs the text and embedded-URL pipeline for job, freelance, scholarship, investment, business, or payment offers (`subType` defaults to `"online_job"`).
- **Request JSON**: `{ "content": "string (required, 5..8000 chars)", "subType": "InputSubType (optional)", "language": "en | om (optional)", "senderInfo": "string (optional, max 240 chars)" }`
- **Response (`200 OK`)**: `AnalysisReport`

### `POST /api/generate-advice`
Generates situation-specific safety and recovery guidance without re-running threat lookups.
- **Request JSON**:
```json
{
  "status": "MALICIOUS | SUSPICIOUS | NO KNOWN THREAT | UNKNOWN",
  "inputType": "InputSubType (optional, default 'other_opportunity')",
  "indicators": ["string (max 15 items, 300 chars each)"],
  "language": "en | om (optional)",
  "affectedScenario": "clicked_link | paid_money | shared_credentials | none (optional)"
}
```
- **Response (`200 OK`)**: `{ "ai_enhanced": boolean, "advice_details": PracticalAdviceSections, "recommended_actions": string[], "actions_if_already_affected": string[] }`

## Environment Variables

LetCheck works immediately with **OpenPhish**, **PhishStats**, and **Google Public DNS** without additional keys. The backend reads the following environment variables (never store real secrets in git):

| Variable | Required | Used In | Purpose |
| --- | --- | --- | --- |
| `GEMINI_API_KEY` | Recommended | `server/services/geminiAnalyzer.ts` | Enables Gemini structured interpretation (`gemini-4-hydrogen`). If absent, deterministic & threat-intel checks still run. |
| `APP_URL` | Optional | `.env.example` | Public service URL injected at runtime. |
| `PORT` | Optional | `server.ts` | HTTP listen port (default `3000`). |
| `NODE_ENV` | Optional | `server.ts`, `rateLimit.ts` | Set to `production` to serve built `dist/` static files. |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Optional | `server/services/threatIntel.ts` | Enables Google Safe Browsing API v4 URL lookups (`threatMatches:find`). |
| `URLHAUS_AUTH_KEY` | Optional | `server/services/threatIntel.ts` | Enables abuse.ch URLhaus API URL & host lookups (`Auth-Key` header). |
| `TRUST_PROXY` | Optional | `server/middleware/rateLimit.ts` | Overrides Express `trust proxy` (`false`, `true`, hop integer e.g. `1`, or `loopback`). Defaults to `1` on Vercel (`VERCEL` / `VERCEL_ENV`) and Cloud Run (`K_SERVICE`), and `false` otherwise. |
| `UPSTASH_REDIS_REST_URL` | Optional | `server/middleware/rateLimit.ts` | Upstash Redis REST endpoint for shared durable rate limiting in serverless/multi-instance deployments. |
| `UPSTASH_REDIS_REST_TOKEN` | Optional | `server/middleware/rateLimit.ts` | Bearer token for `UPSTASH_REDIS_REST_URL`. |

## Installation & Local Development

Prerequisites: **Node.js 22+** and `npm`.

1. Install dependencies:
   ```bash
   npm install
   ```
2. Configure environment variables (optional for basic URL/DNS/deterministic checks, required for AI interpretation):
   ```bash
   cp .env.example .env
   # Edit .env locally and set GEMINI_API_KEY (never commit .env)
   ```
3. Start the development server (Express API + Vite middleware):
   ```bash
   npm run dev
   ```
   Open `http://localhost:3000`.
4. Run a local production build:
   ```bash
   npm run build
   NODE_ENV=production npm start
   ```

## Vercel Deployment

LetCheck exports `createApp()` from `server.ts` (and only binds a TCP port when `server.ts` is executed directly as the main entrypoint) so it can be hosted either as a long-running Node service (`npm run build && NODE_ENV=production npm start`) or adapted for Vercel:

1. **Frontend build**: Set Build Command to `npm run build` and Output Directory to `dist`.
2. **Backend API routing**: Mount `createApp()` from `server.ts` inside your Vercel Node/Express entrypoint (for example, `api/index.ts` exporting `createApp()`) and rewrite `/api/(.*)` to that serverless function so `/api/*` requests reach Express rather than the static SPA fallback.
3. **Environment variables in Vercel Project Settings**:
   - Add `GEMINI_API_KEY` (and optionally `GOOGLE_SAFE_BROWSING_API_KEY`, `URLHAUS_AUTH_KEY`).
   - Add `UPSTASH_REDIS_REST_URL` and `UPSTASH_REDIS_REST_TOKEN` so rate limiting uses a shared, durable Redis store across all serverless invocations instead of per-isolate memory.
4. **Client IP trust on Vercel**: When `VERCEL=1` or `VERCEL_ENV` is set, LetCheck automatically prioritizes Vercel's edge-populated `x-vercel-forwarded-for` header rather than trusting client-supplied `X-Forwarded-For` prefixes.

## Testing & Verification

LetCheck uses Node's built-in test runner (`node:test` and `node:assert/strict`) executed via `tsx`:

```bash
# Run the automated test suite
npm test

# Type-check TypeScript
npm run lint

# Build the production frontend bundle
npm run build
```

Latest verified test run (`npm test`): **20 total** — **20 passing**, **0 failing**, **0 skipped**.

## Risk Classifications, Privacy & Security Limitations

- **Risk Classifications**:
  - `MALICIOUS` (`CRITICAL`): At least one trusted threat-intelligence provider confirmed a known threat match.
  - `SUSPICIOUS` (`HIGH` / `MEDIUM`): Clear structural red flags (lookalike brand, raw IP URL, Punycode, `@` trick, dangerous scheme) or deterministic scam patterns (upfront fee, OTP/PIN harvesting, guaranteed profit claims, irreversible payment requests, prompt-injection phrasing).
  - `NO KNOWN THREAT` (`LOW`): Completed checks found no listed threat or red flags—explicitly **not** a guarantee of safety for brand-new or private scams.
  - `UNKNOWN` (`UNKNOWN`): Insufficient input or external verification providers/AI were unavailable so safety could not be confirmed.
- **Privacy Practices**:
  - No user accounts, cookies, or database persistence of submitted text or URLs.
  - Detected OTP/PIN/password/CVV/seed-phrase assignments and card-like 13–19 digit sequences are masked (`[REDACTED_SENSITIVE_VALUE]` / `[REDACTED_NUMBER_SEQUENCE]`) before AI calls.
  - Security headers (`X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cache-Control: no-store`) are applied to all responses.
- **Security & Platform Limitations**:
  - **Zero Crawling**: Submitted URLs are never fetched or rendered; live page content and hidden redirects are not inspected.
  - **No Registry Verification**: LetCheck does not verify company registrations, government licenses, or recruiter identities.
  - **Client IP & Rate-Limiting Limitations**:
    - Never blindly trusts leftmost `X-Forwarded-For` entries; validates IPv4/IPv6 syntax via `net.isIP`, normalizes ports and `::ffff:` IPv4-mapped IPv6 addresses, and ignores forwarding headers when `TRUST_PROXY=false`.
    - When `UPSTASH_REDIS_REST_URL` and `UPSTASH_REDIS_REST_TOKEN` are **not** configured, rate limiting falls back to an in-memory per-instance `Map`, which does not share counters across horizontally scaled containers or serverless isolates.
    - If a reverse proxy sits behind multiple intermediate proxies (more than 1 hop) on a non-Vercel host, configure `TRUST_PROXY` to the exact trusted hop count or proxy CIDR/subnet.
    - If Redis is temporarily unreachable or client IP cannot be determined (`unidentified`), LetCheck degrades gracefully with a time-bounded sliding window so users are never permanently locked out.

## License

LetCheck source code in this repository is licensed under the [MIT License](./LICENSE). Third-party npm dependencies listed in `package.json` and external APIs (Google Gemini, OpenPhish, PhishStats, Google Public DNS, Google Safe Browsing, abuse.ch URLhaus, Upstash Redis) remain subject to their respective licenses and terms of service.
