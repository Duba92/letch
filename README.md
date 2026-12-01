# LetCheck

**Check Before You Trust.**

LetCheck is an online safety checking platform that helps people evaluate suspicious links, messages, online jobs, freelance offers, earning opportunities, and payment requests before trusting them.

---

## The Problem

- People with limited internet and cybersecurity experience often struggle to recognize online scams.
- People searching for ways to make money online are frequent targets of fake remote jobs, freelance traps, deceptive investment promises, and fraudulent earning platforms.
- Scammers rely on convincing messages, lookalike websites, impersonation, and advance-payment requests to pressure victims into acting quickly.
- Many users cannot reliably tell legitimate offers apart from fraudulent ones.
- Basic URL checkers focus mostly on raw website links and miss suspicious messages, job pitches, and payment requests.
- General AI chatbots may produce confident-sounding explanations without checking live security evidence.

Inexperienced internet users and people searching for online income are especially vulnerable to these tactics.

---

## Our Solution

LetCheck gives everyday users one place to check unfamiliar content before clicking, replying, or sending money. Users can submit:

- Suspicious website links
- SMS, WhatsApp, Telegram, and email messages
- Online job and freelance offers
- Online earning platforms and investment opportunities
- Payment requests and suspicious financial instructions

**How checking works:**

1. You paste the suspicious link, message, offer, or payment request.
2. LetCheck identifies the submission type and inspects structural and scam indicators.
3. The system queries available threat-intelligence and DNS sources and runs rule-based security analysis.
4. AI assists by turning technical findings into clear explanations and practical next steps.
5. You receive a structured result showing verified findings, warning signs, unverified gaps, and suggested actions.

LetCheck is designed to help you make better-informed decisions—it does not guarantee that any opportunity is safe or detect every scam.

---

## Who Is LetCheck For?

LetCheck is built primarily for:

- **Online money seekers** evaluating unfamiliar earning websites, side-income offers, and investment pitches
- **Job seekers** checking remote work and online employment offers
- **Freelancers** reviewing unfamiliar client offers, onboarding tasks, and payment terms
- **People who received payment requests** involving release fees, deposits, or urgent transfers
- **Beginners and less-experienced internet users** who want plain-language guidance
- **Anyone** checking an unfamiliar link or message before trusting it

---

## Before LetCheck vs. With LetCheck

| Before LetCheck | With LetCheck |
|---|---|
| Unsure whether an online job is genuine | Check suspicious job offers |
| Cannot easily recognize fake earning platforms | Analyze suspicious earning opportunities |
| Receives suspicious links without knowing what to do | Inspect links and available threat intelligence |
| Confused by suspicious messages | Receive understandable explanations |
| Does not know what to do after paying a scammer | Get situation-specific recovery guidance |
| Depends on guesses or random online advice | Make better-informed decisions using available evidence |

---

## Explore LetCheck

### Checker — Main Application

The main workbench lets anyone paste a link, message, job offer, or payment request into a single input box without needing technical knowledge. It automatically detects the content type, displays one of four clear risk classifications, explains verified evidence alongside warning signs and unverified claims, provides tailored recovery guidance if you already clicked, paid, or shared sensitive details, and supports both **English (`EN`)** and **Afaan Oromoo (`Or`)**.

![LetCheck Checker Page](./docs/screenshots/checker-page.png)

### Be Know — Understanding Online Safety

**Be Know** is an information and transparency page that explains how LetCheck inspects links and messages, how threat-intelligence sources are used, what each risk classification means (and what it does not guarantee), and how privacy and sensitive inputs are handled.

![LetCheck Be Know Page](./docs/screenshots/be-know-page.png)

---

## What Makes LetCheck Different?

- **Universal checking:** Supports links, messages, job offers, freelance pitches, earning opportunities, and payment requests—not just URLs.
- **Built for everyday users:** Explains findings in clear, non-technical language.
- **Focused on online earners and job seekers:** Targets advance-fee hiring, task scams, and fake earning platforms.
- **Evidence-based classifications:** Separates verified facts, suspicious indicators, and unverified claims.
- **AI-assisted explanations:** Uses AI to clarify results and advice rather than relying solely on AI for security verdicts.
- **Actionable recovery guidance:** Adapts next steps to whether a user already clicked a link, paid money, or shared sensitive information.
- **Bilingual interface and reports:** Full support for English and Afaan Oromoo.

---

## Risk Classifications

| Status | Meaning |
|---|---|
| `MALICIOUS` | Available trusted threat-intelligence evidence confirms a known threat. |
| `SUSPICIOUS` | Security or scam indicators suggest potential danger. |
| `NO KNOWN THREAT` | Completed checks found no known threat; **this is not a guarantee of safety**. |
| `UNKNOWN` | Available evidence is insufficient, or external verification services are unavailable. |

A `NO KNOWN THREAT` result means no threat was found in completed checks at that moment—never a promise that a site or sender is trustworthy.

---

## Technology Stack

Verified against [`package.json`](./package.json) and repository source files:

**Frontend**
- React (`19.x`)
- TypeScript
- Vite (`8.x`)
- Tailwind CSS (`4.x`)

**Backend**
- Node.js (`22.x`)
- Express.js (`4.x`)
- TypeScript

**AI**
- Google Gemini API via `@google/genai` *(recommended for plain-language interpretation and tailored advice; deterministic security checks run without it if unavailable)*

**Security and Threat Intelligence**
- OpenPhish *(live community phishing feed)*
- PhishStats *(threat lookup API)*
- URLhaus *(optional; requires `URLHAUS_AUTH_KEY`)*
- Google Public DNS *(DNS-over-HTTPS resolution checks)*
- `tldts` / Mozilla Public Suffix List *(structural domain parsing and SSRF protections)*
- Google Safe Browsing *(optional; active only if `GOOGLE_SAFE_BROWSING_API_KEY` is configured)*

**Infrastructure and Testing**
- Vercel *(configured via [`vercel.json`](./vercel.json) and [`api/index.ts`](./api/index.ts))*
- Upstash Redis *(optional REST store for distributed rate limiting; falls back to in-memory limiting when unconfigured)*
- GitHub Actions *(CI workflow in [`.github/workflows/ci.yml`](./.github/workflows/ci.yml))*
- Bun *(package manager via [`bun.lock`](./bun.lock)) with `tsx` and Node's built-in `node:test` runner*

---

## Security, Privacy and Limitations

- **No destination crawling:** LetCheck inspects URL structure and external reputation/DNS data without opening or rendering submitted destination websites.
- **Sensitive input handling:** Client-side warnings alert users who paste passwords, PINs, OTPs, or card numbers, and server-side redaction masks detected secrets before AI processing or logging.
- **Server-side credentials:** External API keys and Redis tokens stay on the backend and are not exposed to frontend code.
- **Dependence on external evidence:** Results rely on available input context and external threat-intelligence, DNS, and AI services.
- **Unlisted threats:** Because submitted pages are never visited, newly created, private, or unlisted scams may not be caught.
- **No guarantees:** `NO KNOWN THREAT` does not guarantee safety, and security controls reduce risk without promising absolute privacy or protection.

---

## Testing

- **Automated local and mock tests (`bun run test`):** Runs `36` automated tests in [`tests/letcheck.test.ts`](./tests/letcheck.test.ts) covering URL structure analysis, SSRF protections, deterministic scam heuristics, AI/feed fallback handling, rate limiting, Upstash client behavior, CSP headers, and Vercel handler/config checks using local servers and mocked providers.
- **Curated benchmark suites (inside `tests/letcheck.test.ts`):** Includes a 30-case core benchmark (**Test 27**) and a 16-case English and Afaan Oromoo edge-case benchmark (**Test 33**) executed against deterministic rules and stubbed providers. These measure regression behavior on known test cases and do **not** establish real-world detection rates.
- **Live production verification (`bun run verify:prod <url>`):** [`scripts/verify-production.ts`](./scripts/verify-production.ts) verifies a real deployed instance (`GET /` CSP headers, `GET /api/health`, live Gemini and Upstash connectivity, distributed rate-limit headers, and bilingual `POST /api/check` responses). Live deployment status must be verified directly against the deployed endpoint URL rather than inferred from local or mocked runs.

---

## Installation and Usage

**Prerequisites:** Node.js `22.x` and Bun.

1. Install dependencies reproducibly using `bun.lock`:

   ```bash
   bun install --frozen-lockfile
   ```

2. Create a local environment file from `.env.example` and configure your server-side variables (`GEMINI_API_KEY`, plus optional `UPSTASH_REDIS_REST_URL`, `UPSTASH_REDIS_REST_TOKEN`, and `URLHAUS_AUTH_KEY`):

   ```bash
   cp .env.example .env
   ```

3. Start the local development server (`http://localhost:3000`):

   ```bash
   bun run dev
   ```

Additional scripts defined in [`package.json`](./package.json):

```bash
bun run test     # Run the automated local/mock test suite
bun run lint     # Run TypeScript type checks (tsc --noEmit)
bun run build    # Build the frontend production bundle to dist/
bun run start    # Run the Node server entry (server.ts)
```

---

## API Documentation

Implemented routes in [`server/app.ts`](./server/app.ts):

- `GET /api/health` — Returns API status, non-secret service capability flags, and rate-limiter/Redis health.
- `POST /api/check` — Automatically classifies `{ content, language }` and runs the appropriate URL or text safety pipeline.
- `POST /api/check-url` — Analyzes `{ url, language }` using structural checks, DNS, threat-intelligence sources, and optional AI explanation.
- `POST /api/check-message` — Analyzes `{ content, subType, language, senderInfo }` for SMS, WhatsApp, Telegram, or email messages.
- `POST /api/check-opportunity` — Analyzes `{ content, subType, language, senderInfo }` for online jobs, freelance offers, scholarships, investments, or payment requests.
- `POST /api/generate-advice` — Returns tailored practical safety and recovery steps for `{ status, inputType, indicators, language, affectedScenario }`.

---

## License

LetCheck source code is licensed under the [MIT License](./LICENSE). Third-party dependencies and external threat-intelligence services remain subject to their respective licenses and terms.
