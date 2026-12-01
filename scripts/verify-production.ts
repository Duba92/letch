import assert from 'node:assert/strict';

interface CheckResult {
  name: string;
  passed: boolean;
  detail: string;
}

const MAX_VERCEL_HOBBY_DURATION_MS = 30_000;

async function main(): Promise<void> {
  const rawTarget = process.argv[2]?.trim();
  if (!rawTarget) {
    console.error(
      'Usage: bun run verify:prod <BASE_URL>\nExample: bun run verify:prod https://your-project.vercel.app'
    );
    process.exit(1);
  }

  let baseUrl: URL;
  try {
    baseUrl = new URL(rawTarget);
  } catch {
    console.error(`Invalid URL: ${rawTarget}`);
    process.exit(1);
  }

  if (baseUrl.protocol !== 'https:' && baseUrl.protocol !== 'http:') {
    console.error('Target URL must use https:// or http://');
    process.exit(1);
  }

  const origin = baseUrl.origin;
  const results: CheckResult[] = [];
  const check429 = process.argv.includes('--verify-429');

  const record = (name: string, passed: boolean, detail: string) => {
    results.push({ name, passed, detail });
    const badge = passed ? 'PASS' : 'FAIL';
    console.log(`[${badge}] ${name}: ${detail}`);
  };

  // 1. Live Home Page & CSP Verification
  try {
    const t0 = Date.now();
    const res = await fetch(`${origin}/`, { redirect: 'follow' });
    const elapsedMs = Date.now() - t0;
    const csp = res.headers.get('content-security-policy') ?? '';
    const hasScriptSelf = /\bscript-src 'self'/.test(csp);
    const hasNoUnsafeScript =
      !/script-src[^;]*'unsafe-inline'/.test(csp) &&
      !/script-src[^;]*'unsafe-eval'/.test(csp);
    const hasFrameAncestorsSelf = /\bframe-ancestors 'self'(?:;|$)/.test(csp);
    const hasFonts =
      csp.includes('https://fonts.googleapis.com') &&
      csp.includes('https://fonts.gstatic.com');

    record(
      'GET / (Frontend + Hardened CSP)',
      res.ok && hasScriptSelf && hasNoUnsafeScript && hasFrameAncestorsSelf && hasFonts,
      `HTTP ${res.status} in ${elapsedMs}ms; script-src='self'=${hasScriptSelf}, frame-ancestors='self'=${hasFrameAncestorsSelf}, fonts=${hasFonts}`
    );
  } catch (err) {
    record(
      'GET / (Frontend + Hardened CSP)',
      false,
      err instanceof Error ? err.message : 'Request failed'
    );
  }

  // 2. Live GET /api/health (Gemini availability, Upstash Auth, Distributed Rate Limit)
  let remainingAfterHealth: number | null = null;
  try {
    const t0 = Date.now();
    const res = await fetch(`${origin}/api/health`);
    const elapsedMs = Date.now() - t0;
    const bodyText = await res.text();
    const body = JSON.parse(bodyText) as {
      status?: string;
      capabilities?: {
        gemini?: boolean;
        distributedRateLimit?: boolean;
      };
      rateLimit?: {
        mode?: string;
        redisStatus?: string;
      };
    };

    const rawRemaining = res.headers.get('x-ratelimit-remaining');
    remainingAfterHealth = rawRemaining !== null ? Number(rawRemaining) : null;
    const noSecretsLeaked = !/AIza[0-9A-Za-z_-]{20,}|upstash\.io|Bearer\s+/i.test(bodyText);

    const healthy =
      res.status === 200 &&
      elapsedMs < MAX_VERCEL_HOBBY_DURATION_MS &&
      body.status === 'ok' &&
      body.capabilities?.gemini === true &&
      body.capabilities?.distributedRateLimit === true &&
      body.rateLimit?.mode === 'distributed' &&
      body.rateLimit?.redisStatus === 'CONNECTED' &&
      noSecretsLeaked;

    record(
      'GET /api/health (Gemini + Upstash + Distributed Rate Limit)',
      healthy,
      `HTTP ${res.status} in ${elapsedMs}ms; gemini=${String(body.capabilities?.gemini)}, redisStatus=${String(body.rateLimit?.redisStatus)}, mode=${String(body.rateLimit?.mode)}, remaining=${String(remainingAfterHealth)}`
    );
  } catch (err) {
    record(
      'GET /api/health (Gemini + Upstash + Distributed Rate Limit)',
      false,
      err instanceof Error ? err.message : 'Health check failed'
    );
  }

  // 3. Live POST /api/check (English) + Timeout Budget + Rate Limit Decrement
  let remainingAfterEn: number | null = null;
  try {
    const t0 = Date.now();
    const res = await fetch(`${origin}/api/check`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        content:
          'You are hired for remote work! Pay a $35 refundable USDT onboarding fee to start.',
        language: 'en',
      }),
    });
    const elapsedMs = Date.now() - t0;
    const json = (await res.json()) as {
      status?: string;
      risk_level?: string;
      metadata?: { language?: string; analysis_mode?: string };
    };
    const rawRem = res.headers.get('x-ratelimit-remaining');
    remainingAfterEn = rawRem !== null ? Number(rawRem) : null;

    assert.equal(res.status, 200);
    assert.equal(json.status, 'SUSPICIOUS');
    assert.equal(json.metadata?.language, 'en');
    assert.ok(elapsedMs < MAX_VERCEL_HOBBY_DURATION_MS);

    record(
      'POST /api/check (English)',
      true,
      `HTTP ${res.status} in ${elapsedMs}ms; verdict=${json.status}/${json.risk_level}, mode=${json.metadata?.analysis_mode}, remaining=${String(remainingAfterEn)}`
    );
  } catch (err) {
    record(
      'POST /api/check (English)',
      false,
      err instanceof Error ? err.message : 'English check failed'
    );
  }

  // 4. Live POST /api/check (Afaan Oromoo) + Rate Limit Decrement Verification
  try {
    const t0 = Date.now();
    const res = await fetch(`${origin}/api/check`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        content:
          'Herregni baankii kee ni cufama! Hatattamaan koodii OTP fi jecha icciitii kee ergi.',
        language: 'om',
      }),
    });
    const elapsedMs = Date.now() - t0;
    const json = (await res.json()) as {
      status?: string;
      risk_level?: string;
      metadata?: { language?: string; analysis_mode?: string };
    };
    const rawRem = res.headers.get('x-ratelimit-remaining');
    const remainingAfterOm = rawRem !== null ? Number(rawRem) : null;

    assert.equal(res.status, 200);
    assert.equal(json.status, 'SUSPICIOUS');
    assert.equal(json.metadata?.language, 'om');
    assert.ok(elapsedMs < MAX_VERCEL_HOBBY_DURATION_MS);

    const decremented =
      remainingAfterEn !== null &&
      remainingAfterOm !== null &&
      remainingAfterOm < remainingAfterEn;

    record(
      'POST /api/check (Afaan Oromoo)',
      true,
      `HTTP ${res.status} in ${elapsedMs}ms; verdict=${json.status}/${json.risk_level}, mode=${json.metadata?.analysis_mode}, remaining=${String(remainingAfterOm)}`
    );
    record(
      'Distributed Rate Limit Decrement',
      decremented,
      `X-RateLimit-Remaining went from ${String(remainingAfterHealth)} -> ${String(remainingAfterEn)} -> ${String(remainingAfterOm)}`
    );
  } catch (err) {
    record(
      'POST /api/check (Afaan Oromoo)',
      false,
      err instanceof Error ? err.message : 'Afaan Oromoo check failed'
    );
  }

  // Optional 429 burst check only when explicitly requested via --verify-429
  if (check429) {
    let hit429 = false;
    for (let i = 0; i < 32; i++) {
      const r = await fetch(`${origin}/api/health`);
      if (r.status === 429) {
        hit429 = true;
        break;
      }
    }
    record('Rate Limit 429 Enforcement (--verify-429)', hit429, hit429 ? 'HTTP 429 returned' : 'Did not trigger HTTP 429');
  }

  const failed = results.filter((r) => !r.passed);
  if (failed.length > 0) {
    console.error(`\nVerification completed with ${failed.length} failed check(s).`);
    process.exit(1);
  }
  console.log(`\nAll ${results.length} live endpoint checks passed.`);
}

main();
