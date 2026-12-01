import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import test from 'node:test';
import { createApp } from '../server.ts';
import {
  createRateLimiter,
  extractClientIp,
  MemoryRateLimitStore,
  normalizeAndValidateIp,
  parseForwardedHeaderRightmost,
  UpstashRedisRestRateLimitStore,
} from '../server/middleware/rateLimit.ts';
import {
  runAutoCheckPipeline,
  runTextCheckPipeline,
  runUrlCheckPipeline,
} from '../server/services/checkOrchestrator.ts';
import { classifySubmission } from '../server/services/contentClassifier.ts';
import {
  detectDeterministicContentSignals,
} from '../server/services/contentSignals.ts';
import {
  PhishStatsProvider,
  ThreatIntelService,
  type ThreatIntelProvider,
} from '../server/services/threatIntel.ts';
import { analyzeUrlStructure } from '../server/services/urlAnalyzer.ts';
import type { ThreatIntelCheckResult } from '../src/types/letcheck.ts';

function makeMockProvider(
  name: string,
  status: ThreatIntelCheckResult['status'],
  threatTypes: string[] = []
): ThreatIntelProvider {
  return {
    name,
    async checkUrl(normalizedUrl: string): Promise<ThreatIntelCheckResult> {
      return {
        provider: name,
        target: normalizedUrl,
        status,
        threatTypes,
        details:
          status === 'threat_found'
            ? `Confirmed threat (${threatTypes.join(', ')})`
            : status === 'checked_clean'
              ? 'No listed threat found.'
              : 'Provider unavailable.',
        checkedAt: new Date().toISOString(),
      };
    },
  };
}

const unavailableAi = async () => ({
  available: false,
  errorReason: 'Test stub: AI disabled',
});

const cleanAi = async () => ({
  available: true,
  data: {
    summary: 'No scam patterns were identified in the submitted text.',
    suspicious_indicators: [],
    unverified_claims: ['Sender identity was not independently verified.'],
    do_not_do: ['Do not send money before verifying the recipient independently.'],
    do_this: ['Verify the organization through its official website.'],
    how_to_verify: ['Look up the company domain independently.'],
    if_clicked_link: ['Close the page immediately if it looks unexpected.'],
    if_paid_money: ['Contact your bank immediately to ask about reversing the payment.'],
    if_shared_credentials: ['Change your password right away and turn on 2FA.'],
  },
});

test('1. Known malicious URL from trusted threat intel returns MALICIOUS', async () => {
  const threatIntel = new ThreatIntelService([
    makeMockProvider('Google Safe Browsing', 'threat_found', ['SOCIAL_ENGINEERING']),
    makeMockProvider('URLhaus (abuse.ch)', 'checked_clean'),
  ]);

  const report = await runUrlCheckPipeline('https://evil-phish.example.com/login', 'en', {
    threatIntel,
    interpretWithAi: unavailableAi,
  });

  assert.equal(report.status, 'MALICIOUS');
  assert.equal(report.risk_level, 'CRITICAL');
  assert.ok(report.verified_evidence.some((e) => e.includes('Google Safe Browsing')));
  assert.ok(report.advice_details.do_not_do.length > 0);
  assert.ok(report.advice_details.if_clicked_link.length > 0);
});

test('2. Legitimate URL with clean threat intel returns NO KNOWN THREAT (not safety guarantee)', async () => {
  const threatIntel = new ThreatIntelService([
    makeMockProvider('Google Safe Browsing', 'checked_clean'),
    makeMockProvider('URLhaus (abuse.ch)', 'checked_clean'),
  ]);

  const report = await runUrlCheckPipeline('https://www.wikipedia.org', 'en', {
    threatIntel,
    interpretWithAi: cleanAi,
  });

  assert.equal(report.status, 'NO KNOWN THREAT');
  assert.equal(report.risk_level, 'LOW');
  assert.match(report.summary, /not a guarantee of safety/i);
  assert.ok(report.verified_evidence.length >= 2);
});

test('3. Suspicious URL structures (brand impersonation, IP URL, redirect, SSRF blocking)', () => {
  const impersonation = analyzeUrlStructure(
    'https://paypa1-account-restore.top/login?redirect=https://other.xyz',
    'en'
  );
  assert.equal(impersonation.isValidPublicUrl, true);
  assert.equal(impersonation.impersonatedBrand, 'PayPal');
  assert.equal(impersonation.suspiciousTld, 'top');
  assert.deepEqual(impersonation.redirectParamsDetected, ['redirect']);

  const ipUrl = analyzeUrlStructure('http://198.51.100.42/verify-otp', 'en');
  assert.equal(ipUrl.isIpAddress, true);
  assert.ok(ipUrl.findings.some((f) => f.code === 'IP_ADDRESS_URL'));

  const ssrfMetadata = analyzeUrlStructure('http://169.254.169.254/latest/meta-data/', 'en');
  assert.equal(ssrfMetadata.isValidPublicUrl, false);

  const ssrfLocalhost = analyzeUrlStructure('http://127.0.0.1:8080/admin', 'en');
  assert.equal(ssrfLocalhost.isValidPublicUrl, false);
});

test('4. Fake job offer requesting upfront registration fee returns SUSPICIOUS', async () => {
  const threatIntel = new ThreatIntelService([
    makeMockProvider('Google Safe Browsing', 'unavailable'),
  ]);

  const report = await runTextCheckPipeline(
    {
      content:
        'You are hired for remote data entry ($1500/week)! Message our HR manager on WhatsApp and pay a $40 registration fee via USDT before onboarding.',
      subType: 'remote_work',
      language: 'en',
    },
    { threatIntel, interpretWithAi: unavailableAi }
  );

  assert.equal(report.status, 'SUSPICIOUS');
  assert.equal(report.risk_level, 'HIGH');
  assert.ok(
    report.suspicious_indicators.some((i) =>
      i.toLowerCase().includes('registration')
    )
  );
  assert.ok(
    report.advice_details.do_not_do.some((a) =>
      a.toLowerCase().includes('upfront')
    )
  );
});

test('5. Message requesting OTP triggers SUSPICIOUS and redacts secrets before AI', async () => {
  const signalCheck = detectDeterministicContentSignals(
    'Urgent: Your bank account will be locked in 15 minutes. Reply with your OTP: 482910 immediately.',
    'sms',
    'en'
  );

  assert.equal(signalCheck.privacyWarningTriggered, true);
  assert.ok(!signalCheck.sanitizedForModel.includes('482910'));
  assert.ok(
    signalCheck.signals.some((s) => s.code === 'CREDENTIAL_HARVEST_REQUEST')
  );

  const report = await runTextCheckPipeline(
    {
      content:
        'Your account is suspended. Send your 6-digit OTP code immediately to unlock.',
      subType: 'sms',
      language: 'en',
    },
    { interpretWithAi: unavailableAi }
  );

  assert.equal(report.status, 'SUSPICIOUS');
  assert.ok(report.advice_details.if_shared_credentials.length >= 2);
});

test('6. Suspicious investment pitch promising guaranteed returns is flagged SUSPICIOUS', async () => {
  const report = await runTextCheckPipeline(
    {
      content:
        'Join our AI crypto arbitrage pool! Deposit Bitcoin today for a guaranteed 35% profit every week, 100% risk-free. Act now before spots close!',
      subType: 'investment_offer',
      language: 'en',
    },
    { interpretWithAi: unavailableAi }
  );

  assert.equal(report.status, 'SUSPICIOUS');
  assert.ok(report.suspicious_indicators.length >= 2);
});

test('7. Unverifiable short/vague online earning offer returns UNKNOWN', async () => {
  const report = await runTextCheckPipeline(
    {
      content: 'Earn online.',
      subType: 'online_business',
      language: 'en',
    },
    { interpretWithAi: unavailableAi }
  );

  assert.equal(report.status, 'UNKNOWN');
  assert.equal(report.risk_level, 'UNKNOWN');
});

test('8. Unavailable threat intelligence on clean-looking URL returns UNKNOWN', async () => {
  const threatIntel = new ThreatIntelService([
    makeMockProvider('Google Safe Browsing', 'unavailable'),
    makeMockProvider('URLhaus (abuse.ch)', 'error'),
  ]);

  const report = await runUrlCheckPipeline('https://example-company-portal.org', 'en', {
    threatIntel,
    interpretWithAi: cleanAi,
  });

  assert.equal(report.status, 'UNKNOWN');
  assert.equal(report.risk_level, 'UNKNOWN');
  assert.ok(report.unverified_information.length >= 2);
});

test('9. Invalid or dangerous URL schemes are handled safely without execution', async () => {
  const invalidUrlReport = await runUrlCheckPipeline('not a valid url', 'en', {
    interpretWithAi: unavailableAi,
  });
  assert.equal(invalidUrlReport.status, 'UNKNOWN');

  const jsSchemeReport = await runUrlCheckPipeline('javascript:alert(1)', 'en', {
    interpretWithAi: unavailableAi,
  });
  assert.equal(jsSchemeReport.status, 'SUSPICIOUS');
  assert.equal(jsSchemeReport.risk_level, 'HIGH');
});

test('10. Multilingual Afaan Oromo output produces localized indicators and practical advice', async () => {
  const report = await runTextCheckPipeline(
    {
      content:
        'Hojii remote argachuuf kaffaltii galmee $30 USDT ergi. Koodii OTP kee ergi.',
      subType: 'online_job',
      language: 'om',
    },
    { interpretWithAi: unavailableAi }
  );

  assert.equal(report.metadata.language, 'om');
  assert.ok(
    report.advice_details.do_not_do.some((line) =>
      line.includes('Kaffaltii') || line.includes('OTP')
    )
  );
  assert.ok(
    report.advice_details.if_paid_money.some((line) =>
      line.includes('Baankii') || line.includes('maallaqa')
    )
  );
});

test('11. Automatic submission classifier identifies URLs, jobs, freelance, investments, payments, and messages', () => {
  assert.equal(classifySubmission('https://www.wikipedia.org').subType, 'website_url');
  assert.equal(classifySubmission('paypa1-verify.xyz/login').subType, 'website_url');
  assert.equal(
    classifySubmission('Remote data entry job offer: $1500/week, message HR on Telegram').labelKey,
    'online_job'
  );
  assert.equal(
    classifySubmission('Freelance Upwork client project milestone for logo design').subType,
    'freelance_offer'
  );
  assert.equal(
    classifySubmission('Join our crypto trading pool for guaranteed 30% weekly profit').subType,
    'investment_offer'
  );
  assert.equal(
    classifySubmission('Pay overdue customs fee via TRC20 wallet address now').subType,
    'payment_request'
  );
  assert.equal(
    classifySubmission('Urgent bank alert: reply with your 6-digit OTP code immediately').labelKey,
    'message'
  );
});

test('12. Universal auto-check pipeline routes URLs and scam offers without manual category selection', async () => {
  const threatIntel = new ThreatIntelService([
    makeMockProvider('OpenPhish Live Feed', 'checked_clean'),
  ]);

  const urlReport = await runAutoCheckPipeline('https://www.wikipedia.org', 'en', {
    threatIntel,
    interpretWithAi: cleanAi,
  });
  assert.equal(urlReport.metadata.input_type, 'website_url');
  assert.equal(urlReport.status, 'NO KNOWN THREAT');

  const jobReport = await runAutoCheckPipeline(
    'Congratulations! You are hired for a remote job. Pay $35 registration fee via USDT before starting.',
    'en',
    { threatIntel, interpretWithAi: unavailableAi }
  );
  assert.equal(jobReport.metadata.input_type, 'remote_work');
  assert.equal(jobReport.status, 'SUSPICIOUS');
});

async function sendHttpRequest(
  server: http.Server,
  path: string,
  headers: Record<string, string> = {}
): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: Record<string, unknown> }> {
  const addr = server.address() as AddressInfo;
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: '127.0.0.1',
        port: addr.port,
        path,
        method: 'GET',
        headers,
      },
      (res) => {
        let raw = '';
        res.on('data', (chunk) => {
          raw += chunk;
        });
        res.on('end', () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: raw ? (JSON.parse(raw) as Record<string, unknown>) : {},
          });
        });
      }
    );
    req.on('error', reject);
    req.end();
  });
}

test('13. IP validation & normalization handles IPv4, IPv6, ports, IPv4-mapped IPv6, and rejects malformed inputs', () => {
  assert.equal(normalizeAndValidateIp('203.0.113.42'), '203.0.113.42');
  assert.equal(normalizeAndValidateIp('203.0.113.42:54321'), '203.0.113.42');
  assert.equal(normalizeAndValidateIp('2001:db8::1'), '2001:db8::1');
  assert.equal(normalizeAndValidateIp('[2001:DB8::1]:443'), '2001:db8::1');
  assert.equal(normalizeAndValidateIp('::ffff:192.0.2.15'), '192.0.2.15');

  assert.equal(normalizeAndValidateIp('not-an-ip'), null);
  assert.equal(normalizeAndValidateIp('999.999.999.999'), null);
  assert.equal(normalizeAndValidateIp('unknown'), null);
  assert.equal(normalizeAndValidateIp('1.2.3.4, 5.6.7.8'), null);
  assert.equal(normalizeAndValidateIp(''), null);
  assert.equal(normalizeAndValidateIp(undefined), null);
});

test('14. Client IP extraction safely handles multiple forwarded IPs, missing headers, invalid headers, and platform headers', () => {
  // Multiple forwarded IPs: takes rightmost proxy-appended IP, never leftmost spoofed entry
  assert.equal(
    parseForwardedHeaderRightmost('1.1.1.1, 2.2.2.2, 198.51.100.77', 1),
    '198.51.100.77'
  );
  assert.equal(
    parseForwardedHeaderRightmost('1.1.1.1, 198.51.100.77, 10.0.0.5', 2),
    '198.51.100.77'
  );

  // Direct mode (trustProxy: false): ignores X-Forwarded-For and uses socket IP
  const directRes = extractClientIp(
    {
      ip: '127.0.0.1',
      headers: { 'x-forwarded-for': '8.8.8.8' },
      socket: { remoteAddress: '127.0.0.1' } as never,
      app: { get: () => false } as never,
    },
    { trustProxy: false, platform: 'standard' }
  );
  assert.equal(directRes.ip, '127.0.0.1');
  assert.equal(directRes.source, 'socket');

  // Vercel mode: prefers Vercel's trusted x-vercel-forwarded-for over spoofed X-Forwarded-For
  const vercelRes = extractClientIp(
    {
      ip: '198.51.100.99',
      headers: {
        'x-forwarded-for': '1.2.3.4',
        'x-vercel-forwarded-for': '203.0.113.88',
      },
      socket: { remoteAddress: '10.0.0.1' } as never,
      app: { get: () => 1 } as never,
    },
    { trustProxy: 1, platform: 'vercel' }
  );
  assert.equal(vercelRes.ip, '203.0.113.88');
  assert.equal(vercelRes.source, 'vercel-forwarded-for');

  // Invalid IP in req.ip falls back safely to socket peer address
  const invalidReqIpRes = extractClientIp(
    {
      ip: 'not-a-valid-ip',
      headers: { 'x-forwarded-for': '203.0.113.10, not-a-valid-ip' },
      socket: { remoteAddress: '::ffff:198.51.100.25' } as never,
      app: { get: () => 1 } as never,
    },
    { trustProxy: 1, platform: 'standard' }
  );
  assert.equal(invalidReqIpRes.ip, '198.51.100.25');
  assert.equal(invalidReqIpRes.source, 'socket');

  // Completely missing IP headers & missing socket: falls back gracefully without crashing
  const missingAllRes = extractClientIp(
    {
      ip: undefined as never,
      headers: {},
      socket: {} as never,
      app: { get: () => false } as never,
    },
    { trustProxy: false, platform: 'standard' }
  );
  assert.equal(missingAllRes.ip, null);
  assert.equal(missingAllRes.key, 'unidentified');
  assert.equal(missingAllRes.source, 'fallback');
});

test('15. Spoofed X-Forwarded-For cannot bypass rate limiting in direct or proxied mode', async () => {
  // Part A: Direct mode (trustProxy: false) — rotating spoofed X-Forwarded-For shares socket bucket
  const directApp = createApp({
    trustProxy: false,
    platform: 'standard',
    rateLimitStore: new MemoryRateLimitStore(),
    rateLimitWindowMs: 60_000,
    rateLimitMaxRequests: 3,
  });
  const directServer = http.createServer(directApp);
  await new Promise<void>((resolve) => directServer.listen(0, '127.0.0.1', resolve));

  try {
    const r1 = await sendHttpRequest(directServer, '/api/health', {
      'X-Forwarded-For': '198.51.100.1',
    });
    const r2 = await sendHttpRequest(directServer, '/api/health', {
      'X-Forwarded-For': '198.51.100.2',
    });
    const r3 = await sendHttpRequest(directServer, '/api/health', {
      'X-Forwarded-For': '198.51.100.3',
    });
    const r4 = await sendHttpRequest(directServer, '/api/health', {
      'X-Forwarded-For': '198.51.100.4',
    });

    assert.equal(r1.status, 200);
    assert.equal(r2.status, 200);
    assert.equal(r3.status, 200);
    assert.equal(r4.status, 429);
    assert.ok(Number(r4.headers['retry-after']) >= 1);
  } finally {
    await new Promise<void>((resolve) => directServer.close(() => resolve()));
  }

  // Part B: Reverse-proxy mode (trustProxy: 1) — attacker prepends spoofed IPs, proxy appends real IP at right
  const proxiedApp = createApp({
    trustProxy: 1,
    platform: 'cloudrun',
    rateLimitStore: new MemoryRateLimitStore(),
    rateLimitWindowMs: 60_000,
    rateLimitMaxRequests: 2,
  });
  const proxiedServer = http.createServer(proxiedApp);
  await new Promise<void>((resolve) => proxiedServer.listen(0, '127.0.0.1', resolve));

  try {
    // Same real client (203.0.113.77) spoofing different leftmost IPs gets blocked on 3rd request
    const p1 = await sendHttpRequest(proxiedServer, '/api/health', {
      'X-Forwarded-For': '1.1.1.1, 203.0.113.77',
    });
    const p2 = await sendHttpRequest(proxiedServer, '/api/health', {
      'X-Forwarded-For': '2.2.2.2, 3.3.3.3, 203.0.113.77',
    });
    const p3 = await sendHttpRequest(proxiedServer, '/api/health', {
      'X-Forwarded-For': '4.4.4.4, 203.0.113.77',
    });
    assert.equal(p1.status, 200);
    assert.equal(p2.status, 200);
    assert.equal(p3.status, 429);

    // Different IPv6 client has an independent bucket and is NOT blocked
    const otherClient = await sendHttpRequest(proxiedServer, '/api/health', {
      'X-Forwarded-For': '1.1.1.1, [2001:db8:cafe::1]:55123',
    });
    assert.equal(otherClient.status, 200);

    // Same IPv6 client hitting threshold is rate-limited independently
    const otherClient2 = await sendHttpRequest(proxiedServer, '/api/health', {
      'X-Forwarded-For': '2001:db8:cafe::1',
    });
    const otherClient3 = await sendHttpRequest(proxiedServer, '/api/health', {
      'X-Forwarded-For': '2001:db8:cafe::1',
    });
    assert.equal(otherClient2.status, 200);
    assert.equal(otherClient3.status, 429);
  } finally {
    await new Promise<void>((resolve) => proxiedServer.close(() => resolve()));
  }
});

test('16. Missing IP does not permanently block users and resets after sliding window expires', async () => {
  const store = new MemoryRateLimitStore();
  const windowMs = 1000;
  const maxRequests = 2;

  const d1 = await store.consume('unidentified', windowMs, maxRequests, 10_000);
  const d2 = await store.consume('unidentified', windowMs, maxRequests, 10_100);
  const d3 = await store.consume('unidentified', windowMs, maxRequests, 10_200);
  assert.equal(d1.allowed, true);
  assert.equal(d2.allowed, true);
  assert.equal(d3.allowed, false);
  assert.equal(d3.retryAfterSeconds, 1);

  // After first timestamp expires, one slot opens (one timestamp still active in window -> remaining: 0)
  const d4 = await store.consume('unidentified', windowMs, maxRequests, 11_050);
  assert.equal(d4.allowed, true);
  assert.equal(d4.remaining, 0);

  // After full window elapses past d2, all earlier slots expire -> remaining: 1
  const d5 = await store.consume('unidentified', windowMs, maxRequests, 12_200);
  assert.equal(d5.allowed, true);
  assert.equal(d5.remaining, 1);
});

test('17. Distributed Upstash Redis REST store enforces shared rate limits across instances and degrades safely on outage', async () => {
  // Simulate shared Redis state across two separate serverless instances
  const sharedRedisBuckets = new Map<string, number[]>();
  const mockFetch: typeof fetch = async (_url, init) => {
    const body = JSON.parse(String(init?.body)) as string[];
    // ["EVAL", script, "1", redisKey, now, windowMs, maxRequests, member]
    const redisKey = body[3];
    const now = Number(body[4]);
    const windowMs = Number(body[5]);
    const maxRequests = Number(body[6]);

    const cutoff = now - windowMs;
    const current = (sharedRedisBuckets.get(redisKey) ?? []).filter((ts) => ts > cutoff);
    if (current.length >= maxRequests) {
      sharedRedisBuckets.set(redisKey, current);
      return new Response(
        JSON.stringify({ result: [0, 0, current[0] ?? now] }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    current.push(now);
    sharedRedisBuckets.set(redisKey, current);
    return new Response(
      JSON.stringify({ result: [1, maxRequests - current.length, now] }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  };

  const storeA = new UpstashRedisRestRateLimitStore({
    restUrl: 'https://redis.example.test',
    restToken: 'test-token',
    fetchFn: mockFetch,
  });
  const storeB = new UpstashRedisRestRateLimitStore({
    restUrl: 'https://redis.example.test',
    restToken: 'test-token',
    fetchFn: mockFetch,
  });

  const baseNow = 100_000;
  // Instance A accepts 2 requests, Instance B shares state and blocks the 3rd request
  assert.equal((await storeA.consume('203.0.113.9', 60_000, 2, baseNow)).allowed, true);
  assert.equal((await storeB.consume('203.0.113.9', 60_000, 2, baseNow + 10)).allowed, true);
  const blockedOnB = await storeB.consume('203.0.113.9', 60_000, 2, baseNow + 20);
  assert.equal(blockedOnB.allowed, false);
  assert.equal(blockedOnB.retryAfterSeconds, 60);

  // Verify middleware falls back gracefully when Redis store errors instead of permanently blocking
  const failingStore = new UpstashRedisRestRateLimitStore({
    restUrl: 'https://redis.example.test',
    restToken: 'test-token',
    fetchFn: async () => {
      throw new Error('Network unreachable');
    },
  });
  const fallbackApp = createApp({
    trustProxy: false,
    rateLimitStore: failingStore,
    rateLimitMaxRequests: 2,
  });
  const fallbackServer = http.createServer(fallbackApp);
  await new Promise<void>((resolve) => fallbackServer.listen(0, '127.0.0.1', resolve));
  try {
    const res1 = await sendHttpRequest(fallbackServer, '/api/health');
    const res2 = await sendHttpRequest(fallbackServer, '/api/health');
    const res3 = await sendHttpRequest(fallbackServer, '/api/health');
    assert.equal(res1.status, 200);
    assert.equal(res2.status, 200);
    assert.equal(res3.status, 429);
  } finally {
    await new Promise<void>((resolve) => fallbackServer.close(() => resolve()));
  }

  // Direct middleware invocation sanity check with missing IP headers
  const limiter = createRateLimiter({
    windowMs: 60_000,
    maxRequests: 2,
    trustProxy: false,
    store: new MemoryRateLimitStore(),
  });
  let nextCalls = 0;
  const headersOut: Record<string, string> = {};
  const mockRes = {
    setHeader: (k: string, v: string) => {
      headersOut[k] = v;
    },
    status: () => ({ json: () => undefined }),
  };
  await limiter(
    { headers: {}, socket: {}, app: { get: () => false } } as never,
    mockRes as never,
    () => {
      nextCalls++;
    }
  );
  assert.equal(nextCalls, 1);
  assert.equal(headersOut['X-RateLimit-Remaining'], '1');
});

test('18. Already-affected recovery steps dynamically adapt to each check result and category', async () => {
  const threatIntel = new ThreatIntelService([
    makeMockProvider('OpenPhish Live Feed', 'checked_clean'),
  ]);

  const phishingReport = await runAutoCheckPipeline(
    'https://paypa1-account-restore.top/login',
    'en',
    { threatIntel, interpretWithAi: unavailableAi }
  );

  const cryptoReport = await runAutoCheckPipeline(
    'Deposit USDT into our crypto trading pool for guaranteed 40% weekly profit!',
    'en',
    { threatIntel, interpretWithAi: unavailableAi }
  );

  const cleanReport = await runAutoCheckPipeline(
    'https://www.wikipedia.org',
    'en',
    { threatIntel, interpretWithAi: cleanAi }
  );

  // Each result produces distinct recovery guidance tailored to its threat/category
  assert.ok(
    phishingReport.advice_details.if_clicked_link.some((line) =>
      line.includes('PayPal')
    )
  );
  assert.ok(
    cryptoReport.advice_details.if_paid_money.some((line) =>
      line.toLowerCase().includes('withdrawal') ||
      line.toLowerCase().includes('wallet')
    )
  );
  assert.ok(
    cryptoReport.advice_details.if_shared_credentials.some((line) =>
      line.toLowerCase().includes('seed') ||
      line.toLowerCase().includes('wallet')
    )
  );
  assert.notDeepEqual(
    phishingReport.advice_details.if_clicked_link,
    cleanReport.advice_details.if_clicked_link
  );
  assert.notDeepEqual(
    cryptoReport.advice_details.if_paid_money,
    cleanReport.advice_details.if_paid_money
  );
});

test('19. PhishStats ignores query-string host false positives and contentSignals catches customs/mobile-money scams without AI', async () => {
  // Simulate PhishStats returning a phishing entry on another domain whose query string mentions www.google.com
  const mockPhishStatsFetch: typeof fetch = async (input) => {
    const urlStr = decodeURIComponent(String(input));
    if (urlStr.includes('url,eq')) {
      return new Response(JSON.stringify([]), { status: 200 });
    }
    return new Response(
      JSON.stringify([
        {
          url: 'https://fnbo.publicvm.com/login?next=https://www.google.com/',
          score: 7,
        },
      ]),
      { status: 200 }
    );
  };

  const phishStats = new PhishStatsProvider(mockPhishStatsFetch);
  const googleResult = await phishStats.checkUrl(
    'https://www.google.com/',
    'www.google.com'
  );
  assert.equal(googleResult.status, 'checked_clean');

  // Even on a non-multi-tenant domain, query-string mention on another host must not trigger a host match
  const acmeResult = await phishStats.checkUrl(
    'https://acme-example.org/',
    'acme-example.org'
  );
  assert.equal(acmeResult.status, 'checked_clean');

  // Subtle parcel/customs + mobile-money scam caught deterministically even when AI is unavailable
  const customsScam = await runAutoCheckPipeline(
    'Hello friend, my uncle works at customs and can clear your package if you send $25 to his mobile money number.',
    'en',
    {
      threatIntel: new ThreatIntelService([
        makeMockProvider('OpenPhish Live Feed', 'checked_clean'),
      ]),
      interpretWithAi: unavailableAi,
    }
  );
  assert.equal(customsScam.status, 'SUSPICIOUS');
  assert.equal(customsScam.risk_level, 'HIGH');
});

test('20. General advice, blessings, and greetings (English and Afaan Oromo) return NO KNOWN THREAT without false suspicious/UNKNOWN labels', async () => {
  const samples = [
    { text: 'May God bless you and protect your family with peace.', lang: 'en' as const },
    { text: 'God bless you!', lang: 'en' as const },
    { text: 'Always save part of your income and never rush big decisions.', lang: 'en' as const },
    { text: 'Waaqayyo si haa eebbisu, nagaa siif haa kennu.', lang: 'om' as const },
  ];

  for (const sample of samples) {
    const classified = classifySubmission(sample.text);
    assert.equal(classified.subType, 'other_opportunity');

    const report = await runAutoCheckPipeline(sample.text, sample.lang, {
      interpretWithAi: unavailableAi,
    });
    assert.equal(report.status, 'NO KNOWN THREAT');
    assert.equal(report.risk_level, 'LOW');
    assert.equal(report.metadata.input_type, 'other_opportunity');
    assert.ok(
      !report.unverified_information.some((u) =>
        u.toLowerCase().includes('business registration')
      )
    );
    assert.ok(
      !report.advice_details.how_to_verify.some((h) =>
        h.toLowerCase().includes('spelling of the web domain')
      )
    );
  }

  // Ensure short vague commercial/earning pitches and urgent OTP messages still behave strictly as expected
  const earnOnline = await runAutoCheckPipeline('Earn online.', 'en', {
    interpretWithAi: unavailableAi,
  });
  assert.notEqual(earnOnline.status, 'NO KNOWN THREAT');

  const otpAlert = classifySubmission(
    'Urgent bank alert: reply with your 6-digit OTP code immediately'
  );
  assert.equal(otpAlert.labelKey, 'message');
});
