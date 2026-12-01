import assert from 'node:assert/strict';
import test from 'node:test';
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
