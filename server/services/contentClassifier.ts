import type { InputSubType } from '../../src/types/letcheck.ts';
import { analyzeUrlStructure } from './urlAnalyzer.ts';

export interface AutoClassificationResult {
  mode: 'url' | 'text';
  subType: InputSubType;
  labelKey:
    | 'website_url'
    | 'message'
    | 'online_job'
    | 'freelance_offer'
    | 'investment_offer'
    | 'payment_request'
    | 'other_opportunity';
}

function isStandaloneUrlInput(trimmed: string): boolean {
  if (!trimmed || /\s/.test(trimmed)) {
    return false;
  }

  const lower = trimmed.toLowerCase();
  if (
    lower.startsWith('http://') ||
    lower.startsWith('https://') ||
    lower.startsWith('www.') ||
    lower.startsWith('javascript:') ||
    lower.startsWith('data:') ||
    lower.startsWith('vbscript:') ||
    lower.startsWith('file:')
  ) {
    return true;
  }

  // Bare domain or IP with optional path (e.g. "paypa1-login.xyz/verify" or "wikipedia.org")
  const parsed = analyzeUrlStructure(trimmed, 'en');
  if (parsed.isValidPublicUrl) {
    return true;
  }

  // Also treat obvious single-token domain-like strings (e.g. "localhost:3000" or "127.0.0.1") as URL attempts
  if (/^[a-z0-9.-]+\.[a-z]{2,}(?:[/:?#].*)?$/i.test(trimmed)) {
    return true;
  }

  return false;
}

export function classifySubmission(rawInput: string): AutoClassificationResult {
  const trimmed = rawInput.trim();

  if (isStandaloneUrlInput(trimmed)) {
    return {
      mode: 'url',
      subType: 'website_url',
      labelKey: 'website_url',
    };
  }

  const lower = trimmed.toLowerCase();

  // 1. Investment offers
  if (
    /\b(invest|investment|roi|trading\s*pool|arbitrage|forex|crypto\s*(?:profit|doubl|trading|mining)|guaranteed\s*(?:profit|return)|passive\s*income|daily\s*profit|weekly\s*return|staking\s*reward|invastimantii|bu['’]?aa\s+(?:wabii|torbanii))\b/i.test(
      lower
    )
  ) {
    return {
      mode: 'text',
      subType: 'investment_offer',
      labelKey: 'investment_offer',
    };
  }

  // 2. Freelance opportunities
  if (
    /\b(freelanc|upwork|fiverr|client\s*(?:project|offer)|milestone|deliverable|gig\s*offer|logo\s*design|translation\s*project|retainer)\b/i.test(
      lower
    )
  ) {
    return {
      mode: 'text',
      subType: 'freelance_offer',
      labelKey: 'freelance_offer',
    };
  }

  // 3. Online / remote job offers
  if (
    /\b(job\s*offer|hiring|recruiter|hr\s*manager|remote\s*(?:work|job|role|position)|data\s*entry|salary|hourly|per\s*hour|onboarding|interview|employment|work\s*from\s*home|part[- ]time\s*job|full[- ]time\s*job|hojii\s+(?:online|remote|toora\s+interneetii)|mindaa)\b/i.test(
      lower
    )
  ) {
    const isRemote = /\b(remote|work\s*from\s*home|online\s*job|hojii\s+(?:online|remote|toora\s+interneetii))\b/i.test(lower);
    return {
      mode: 'text',
      subType: isRemote ? 'remote_work' : 'online_job',
      labelKey: 'online_job',
    };
  }

  // 4. Scholarship / business / grant opportunities
  if (
    /\b(scholarship|fellowship|tuition\s*grant|study\s*abroad|business\s*opportunity|franchise|dropshipping)\b/i.test(
      lower
    )
  ) {
    const isScholarship = /\b(scholarship|fellowship|tuition|study\s*abroad)\b/i.test(lower);
    return {
      mode: 'text',
      subType: isScholarship ? 'scholarship' : 'online_business',
      labelKey: 'other_opportunity',
    };
  }

  const looksLikeLegitConfirmation =
    /\b(payment\s+(?:was\s+)?(?:processed|confirmed|received|completed|successful|approved)|card\s+payment\s+of\b.{0,30}\b(?:approved|authorized|billed|completed)|thank\s+you\s+for\s+your\s+payment|subscription\s+(?:renewed|payment|receipt)|order\s+(?:confirmed|receipt)|invoice\s*#?[a-z0-9-]*\s+paid|no\s+action\s+(?:is\s+)?required|kaffaltiin\b.{0,40}\bmilkaa['’]?inaan\s+raawwatame|tarkaanfiin\s+dabalataa\s+hin\s+barbaachisu)\b/i.test(
      lower
    ) &&
    !/\b(trc20|erc20|gift\s*card|wallet\s*address|registration\s*fee|processing\s*fee|verification\s*fee|stamp\s*duty|release\s*fee|refundable\s*(?:\$\d+\s*)?(?:fee|deposit)|kaffaltii\s*(?:galmee|duraa|mirkaneessaa)|otp|pin|password|suspended)\b/i.test(
      lower
    );

  // 5. Payment requests (explicit fee/invoice/transfer/wallet payment instructions without job/investment/receipt confirmation context)
  if (
    !looksLikeLegitConfirmation &&
    /\b(invoice|payment\s*request|send\s*(?:money|payment|funds)|pay\s*(?:now|fee|deposit|a\s*\$\d+)|wire\s*transfer|wallet\s*address|trc20|erc20|gift\s*card|overdue\s*(?:bill|fee|balance)|clearance\s*fee|delivery\s*fee|customs\s*fee|verification\s*fee|release\s*fee|stamp\s*duty|kaffaltii\s+(?:ergi|raawwadhu|galmee|mirkaneessaa|hiikuu))\b/i.test(
      lower
    )
  ) {
    return {
      mode: 'text',
      subType: 'payment_request',
      labelKey: 'payment_request',
    };
  }

  // 6. Messages & notifications (SMS, WhatsApp, Telegram, Email alerts, OTPs, account/payment notices, script payloads)
  if (
    /\b(otp|pin\b|password|verify\s*(?:your|account)|suspended|locked|whatsapp|telegram|dear\s*(?:customer|user|member)|bank\s*alert|click\s*(?:here|the\s*link)|subject:|from:|urgent|final\s*warning|winner|prize|lottery|parcel|delivery|send|pay|payment|receipt|subscription|reply|account|bank|code|http|www\.|call\s+\+?[\d-]+|koodii|baankii|ergi|cufam)\b|<script|<iframe|on(?:error|load|click)\s*=|javascript:/i.test(
      lower
    )
  ) {
    let subType: InputSubType = 'sms';
    if (/\bwhatsapp\b/i.test(lower)) subType = 'whatsapp';
    else if (/\btelegram\b/i.test(lower)) subType = 'telegram';
    else if (
      /\b(subject:|dear\s+|sincerely|regards,|receipt|subscription|@)\b/i.test(lower)
    ) {
      subType = 'email';
    }

    return {
      mode: 'text',
      subType,
      labelKey: 'message',
    };
  }

  // 7. General text, advice, blessings, or other content
  return {
    mode: 'text',
    subType: 'other_opportunity',
    labelKey: 'other_opportunity',
  };
}
