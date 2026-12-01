import type { InputSubType, Language, PrimaryCategory } from '../types/letcheck';

export interface ExampleScenario {
  id: string;
  label: Record<Language, string>;
  category: PrimaryCategory;
  subType: InputSubType;
  content: string;
  senderInfo?: string;
}

export const EXAMPLE_SCENARIOS: ExampleScenario[] = [
  {
    id: 'fake-job-fee',
    label: {
      en: 'Fake remote job fee',
      om: 'Hojii sobaa kaffaltii gaafatu',
    },
    category: 'online_job',
    subType: 'remote_work',
    senderInfo: 'WhatsApp recruiter +44 7700 900123',
    content:
      'Congratulations! You have been selected for our Remote Data Entry Specialist role ($45/hour, $1,800/week). To start immediately, message our HR manager on Telegram and pay a refundable $35 registration and equipment activation fee via USDT (TRC20) before 5:00 PM today.',
  },
  {
    id: 'otp-sms-scam',
    label: {
      en: 'Urgent OTP bank SMS',
      om: 'SMS OTP ariifachiisaa',
    },
    category: 'message',
    subType: 'sms',
    senderInfo: 'ALERT-SECURITY',
    content:
      'FINAL WARNING: Your mobile wallet account will be suspended in 30 minutes due to unusual activity. Reply with your 6-digit OTP code or verify immediately at https://telebirr-security-verify.xyz/login to avoid permanent lock.',
  },
  {
    id: 'impersonation-url',
    label: {
      en: 'Lookalike PayPal URL',
      om: 'Linkii fakkeessaa PayPal',
    },
    category: 'website_url',
    subType: 'website_url',
    content: 'https://paypa1-account-restore.top/login?redirect=https://evil-collect.xyz',
  },
  {
    id: 'crypto-investment',
    label: {
      en: 'Guaranteed crypto return',
      om: 'Invastimantii bu’aa wabii',
    },
    category: 'investment_offer',
    subType: 'investment_offer',
    senderInfo: 'Telegram VIP Trading Group',
    content:
      'Join our AI Crypto Arbitrage pool today! Minimum deposit $200 in Bitcoin or USDT for a 100% risk-free guaranteed 35% profit every 48 hours. Limited slots — act now before registration closes tonight.',
  },
  {
    id: 'fake-payment-release',
    label: {
      en: 'Fake payment release fee',
      om: 'Kaffaltii maallaqa gadhiisuu sobaa',
    },
    category: 'payment_request',
    subType: 'payment_request',
    senderInfo: 'Global Claims Desk',
    content:
      'Your $2,500 transfer release is approved! Send a refundable $50 verification and stamp duty fee via Zelle or gift card within 2 hours to release your payment.',
  },
  {
    id: 'legit-url',
    label: {
      en: 'Legitimate reference URL',
      om: 'Linkii sirrii fakkeenyaa',
    },
    category: 'website_url',
    subType: 'website_url',
    content: 'https://www.wikipedia.org',
  },
  {
    id: 'legit-payment-notice',
    label: {
      en: 'Legitimate payment receipt',
      om: 'Nagahee kaffaltii sirrii',
    },
    category: 'message',
    subType: 'email',
    senderInfo: 'CloudBackup Billing',
    content:
      'Payment confirmation: Your monthly cloud backup subscription payment of $9.99 was processed. Receipt #4821. No action is required.',
  },
];
