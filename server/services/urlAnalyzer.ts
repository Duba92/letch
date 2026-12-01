import type {
  Language,
  UrlAnalysisSummary,
  UrlStructureFinding,
} from '../../src/types/letcheck.ts';

const SHORTENER_DOMAINS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'rb.gy',
  'is.gd',
  'ow.ly',
  'cutt.ly',
  'shorturl.at',
  'tiny.cc',
  'buff.ly',
  'surl.li',
  'rebrand.ly',
  'short.io',
  'clck.ru',
]);

const SUSPICIOUS_TLDS = new Set([
  'top',
  'xyz',
  'click',
  'loan',
  'work',
  'gq',
  'tk',
  'ml',
  'cf',
  'ga',
  'zip',
  'mov',
  'icu',
  'buzz',
  'cfd',
  'sbs',
  'rest',
  'fit',
]);

const REDIRECT_PARAM_NAMES = new Set([
  'redirect',
  'redirect_url',
  'redirect_uri',
  'url',
  'next',
  'target',
  'dest',
  'destination',
  'continue',
  'return',
  'return_to',
  'goto',
  'out',
  'link',
]);

const LURE_KEYWORDS = [
  'login',
  'signin',
  'verify',
  'verification',
  'otp',
  'kyc',
  'wallet',
  'claim',
  'reward',
  'bonus',
  'password',
  'unlock',
  'suspend',
  'suspended',
  'security-alert',
  'urgent',
  'airdrop',
  'giveaway',
];

interface KnownBrand {
  name: string;
  tokens: string[];
  officialDomains: string[];
}

const KNOWN_BRANDS: KnownBrand[] = [
  { name: 'PayPal', tokens: ['paypal'], officialDomains: ['paypal.com'] },
  { name: 'Google', tokens: ['google', 'gmail'], officialDomains: ['google.com', 'gmail.com', 'accounts.google.com'] },
  { name: 'Microsoft', tokens: ['microsoft', 'outlook', 'office365', 'onedrive'], officialDomains: ['microsoft.com', 'live.com', 'outlook.com', 'office.com'] },
  { name: 'Apple', tokens: ['apple', 'icloud'], officialDomains: ['apple.com', 'icloud.com'] },
  { name: 'Amazon', tokens: ['amazon', 'aws'], officialDomains: ['amazon.com', 'amazon.co.uk', 'aws.amazon.com'] },
  { name: 'Binance', tokens: ['binance'], officialDomains: ['binance.com'] },
  { name: 'Coinbase', tokens: ['coinbase'], officialDomains: ['coinbase.com'] },
  { name: 'WhatsApp', tokens: ['whatsapp'], officialDomains: ['whatsapp.com', 'wa.me'] },
  { name: 'Telegram', tokens: ['telegram'], officialDomains: ['telegram.org', 't.me'] },
  { name: 'Facebook', tokens: ['facebook', 'fb'], officialDomains: ['facebook.com', 'fb.com'] },
  { name: 'Instagram', tokens: ['instagram'], officialDomains: ['instagram.com'] },
  { name: 'LinkedIn', tokens: ['linkedin'], officialDomains: ['linkedin.com'] },
  { name: 'DHL', tokens: ['dhl'], officialDomains: ['dhl.com'] },
  { name: 'FedEx', tokens: ['fedex'], officialDomains: ['fedex.com'] },
  { name: 'USPS', tokens: ['usps'], officialDomains: ['usps.com'] },
  { name: 'Wise', tokens: ['transferwise'], officialDomains: ['wise.com'] },
  { name: 'Western Union', tokens: ['westernunion'], officialDomains: ['westernunion.com'] },
  { name: 'Upwork', tokens: ['upwork'], officialDomains: ['upwork.com'] },
  { name: 'Fiverr', tokens: ['fiverr'], officialDomains: ['fiverr.com'] },
  { name: 'Indeed', tokens: ['indeed'], officialDomains: ['indeed.com'] },
  { name: 'Netflix', tokens: ['netflix'], officialDomains: ['netflix.com'] },
  { name: 'Telebirr', tokens: ['telebirr'], officialDomains: ['ethiotelecom.et', 'telebirr.et'] },
  { name: 'M-Pesa', tokens: ['mpesa', 'safaricom'], officialDomains: ['safaricom.co.ke', 'mpesa.in'] },
  { name: 'Chase', tokens: ['chasebank'], officialDomains: ['chase.com'] },
];

function t(lang: Language, en: string, om: string): string {
  return lang === 'om' ? om : en;
}

function normalizeLeet(str: string): string {
  return str
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/7/g, 't')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');
}

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost
      );
    }
  }
  return dp[m][n];
}

export function isPrivateOrInternalHost(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    lower === 'localhost' ||
    lower.endsWith('.localhost') ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal')
  ) {
    return true;
  }

  // IPv4 literal check
  const ipv4Match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(lower);
  if (ipv4Match) {
    const octets = ipv4Match.slice(1).map((n) => Number(n));
    if (octets.some((o) => o < 0 || o > 255)) return false;
    const [a, b] = octets;
    if (a === 127) return true; // Loopback
    if (a === 10) return true; // Private 10/8
    if (a === 172 && b >= 16 && b <= 31) return true; // Private 172.16/12
    if (a === 192 && b === 168) return true; // Private 192.168/16
    if (a === 169 && b === 254) return true; // Link-local / Cloud metadata
    if (a === 0) return true;
  }

  // IPv6 loopback / unique local / link-local
  if (
    lower === '::1' ||
    lower === '::' ||
    lower.startsWith('fc') ||
    lower.startsWith('fd') ||
    lower.startsWith('fe80')
  ) {
    return true;
  }

  return false;
}

function isIpLiteral(hostname: string): boolean {
  const clean = hostname.replace(/^\[|\]$/g, '');
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(clean)) return true;
  if (/^0x[0-9a-f]+$/i.test(clean) || /^\d{8,10}$/.test(clean)) return true; // obfuscated IPv4
  if (clean.includes(':')) return true; // IPv6
  return false;
}

function detectImpersonatedBrand(hostname: string): string | null {
  const lowerHost = hostname.toLowerCase();
  const labels = lowerHost.split('.').filter(Boolean);
  if (labels.length < 2) return null;

  const registrable = labels.slice(-2).join('.');
  const secondLevel = labels[labels.length - 2] ?? '';

  for (const brand of KNOWN_BRANDS) {
    const isOfficial = brand.officialDomains.some(
      (official) => lowerHost === official || lowerHost.endsWith(`.${official}`)
    );
    if (isOfficial) return null;

    for (const token of brand.tokens) {
      // Exact brand token appearing inside an unofficial domain or subdomain
      if (
        lowerHost.includes(token) &&
        !brand.officialDomains.includes(registrable)
      ) {
        return brand.name;
      }

      // Typosquatting / leetspeak check on the main domain label
      const cleanSecond = normalizeLeet(secondLevel.replace(/[^a-z0-9]/g, ''));
      if (token.length >= 5) {
        if (cleanSecond === token) {
          return brand.name;
        }
        const parts = secondLevel.split('-').filter(Boolean);
        for (const part of parts) {
          const normPart = normalizeLeet(part);
          if (normPart.length >= 5 && levenshtein(normPart, token) <= 1) {
            return brand.name;
          }
        }
      }
    }
  }

  return null;
}

export function extractUrlsFromText(text: string): string[] {
  const found = new Set<string>();
  const urlRegex = /\b((?:https?:\/\/|www\.)[^\s<>"{}|\\^`[\]]+)/gi;
  let match: RegExpExecArray | null;
  while ((match = urlRegex.exec(text)) !== null) {
    let raw = match[1].replace(/[),.;!?]+$/, '');
    if (raw.toLowerCase().startsWith('www.')) {
      raw = `https://${raw}`;
    }
    found.add(raw);
    if (found.size >= 5) break;
  }
  return Array.from(found);
}

export function analyzeUrlStructure(
  rawInput: string,
  language: Language = 'en'
): UrlAnalysisSummary {
  const trimmed = rawInput.trim();
  const findings: UrlStructureFinding[] = [];

  const baseError = (msg: string): UrlAnalysisSummary => ({
    rawInput: trimmed,
    normalizedUrl: null,
    hostname: null,
    scheme: null,
    isValidPublicUrl: false,
    validationError: msg,
    isIpAddress: false,
    isShortener: false,
    hasPunycodeOrNonAscii: false,
    hasAtSymbol: false,
    subdomainDepth: 0,
    impersonatedBrand: null,
    redirectParamsDetected: [],
    suspiciousTld: null,
    findings,
  });

  if (!trimmed || trimmed.length > 2048 || /\s/.test(trimmed)) {
    return baseError(
      t(
        language,
        'Input is empty, too long, or contains spaces and cannot be parsed as a single valid URL.',
        'Galteen duwwaa dha, baay’ee dheeraa dha, ykn iddoo duwwaa waan qabuuf akka URL sirriitti hin fudhatamne.'
      )
    );
  }

  const lowerTrimmed = trimmed.toLowerCase();
  if (
    lowerTrimmed.startsWith('javascript:') ||
    lowerTrimmed.startsWith('data:') ||
    lowerTrimmed.startsWith('vbscript:') ||
    lowerTrimmed.startsWith('file:')
  ) {
    findings.push({
      code: 'DANGEROUS_SCHEME',
      severity: 'critical',
      title: t(
        language,
        'Unsafe non-web link scheme detected',
        'Linkiin sarara weebii hin taane kan balaa qabu argame'
      ),
      detail: t(
        language,
        `The link uses a "${lowerTrimmed.split(':')[0]}:" scheme that can execute scripts or access local files rather than opening a normal website.`,
        `Linkiin kun sarara "${lowerTrimmed.split(':')[0]}:" kan iskiriipitii hojjechiisu ykn faayila keessaa banu fayyadama.`
      ),
    });
    return baseError(
      t(
        language,
        'Unsafe script or local file URL scheme is not a valid public website link.',
        'Sararri iskiriipitii ykn faayila keessaa linkii weebsaayitii uummataa sirrii miti.'
      )
    );
  }

  const withScheme = /^https?:\/\//i.test(trimmed)
    ? trimmed
    : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    return baseError(
      t(
        language,
        'The submitted text does not match a valid website URL format.',
        'Barreeffamni ergame boca URL weebsaayitii sirrii wajjin wal hin simu.'
      )
    );
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return baseError(
      t(
        language,
        'Only http:// and https:// web links can be checked.',
        'Linkiiwwan http:// fi https:// qofatu qoratamuu danda’a.'
      )
    );
  }

  const hostname = parsed.hostname.toLowerCase();
  const isIp = isIpLiteral(hostname);

  if (!isIp && (!hostname.includes('.') || hostname.endsWith('.'))) {
    return baseError(
      t(
        language,
        'The link does not contain a complete public domain name.',
        'Linkiin kun maqaa doomeenii guutuu hin qabu.'
      )
    );
  }

  if (isPrivateOrInternalHost(hostname)) {
    return baseError(
      t(
        language,
        'This points to a local or private network address rather than a public website.',
        'Kun weebsaayitii uummataa osoo hin taane teessoo neetworkii keessoo agarsiisa.'
      )
    );
  }

  // Check for embedded @ credential trick in authority
  const authorityPart = withScheme.split('://')[1]?.split('/')[0] ?? '';
  const hasAtSymbol =
    authorityPart.includes('@') || Boolean(parsed.username || parsed.password);
  if (hasAtSymbol) {
    findings.push({
      code: 'AT_CREDENTIAL_TRICK',
      severity: 'high',
      title: t(
        language,
        'Misleading "@" symbol in web address',
        'Mallattoo "@" dogoggorsaa teessoo weebii keessatti'
      ),
      detail: t(
        language,
        'Browsers ignore text before "@" in a link, which scammers use to make a fake site look like a trusted domain.',
        'Biraawuzaroonni barreeffama "@" dura jiru dhiisu; kunis gowwoomsitoonni weebsaayitii sobaa akka amanamaatti fakkeessuuf itti fayyadamu.'
      ),
    });
  }

  // Check IP-address URL
  if (isIp) {
    findings.push({
      code: 'IP_ADDRESS_URL',
      severity: 'high',
      title: t(
        language,
        'Raw IP address used instead of domain name',
        'Maqaa doomeenii bakka bu’ee lakkoofsi IP kallattiin fayyadame'
      ),
      detail: t(
        language,
        'Legitimate businesses and employers rarely send users to raw numeric IP addresses instead of registered domain names.',
        'Dhaabbileen amanamoon maqaa doomeenii galmaa’e malee lakkoofsa IP qullaa gara fayyadamtootaatti hin ergan.'
      ),
    });
  }

  // Check Punycode or non-ASCII characters
  const hasPunycodeOrNonAscii =
    hostname.includes('xn--') || /[^\x20-\x7E]/.test(rawInput);
  if (hasPunycodeOrNonAscii) {
    findings.push({
      code: 'PUNYCODE_OR_HOMOGRAPH',
      severity: 'high',
      title: t(
        language,
        'Unusual or lookalike characters (Punycode/IDN) detected',
        'Qubeewwan addaa ykn fakkeessoo (Punycode) argamaniiru'
      ),
      detail: t(
        language,
        'The domain uses encoded or non-standard characters that can visually imitate trusted letters.',
        'Doomeeniin kun qubeewwan idilee hin taane kan qubee amanamaa fakkaatan fayyadama.'
      ),
    });
  }

  // Check URL shortener
  const isShortener = SHORTENER_DOMAINS.has(hostname);
  if (isShortener) {
    findings.push({
      code: 'URL_SHORTENER',
      severity: 'medium',
      title: t(
        language,
        'Link uses a URL shortener that hides the final destination',
        'Linkiin kun gabaabsaa URL kan bakka dhuma dhoksu fayyadama'
      ),
      detail: t(
        language,
        'Shortened links conceal where you will actually land. Do not trust them for payments, logins, or job offers without verifying.',
        'Linkiiwwan gabaabfaman eessa akka si geessan dhoksu. Kaffaltii, seensa herregaa ykn carraa hojiif osoo hin mirkaneeffatin hin amanin.'
      ),
    });
  }

  // Subdomain depth
  const labels = hostname.split('.').filter(Boolean);
  const subdomainDepth = isIp ? 0 : Math.max(0, labels.length - 2);
  if (!isIp && subdomainDepth >= 3) {
    findings.push({
      code: 'EXCESSIVE_SUBDOMAINS',
      severity: 'medium',
      title: t(
        language,
        'Unusually deep subdomain structure',
        'Caasaan sab-doomeenii baay’ee walxaxaa ta’e argame'
      ),
      detail: t(
        language,
        `This URL has ${subdomainDepth} subdomain levels (${hostname}), a pattern often used to hide the true parent domain.`,
        `URL’n kun sadarkaa sab-doomeenii ${subdomainDepth} (${hostname}) qaba; kunis doomeenii dhugaa dhoksuuf yeroo baay’ee itti fayyadamama.`
      ),
    });
  }

  // Brand impersonation
  const impersonatedBrand = isIp ? null : detectImpersonatedBrand(hostname);
  if (impersonatedBrand) {
    findings.push({
      code: 'BRAND_IMPERSONATION',
      severity: 'high',
      title: t(
        language,
        `Possible impersonation of ${impersonatedBrand}`,
        `Fakkeessuun maqaa ${impersonatedBrand} jiraachuu danda’a`
      ),
      detail: t(
        language,
        `The address "${hostname}" references or mimics "${impersonatedBrand}" on an unofficial domain.`,
        `Teessoon "${hostname}" maqaa "${impersonatedBrand}" doomeenii al-idilee irratti fakkaatee argame.`
      ),
    });
  }

  // Suspicious TLD
  const tld = !isIp && labels.length >= 2 ? labels[labels.length - 1] : null;
  const suspiciousTld = tld && SUSPICIOUS_TLDS.has(tld) ? tld : null;
  if (suspiciousTld) {
    findings.push({
      code: 'SUSPICIOUS_TLD',
      severity: 'medium',
      title: t(
        language,
        `High-abuse top-level domain (.${suspiciousTld})`,
        `Doomeenii olaanaa balaaf saaxilame (.${suspiciousTld})`
      ),
      detail: t(
        language,
        `Domains ending in ".${suspiciousTld}" are inexpensive and frequently abused in phishing and scam campaigns, though legitimate sites can occasionally use them.`,
        `Doomeeniiwwan ".${suspiciousTld}" tiin xumuraman gatii rakasa waan ta’aniif gowwoomsaaf yeroo baay’ee fayyadamamu.`
      ),
    });
  }

  // Unusual port
  if (parsed.port && parsed.port !== '80' && parsed.port !== '443') {
    findings.push({
      code: 'UNUSUAL_PORT',
      severity: 'medium',
      title: t(
        language,
        `Non-standard web port (:${parsed.port})`,
        `Poortii weebii baramaa hin taane (:${parsed.port})`
      ),
      detail: t(
        language,
        'Standard websites use ports 80 or 443. Unusual ports in user-facing links can indicate unofficial or suspicious servers.',
        'Weebsaayitoonni idilee poortii 80 ykn 443 fayyadamu. Poortiin addaa sarara al-idilee agarsiisuu danda’a.'
      ),
    });
  }

  // Redirect query parameters
  const redirectParamsDetected: string[] = [];
  parsed.searchParams.forEach((value, key) => {
    const lowerKey = key.toLowerCase();
    const lowerVal = value.toLowerCase();
    if (
      REDIRECT_PARAM_NAMES.has(lowerKey) &&
      (lowerVal.includes('http://') ||
        lowerVal.includes('https://') ||
        lowerVal.startsWith('//'))
    ) {
      redirectParamsDetected.push(key);
    }
  });
  if (redirectParamsDetected.length > 0) {
    findings.push({
      code: 'REDIRECT_PARAMETER',
      severity: 'medium',
      title: t(
        language,
        'Redirect parameter forwarding to another web address',
        'Paramiitariin gara teessoo biraatti dabarsu argame'
      ),
      detail: t(
        language,
        `Query parameter(s) (${redirectParamsDetected.join(', ')}) contain an external redirect target, which attackers use to bounce victims off trusted domains.`,
        `Paramiitariin (${redirectParamsDetected.join(', ')}) gara teessoo alaa biraatti dabarsuu waan danda’uuf of eeggannoo barbaada.`
      ),
    });
  }

  // Lure keywords in hostname/path
  const hostAndPath = `${hostname}${parsed.pathname}`.toLowerCase();
  const matchedLureKeywords = LURE_KEYWORDS.filter((kw) =>
    hostAndPath.includes(kw)
  );
  if (matchedLureKeywords.length > 0 && (suspiciousTld || impersonatedBrand || isIp || subdomainDepth >= 2)) {
    findings.push({
      code: 'CREDENTIAL_LURE_KEYWORDS',
      severity: 'medium',
      title: t(
        language,
        'Account or reward lure terms inside link address',
        'Jechoonni herrega ykn badhaasa gowwoomsaa URL keessatti argaman'
      ),
      detail: t(
        language,
        `The address includes sensitive lure terms (${matchedLureKeywords.slice(0, 3).join(', ')}) combined with other structural warning signs.`,
        `Teessoon kun jechoota xiyyeeffannoo barbaadan (${matchedLureKeywords.slice(0, 3).join(', ')}) mallattoolee shakkisiisoo biroo waliin qaba.`
      ),
    });
  }

  // Unencrypted HTTP
  if (parsed.protocol === 'http:') {
    findings.push({
      code: 'INSECURE_HTTP',
      severity: 'info',
      title: t(
        language,
        'Unencrypted connection (HTTP instead of HTTPS)',
        'Quunnamtii icciitii hin qabne (HTTPS osoo hin taane HTTP)'
      ),
      detail: t(
        language,
        'This link uses unencrypted HTTP. Never enter passwords, personal info, or payment details on an HTTP site.',
        'Linkiin kun HTTP icciitii hin qabne fayyadama. Weebsaayitii HTTP irratti jecha icciitii ykn odeeffannoo kaffaltii hin galchin.'
      ),
    });
  }

  return {
    rawInput: trimmed,
    normalizedUrl: parsed.toString(),
    hostname,
    scheme: parsed.protocol.replace(':', ''),
    isValidPublicUrl: true,
    isIpAddress: isIp,
    isShortener,
    hasPunycodeOrNonAscii,
    hasAtSymbol,
    subdomainDepth,
    impersonatedBrand,
    redirectParamsDetected,
    suspiciousTld,
    findings,
  };
}
