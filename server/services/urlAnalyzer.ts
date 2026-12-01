import { parse as parseDomain } from 'tldts';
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

const RESERVED_EXAMPLE_DOMAINS = new Set([
  'example.com',
  'example.org',
  'example.net',
  'example.edu',
]);

const DNS_REBINDING_WILDCARD_DOMAINS = [
  'nip.io',
  'sslip.io',
  'xip.io',
  'localtest.me',
  'lvh.me',
  'vcap.me',
];

interface KnownBrand {
  name: string;
  tokens: string[];
  officialDomains: string[];
}

const KNOWN_BRANDS: KnownBrand[] = [
  { name: 'PayPal', tokens: ['paypal'], officialDomains: ['paypal.com'] },
  {
    name: 'Google',
    tokens: ['google', 'gmail'],
    officialDomains: ['google.com', 'gmail.com'],
  },
  {
    name: 'Microsoft',
    tokens: ['microsoft', 'outlook', 'office365', 'onedrive'],
    officialDomains: ['microsoft.com', 'live.com', 'outlook.com', 'office.com'],
  },
  { name: 'Apple', tokens: ['apple', 'icloud'], officialDomains: ['apple.com', 'icloud.com'] },
  { name: 'Amazon', tokens: ['amazon', 'aws'], officialDomains: ['amazon.com', 'amazon.co.uk'] },
  { name: 'Binance', tokens: ['binance'], officialDomains: ['binance.com'] },
  { name: 'Coinbase', tokens: ['coinbase'], officialDomains: ['coinbase.com'] },
  { name: 'WhatsApp', tokens: ['whatsapp'], officialDomains: ['whatsapp.com', 'wa.me'] },
  { name: 'Telegram', tokens: ['telegram'], officialDomains: ['telegram.org', 't.me'] },
  { name: 'Facebook', tokens: ['facebook'], officialDomains: ['facebook.com', 'fb.com'] },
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

function isPrivateIpv4Octets(octets: number[]): boolean {
  if (octets.length !== 4 || octets.some((o) => Number.isNaN(o) || o < 0 || o > 255)) {
    return false;
  }
  const [a, b] = octets;
  if (a === 127) return true; // Loopback 127.0.0.0/8
  if (a === 10) return true; // Private 10.0.0.0/8
  if (a === 172 && b >= 16 && b <= 31) return true; // Private 172.16.0.0/12
  if (a === 192 && b === 168) return true; // Private 192.168.0.0/16
  if (a === 169 && b === 254) return true; // Link-local / Cloud metadata 169.254.0.0/16
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
  if (a === 0) return true; // Current network 0.0.0.0/8
  if (a >= 224) return true; // Multicast & reserved 224.0.0.0/4+
  return false;
}

export function isPrivateOrInternalHost(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    lower === 'localhost' ||
    lower.endsWith('.localhost') ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal') ||
    lower.endsWith('.home.arpa')
  ) {
    return true;
  }

  // IPv4 literal check
  const ipv4Match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(lower);
  if (ipv4Match) {
    const octets = ipv4Match.slice(1).map((n) => Number(n));
    if (isPrivateIpv4Octets(octets)) return true;
  }

  // IPv4-mapped IPv6 addresses normalized by URL parser (e.g. "::ffff:a9fe:a9fe" or "::ffff:7f00:1")
  const mappedHexMatch = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(lower);
  if (mappedHexMatch) {
    const hi = parseInt(mappedHexMatch[1], 16);
    const lo = parseInt(mappedHexMatch[2], 16);
    const octets = [(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff];
    if (isPrivateIpv4Octets(octets)) return true;
  }

  const mappedDottedMatch = /^::ffff:(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/i.exec(lower);
  if (mappedDottedMatch) {
    const octets = mappedDottedMatch.slice(1).map((n) => Number(n));
    if (isPrivateIpv4Octets(octets)) return true;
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

  // DNS-rebinding wildcard hosts encoding private IPv4 literals (e.g., 127.0.0.1.nip.io, 169-254-169-254.sslip.io)
  for (const wildcard of DNS_REBINDING_WILDCARD_DOMAINS) {
    if (lower === wildcard || lower.endsWith(`.${wildcard}`)) {
      if (wildcard === 'localtest.me' || wildcard === 'lvh.me' || wildcard === 'vcap.me') {
        return true;
      }
      const prefix = lower.slice(0, lower.length - wildcard.length - 1);
      const embeddedIpv4 = /(?:^|[.-])(\d{1,3})[.-](\d{1,3})[.-](\d{1,3})[.-](\d{1,3})$/.exec(prefix);
      if (embeddedIpv4) {
        const octets = embeddedIpv4.slice(1).map((n) => Number(n));
        if (isPrivateIpv4Octets(octets)) return true;
      }
    }
  }

  return false;
}

function isIpLiteral(hostname: string): boolean {
  const clean = hostname.replace(/^\[|\]$/g, '');
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(clean)) return true;
  if (/^0x[0-9a-f]+$/i.test(clean) || /^\d{8,10}$/.test(clean)) return true;
  if (clean.includes(':')) return true;
  return false;
}

export function classifyReservedDomain(
  hostname: string,
  registeredDomain: string | null
): 'example' | 'test' | 'invalid' | 'internal' | null {
  const lower = hostname.toLowerCase();
  if (
    (registeredDomain && RESERVED_EXAMPLE_DOMAINS.has(registeredDomain)) ||
    lower === 'example' ||
    lower.endsWith('.example')
  ) {
    return 'example';
  }
  if (lower === 'test' || lower.endsWith('.test')) {
    return 'test';
  }
  if (lower === 'invalid' || lower.endsWith('.invalid')) {
    return 'invalid';
  }
  if (
    lower === 'localhost' ||
    lower.endsWith('.localhost') ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal') ||
    lower.endsWith('.arpa')
  ) {
    return 'internal';
  }
  return null;
}

function detectImpersonatedBrand(
  hostname: string,
  registeredDomain: string | null
): string | null {
  const lowerHost = hostname.toLowerCase();
  const domainForMatching = registeredDomain ?? lowerHost;
  const sld = domainForMatching.split('.')[0] ?? '';
  const allSegments = lowerHost.split(/[.-]/).filter(Boolean);

  for (const brand of KNOWN_BRANDS) {
    const isOfficial = brand.officialDomains.some(
      (official) => lowerHost === official || lowerHost.endsWith(`.${official}`)
    );
    if (isOfficial) return null;

    for (const token of brand.tokens) {
      // Require distinct domain/subdomain token match rather than arbitrary substring inside unrelated words
      // (prevents matching "apple" inside "pineapple.org", "aws" inside "pawsrescue.org", or "fb" inside "chefbook.org")
      const exactSegmentMatch = allSegments.some((seg) => normalizeLeet(seg) === token);
      const compoundMatch =
        token.length >= 5 &&
        allSegments.some(
          (seg) =>
            seg.startsWith(token) ||
            seg.endsWith(token) ||
            normalizeLeet(seg).startsWith(token) ||
            normalizeLeet(seg).endsWith(token)
        ) &&
        !['pineapple', 'crabapple', 'snapple'].some((safe) => lowerHost.includes(safe));

      if (exactSegmentMatch || compoundMatch) {
        return brand.name;
      }

      // Typosquatting / leetspeak check on the registrable SLD or individual hyphenated segments
      if (token.length >= 5) {
        const cleanSld = normalizeLeet(sld.replace(/[^a-z0-9]/g, ''));
        if (cleanSld === token || levenshtein(cleanSld, token) <= 1) {
          return brand.name;
        }
        for (const seg of allSegments) {
          const normSeg = normalizeLeet(seg);
          if (normSeg.length >= 5 && levenshtein(normSeg, token) <= 1) {
            return brand.name;
          }
        }
      }
    }
  }

  return null;
}

const COMMON_FILE_EXTENSIONS = new Set([
  'pdf',
  'png',
  'jpg',
  'jpeg',
  'gif',
  'webp',
  'svg',
  'doc',
  'docx',
  'xls',
  'xlsx',
  'ppt',
  'pptx',
  'txt',
  'csv',
  'json',
  'xml',
  'yaml',
  'yml',
  'mp3',
  'mp4',
  'wav',
  'avi',
  'mkv',
  'exe',
  'apk',
  'dmg',
  'iso',
  'rar',
  '7z',
  'tar',
  'gz',
  'log',
  'md',
]);

const BARE_WEB_TLDS = new Set([
  'com',
  'org',
  'net',
  'edu',
  'gov',
  'io',
  'co',
  'uk',
  'et',
  'ke',
  'ng',
  'gh',
  'de',
  'fr',
  'ca',
  'au',
  'in',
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
  'icu',
  'buzz',
  'cfd',
  'sbs',
  'rest',
  'fit',
  'vip',
  'shop',
  'store',
  'online',
  'site',
  'website',
  'club',
  'live',
  'link',
  'info',
  'biz',
  'me',
  'tv',
  'cc',
  'ly',
  'ai',
  'app',
  'dev',
  'tech',
  'pro',
]);

export function extractUrlsFromText(text: string): string[] {
  const found = new Set<string>();

  const refangCandidate = (rawToken: string): string => {
    let clean = rawToken
      .replace(/^[("'<\[]+/, '')
      .replace(/[),.;!?"'>\]]+$/, '');
    // Ignore trailing defanged bracket unless replaced cleanly below
    clean = clean.replace(/\[\.\]/g, '.').replace(/\(\.\)/g, '.');
    clean = clean.replace(/^hxxps:\/\//i, 'https://').replace(/^hxxp:\/\//i, 'http://');
    if (clean.toLowerCase().startsWith('www.')) {
      clean = `https://${clean}`;
    }
    return clean;
  };

  // 1. Explicit protocol (http/https/hxxp/hxxps) or www. links (including [.] defanging)
  const explicitRegex =
    /\b((?:hxxps?:\/\/|https?:\/\/|www\.)[^\s<>"{}|\\^`]+(?:\[\.\][^\s<>"{}|\\^`]*)*)/gi;
  let match: RegExpExecArray | null;
  while ((match = explicitRegex.exec(text)) !== null) {
    const candidate = refangCandidate(match[1]);
    if (candidate && !candidate.includes(']')) {
      found.add(candidate);
      if (found.size >= 5) return Array.from(found);
    }
  }

  // 2. Bare domains in messages (e.g. "telebirr-verify.top/login" or "paypa1[.]xyz")
  const tokens = text.split(/\s+/);
  for (const token of tokens) {
    if (found.size >= 5) break;
    if (!token || token.includes('://')) continue;
    // Skip email addresses (user@domain.com) unless explicitly prefixed
    const beforeSlash = token.split('/')[0] ?? '';
    if (beforeSlash.includes('@')) continue;

    const refanged = refangCandidate(token);
    if (!refanged || /^https?:\/\//i.test(refanged)) continue;

    const bareMatch =
      /^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)(?::\d{2,5})?(\/[^\s<>"{}|\\^`[\]]*)?$/i.exec(
        refanged
      );
    if (!bareMatch) continue;

    const host = bareMatch[1].toLowerCase();
    const hasPath = Boolean(bareMatch[2] && bareMatch[2].length > 1);
    const tld = host.split('.').pop() ?? '';
    if (COMMON_FILE_EXTENSIONS.has(tld) && !hasPath) continue;
    if (!BARE_WEB_TLDS.has(tld) && !hasPath) continue;

    const psl = parseDomain(host, { allowPrivateDomains: false });
    if (psl?.isIcann && psl.domain) {
      found.add(`https://${refanged}`);
    }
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
    registeredDomain: null,
    subdomain: null,
    publicSuffix: null,
    isReservedDomain: false,
    reservedDomainType: null,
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

  if (
    !isIp &&
    (!hostname.includes('.') ||
      hostname.endsWith('.') ||
      hostname.startsWith('.') ||
      hostname.includes('..'))
  ) {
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
        'This points to a local, private, or internal network address rather than a public website.',
        'Kun weebsaayitii uummataa osoo hin taane teessoo neetworkii keessoo agarsiisa.'
      )
    );
  }

  // Maintained Public Suffix List parsing via tldts
  const psl = isIp ? null : parseDomain(hostname, { allowPrivateDomains: false });
  const registeredDomain = psl?.domain ?? null;
  const subdomain = psl?.subdomain ?? null;
  const publicSuffix = psl?.publicSuffix ?? null;

  // Reject malformed non-IP hostnames that lack any valid public suffix or valid label characters
  if (!isIp && (!publicSuffix || !registeredDomain)) {
    const reservedType = classifyReservedDomain(hostname, null);
    if (!reservedType) {
      return baseError(
        t(
          language,
          'The domain suffix in this link is not a recognized public domain extension.',
          'Dhumni maqaa doomeenii linkii kanaa damee doomeenii uummataa beekamaa miti.'
        )
      );
    }
  }

  const reservedDomainType = isIp
    ? null
    : classifyReservedDomain(hostname, registeredDomain);
  const isReservedDomain = reservedDomainType !== null;

  if (isReservedDomain) {
    findings.push({
      code: 'RESERVED_EXAMPLE_DOMAIN',
      severity: 'info',
      title: t(
        language,
        reservedDomainType === 'example'
          ? 'Reserved example/documentation domain'
          : 'Reserved special-use domain',
        'Doomeenii fakkeenyaa ykn tajaajila addaa'
      ),
      detail: t(
        language,
        reservedDomainType === 'example'
          ? `"${registeredDomain ?? hostname}" is an IANA-reserved example domain (RFC 2606) used for documentation, tutorials, and testing — it is not a live commercial service.`
          : `"${hostname}" uses a reserved special-use top-level domain (.${reservedDomainType}) rather than a standard public website.`,
        `"${registeredDomain ?? hostname}" doomeenii fakkeenyaa fi qorannootiif addatti qabame malee tajaajila uummataa dhugaa miti.`
      ),
    });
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

  // Check URL shortener (using parsed registered domain so subdomains of shorteners are also caught)
  const isShortener =
    SHORTENER_DOMAINS.has(hostname) ||
    Boolean(registeredDomain && SHORTENER_DOMAINS.has(registeredDomain));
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

  // Subdomain depth computed accurately using PSL (tldts)
  const subdomainLabels = subdomain ? subdomain.split('.').filter(Boolean) : [];
  const subdomainDepth = isIp ? 0 : subdomainLabels.length;
  if (!isIp && !isReservedDomain && subdomainDepth >= 3) {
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
        `This URL has ${subdomainDepth} subdomain levels under "${registeredDomain ?? hostname}", a pattern often used to disguise the real registered domain.`,
        `URL’n kun sadarkaa sab-doomeenii ${subdomainDepth} (${registeredDomain ?? hostname}) qaba; kunis doomeenii dhugaa dhoksuuf itti fayyadamamuu danda’a.`
      ),
    });
  }

  // Brand impersonation heuristic (never treats keyword alone as proof, and never treats reserved example domains as live phishing)
  const impersonatedBrand = isIp
    ? null
    : detectImpersonatedBrand(hostname, registeredDomain);
  if (impersonatedBrand) {
    if (isReservedDomain) {
      findings.push({
        code: 'EXAMPLE_DOMAIN_BRAND_REFERENCE',
        severity: 'info',
        title: t(
          language,
          `Brand keyword "${impersonatedBrand}" inside a reserved example domain`,
          `Jechi maqaa "${impersonatedBrand}" doomeenii fakkeenyaa keessatti argame`
        ),
        detail: t(
          language,
          `The subdomain references "${impersonatedBrand}", but "${registeredDomain ?? hostname}" is a reserved example domain—not a live PayPal/brand phishing website.`,
          `Sab-doomeeniin maqaa "${impersonatedBrand}" tuqa, garuu "${registeredDomain ?? hostname}" doomeenii fakkeenyaa addatti qabame malee weebsaayitii gowwoomsaa dhugaa miti.`
        ),
      });
    } else {
      findings.push({
        code: 'BRAND_IMPERSONATION',
        severity: 'high',
        title: t(
          language,
          `Heuristic: possible unofficial reference or lookalike for ${impersonatedBrand}`,
          `Fakkeessuun maqaa ${impersonatedBrand} jiraachuu danda’a (tilmaama caasaa)`
        ),
        detail: t(
          language,
          `The registered domain "${registeredDomain ?? hostname}" resembles or references "${impersonatedBrand}" outside its known official domains. Treat this as a structural warning sign to verify independently, not automatic proof of fraud.`,
          `Doomeeniin "${registeredDomain ?? hostname}" maqaa "${impersonatedBrand}" weebsaayitii sirriin alatti fakkaata. Kana akka mallattoo of eeggannootti fudhadhu malee ragaa guutuu miti.`
        ),
      });
    }
  }

  // Suspicious TLD
  const tld = publicSuffix ? publicSuffix.split('.').pop() ?? publicSuffix : null;
  const suspiciousTld = !isReservedDomain && tld && SUSPICIOUS_TLDS.has(tld) ? tld : null;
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
        `Domains ending in ".${suspiciousTld}" are inexpensive and frequently abused in phishing campaigns, though legitimate sites can also use them.`,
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
        `Query parameter(s) (${redirectParamsDetected.join(', ')}) contain an external redirect target, which attackers can use to bounce visitors off trusted domains.`,
        `Paramiitariin (${redirectParamsDetected.join(', ')}) gara teessoo alaa biraatti dabarsuu waan danda’uuf of eeggannoo barbaada.`
      ),
    });
  }

  // Lure keywords in hostname/path: only elevate when combined with structural risk indicators
  // (never penalize legitimate domains just for having words like "login", "verify", or "account")
  const hostAndPath = `${hostname}${parsed.pathname}`.toLowerCase();
  const matchedLureKeywords = LURE_KEYWORDS.filter((kw) =>
    hostAndPath.includes(kw)
  );
  if (
    matchedLureKeywords.length > 0 &&
    !isReservedDomain &&
    (suspiciousTld ||
      Boolean(impersonatedBrand) ||
      isIp ||
      hasAtSymbol ||
      hasPunycodeOrNonAscii ||
      subdomainDepth >= 3)
  ) {
    findings.push({
      code: 'CREDENTIAL_LURE_KEYWORDS',
      severity: 'medium',
      title: t(
        language,
        'Account or reward lure terms combined with structural warning signs',
        'Jechoonni herrega ykn badhaasa gowwoomsaa mallattoolee caasaa biroo waliin argaman'
      ),
      detail: t(
        language,
        `The address includes sensitive terms (${matchedLureKeywords.slice(0, 3).join(', ')}) alongside other domain-structure warning signs.`,
        `Teessoon kun jechoota xiyyeeffannoo barbaadan (${matchedLureKeywords.slice(0, 3).join(', ')}) mallattoolee caasaa biroo waliin qaba.`
      ),
    });
  }

  // Unencrypted HTTP (security weakness, NOT phishing proof)
  if (parsed.protocol === 'http:') {
    findings.push({
      code: 'INSECURE_HTTP',
      severity: 'info',
      title: t(
        language,
        'Transport security weakness: unencrypted HTTP (not proof of phishing)',
        'Dadhabina icciitii quunnamtii: HTTP icciitii hin qabne (ragaa gowwoomsaa miti)'
      ),
      detail: t(
        language,
        'This link uses unencrypted HTTP instead of HTTPS. While unencrypted HTTP does not by itself prove phishing, never enter passwords or payment details on an HTTP page.',
        'Linkiin kun HTTPS osoo hin taane HTTP fayyadama. Kun ofii isaatiin gowwoomsaa hin mirkaneessu; garuu fuula HTTP irratti jecha icciitii ykn kaffaltii hin galchin.'
      ),
    });
  }

  return {
    rawInput: trimmed,
    normalizedUrl: parsed.toString(),
    hostname,
    registeredDomain,
    subdomain,
    publicSuffix,
    isReservedDomain,
    reservedDomainType,
    scheme: parsed.protocol.replace(':', ''),
    isValidPublicUrl: true,
    isIpAddress: isIp,
    isShortener,
    hasPunycodeOrNonAscii,
    hasAtSymbol,
    subdomainDepth,
    impersonatedBrand: isReservedDomain ? null : impersonatedBrand,
    redirectParamsDetected,
    suspiciousTld,
    findings,
  };
}
