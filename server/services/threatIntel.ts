import type {
  ProviderCheckStatus,
  ThreatIntelCheckResult,
} from '../../src/types/letcheck.ts';
import { isPrivateOrInternalHost } from './urlAnalyzer.ts';

export interface ThreatIntelProvider {
  readonly name: string;
  checkUrl(normalizedUrl: string, hostname: string): Promise<ThreatIntelCheckResult>;
}

const PROVIDER_TIMEOUT_MS = 5000;
const URLHAUS_HOST_TIMEOUT_MS = 3000;
const OPENPHISH_CACHE_TTL_MS = 15 * 60 * 1000;

async function fetchWithTimeout(
  fetchFn: typeof fetch,
  url: string,
  init: RequestInit = {},
  timeoutMs = PROVIDER_TIMEOUT_MS
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchFn(url, {
      ...init,
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timer);
  }
}

let openPhishCache: {
  fetchedAt: number;
  urls: Set<string>;
  hosts: Set<string>;
} | null = null;

export class OpenPhishProvider implements ThreatIntelProvider {
  public readonly name = 'OpenPhish Live Feed';
  private readonly fetchFn: typeof fetch;
  private readonly useSharedCache: boolean;

  constructor(options?: { fetchFn?: typeof fetch; useSharedCache?: boolean }) {
    this.fetchFn = options?.fetchFn ?? fetch;
    this.useSharedCache = options?.useSharedCache ?? options?.fetchFn === undefined;
  }

  private async loadFeed(): Promise<{ urls: Set<string>; hosts: Set<string> }> {
    const now = Date.now();
    if (
      this.useSharedCache &&
      openPhishCache &&
      now - openPhishCache.fetchedAt < OPENPHISH_CACHE_TTL_MS
    ) {
      return openPhishCache;
    }

    const response = await fetchWithTimeout(this.fetchFn, 'https://openphish.com/feed.txt', {
      headers: {
        'User-Agent': 'LetCheck-Safety-Checker/1.0 (non-commercial verification)',
      },
    });
    if (!response.ok) {
      throw new Error(`OpenPhish returned HTTP ${response.status}`);
    }

    const text = await response.text();
    const urls = new Set<string>();
    const hosts = new Set<string>();
    for (const line of text.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      urls.add(trimmed.toLowerCase());
      try {
        const u = new URL(trimmed);
        hosts.add(u.hostname.toLowerCase());
      } catch {
        // Ignore malformed line
      }
    }

    const loaded = { fetchedAt: now, urls, hosts };
    if (this.useSharedCache) {
      openPhishCache = loaded;
    }
    return loaded;
  }

  async checkUrl(
    normalizedUrl: string,
    hostname: string
  ): Promise<ThreatIntelCheckResult> {
    try {
      const feed = await this.loadFeed();
      const checkedAt = new Date().toISOString();
      const lowerUrl = normalizedUrl.toLowerCase();
      const lowerHost = hostname.toLowerCase();

      if (feed.urls.has(lowerUrl)) {
        return {
          provider: this.name,
          target: normalizedUrl,
          status: 'threat_found',
          threatTypes: ['PHISHING_URL'],
          details: 'Exact URL is listed in the active OpenPhish phishing feed.',
          checkedAt,
        };
      }

      if (feed.hosts.has(lowerHost)) {
        return {
          provider: this.name,
          target: hostname,
          status: 'threat_found',
          threatTypes: ['PHISHING_HOST'],
          details: `Domain "${hostname}" appears in the active OpenPhish phishing feed.`,
          checkedAt,
        };
      }

      return {
        provider: this.name,
        target: normalizedUrl,
        status: 'checked_clean',
        threatTypes: [],
        details: `Checked against ${feed.urls.size} active OpenPhish Community Feed entries; no match found.`,
        checkedAt,
      };
    } catch {
      return {
        provider: this.name,
        target: normalizedUrl,
        status: 'error',
        threatTypes: [],
        details: 'OpenPhish live feed lookup timed out or could not be reached.',
        checkedAt: new Date().toISOString(),
      };
    }
  }
}

const MULTI_TENANT_PLATFORMS = new Set([
  'google.com',
  'www.google.com',
  'docs.google.com',
  'drive.google.com',
  'sites.google.com',
  'github.com',
  'gitlab.com',
  'facebook.com',
  'www.facebook.com',
  'instagram.com',
  'linkedin.com',
  'youtube.com',
  'www.youtube.com',
  'wikipedia.org',
  'en.wikipedia.org',
  'dropbox.com',
  'onedrive.live.com',
  'bit.ly',
  'tinyurl.com',
  't.co',
]);

export class PhishStatsProvider implements ThreatIntelProvider {
  public readonly name = 'PhishStats Threat API';
  private readonly fetchFn: typeof fetch;

  constructor(fetchFn: typeof fetch = fetch) {
    this.fetchFn = fetchFn;
  }

  async checkUrl(
    normalizedUrl: string,
    hostname: string
  ): Promise<ThreatIntelCheckResult> {
    const lowerHost = hostname.toLowerCase();
    try {
      const exactEndpoint = `https://api.phishstats.info/api/phishing?_where=${encodeURIComponent(`(url,eq,${normalizedUrl})`)}&_fields=url,title,score,ip&_size=3`;
      const res = await fetchWithTimeout(this.fetchFn, exactEndpoint);

      if (!res.ok) {
        return {
          provider: this.name,
          target: normalizedUrl,
          status: 'error',
          threatTypes: [],
          details: `PhishStats API returned HTTP ${res.status}.`,
          checkedAt: new Date().toISOString(),
        };
      }

      const records = (await res.json()) as unknown;
      if (!Array.isArray(records)) {
        return {
          provider: this.name,
          target: normalizedUrl,
          status: 'error',
          threatTypes: [],
          details: 'PhishStats API returned an unexpected response format.',
          checkedAt: new Date().toISOString(),
        };
      }

      if (records.length > 0) {
        const firstScore =
          records[0] && typeof records[0] === 'object' && 'score' in records[0]
            ? String((records[0] as { score?: unknown }).score ?? 'reported')
            : 'reported';
        return {
          provider: this.name,
          target: normalizedUrl,
          status: 'threat_found',
          threatTypes: ['PHISHING_REPORT'],
          details: `Matched reported phishing entry in PhishStats (score: ${firstScore}).`,
          checkedAt: new Date().toISOString(),
        };
      }

      // Check domain host in recent PhishStats reports only for non-multi-tenant hosts,
      // and verify the reported URL's actual hostname (never matching query parameters).
      if (!MULTI_TENANT_PLATFORMS.has(lowerHost)) {
        const hostEndpoint = `https://api.phishstats.info/api/phishing?_where=${encodeURIComponent(`(url,like,~://${lowerHost}/~)`)}&_fields=url,score&_size=5`;
        const hostRes = await fetchWithTimeout(this.fetchFn, hostEndpoint);
        if (hostRes.ok) {
          const hostRecords = (await hostRes.json()) as Array<{
            url?: string;
            score?: number;
          }>;
          const highScore = Array.isArray(hostRecords)
            ? hostRecords.find((r) => {
                if ((r.score ?? 0) < 4 || typeof r.url !== 'string') return false;
                try {
                  const reportedHost = new URL(r.url).hostname.toLowerCase();
                  return (
                    reportedHost === lowerHost ||
                    reportedHost.endsWith(`.${lowerHost}`)
                  );
                } catch {
                  return false;
                }
              })
            : undefined;
          if (highScore) {
            return {
              provider: this.name,
              target: hostname,
              status: 'threat_found',
              threatTypes: ['PHISHING_HOST_REPORT'],
              details: `Domain "${hostname}" has high-confidence phishing reports in PhishStats.`,
              checkedAt: new Date().toISOString(),
            };
          }
        }
      }

      return {
        provider: this.name,
        target: normalizedUrl,
        status: 'checked_clean',
        threatTypes: [],
        details: 'No matching phishing report found in PhishStats at check time.',
        checkedAt: new Date().toISOString(),
      };
    } catch {
      return {
        provider: this.name,
        target: normalizedUrl,
        status: 'error',
        threatTypes: [],
        details: 'PhishStats API timed out or encountered a network error.',
        checkedAt: new Date().toISOString(),
      };
    }
  }
}

export class GoogleDnsProvider implements ThreatIntelProvider {
  public readonly name = 'Google Public DNS Lookup';
  private readonly fetchFn: typeof fetch;

  constructor(fetchFn: typeof fetch = fetch) {
    this.fetchFn = fetchFn;
  }

  async checkUrl(
    normalizedUrl: string,
    hostname: string
  ): Promise<ThreatIntelCheckResult> {
    const cleanHost = hostname.toLowerCase().replace(/^\[|\]$/g, '');
    // Skip raw IP addresses since they do not use domain DNS resolution
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(cleanHost) || cleanHost.includes(':')) {
      return {
        provider: this.name,
        target: hostname,
        status: 'not_checked',
        threatTypes: [],
        details: 'DNS lookup skipped because target is already a raw IP address.',
        checkedAt: new Date().toISOString(),
      };
    }

    try {
      const endpoint = `https://dns.google/resolve?name=${encodeURIComponent(hostname)}&type=A`;
      const res = await fetchWithTimeout(this.fetchFn, endpoint);

      if (!res.ok) {
        return {
          provider: this.name,
          target: hostname,
          status: 'error',
          threatTypes: [],
          details: `Google Public DNS returned HTTP ${res.status}.`,
          checkedAt: new Date().toISOString(),
        };
      }

      const data = (await res.json()) as {
        Status?: unknown;
        Answer?: Array<{ type?: number; data?: string; name?: string }>;
      };
      const dnsStatus = typeof data.Status === 'number' ? data.Status : -1;
      const checkedAt = new Date().toISOString();

      // NXDOMAIN (RFC 1035 RCODE 3)
      if (dnsStatus === 3) {
        return {
          provider: this.name,
          target: hostname,
          status: 'checked_clean',
          threatTypes: ['DNS_NXDOMAIN'],
          rawDnsStatus: 3,
          dnsRecords: [],
          details: `DNS returned NXDOMAIN: domain "${hostname}" does not currently exist in public DNS — verify carefully, as scam links are often taken down or misspelled.`,
          checkedAt,
        };
      }

      // Non-zero errors (e.g. SERVFAIL = 2, REFUSED = 5, FORMERR = 1)
      if (dnsStatus !== 0) {
        return {
          provider: this.name,
          target: hostname,
          status: 'error',
          threatTypes: [],
          rawDnsStatus: dnsStatus >= 0 ? dnsStatus : undefined,
          details: `Google Public DNS failed to resolve "${hostname}" (DNS status code ${dnsStatus}).`,
          checkedAt,
        };
      }

      // NOERROR (Status === 0): inspect actual Answer records
      const answers = Array.isArray(data.Answer) ? data.Answer : [];
      const parsedRecords = answers
        .map((a) => (typeof a?.data === 'string' ? a.data.trim() : ''))
        .filter(Boolean);

      if (parsedRecords.length === 0) {
        return {
          provider: this.name,
          target: hostname,
          status: 'checked_clean',
          threatTypes: ['DNS_NOERROR_EMPTY'],
          rawDnsStatus: 0,
          dnsRecords: [],
          details: `DNS returned NOERROR with an empty answer for "${hostname}" (no A address records found).`,
          checkedAt,
        };
      }

      // Check for DNS rebinding / private IP resolution in Answer records
      const privateResolved = parsedRecords.filter((ipOrTarget) =>
        isPrivateOrInternalHost(ipOrTarget)
      );
      if (privateResolved.length > 0) {
        return {
          provider: this.name,
          target: hostname,
          status: 'checked_clean',
          threatTypes: ['DNS_PRIVATE_IP_RESOLUTION'],
          rawDnsStatus: 0,
          dnsRecords: parsedRecords,
          details: `Domain "${hostname}" resolved in public DNS to a private/internal IP address (${privateResolved.join(', ')}), which is a potential DNS-rebinding or misconfiguration risk.`,
          checkedAt,
        };
      }

      return {
        provider: this.name,
        target: hostname,
        status: 'checked_clean',
        threatTypes: [],
        rawDnsStatus: 0,
        dnsRecords: parsedRecords,
        details: `DNS returned NOERROR with ${parsedRecords.length} record(s) for "${hostname}" (${parsedRecords.slice(0, 3).join(', ')}); note that resolving in DNS does not prove a website is safe.`,
        checkedAt,
      };
    } catch {
      return {
        provider: this.name,
        target: normalizedUrl,
        status: 'error',
        threatTypes: [],
        details: 'Google Public DNS lookup timed out or encountered a network error.',
        checkedAt: new Date().toISOString(),
      };
    }
  }
}

export class GoogleSafeBrowsingProvider implements ThreatIntelProvider {
  public readonly name = 'Google Safe Browsing';
  private readonly apiKey: string | undefined;

  constructor(apiKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY) {
    this.apiKey = apiKey?.trim() || undefined;
  }

  async checkUrl(normalizedUrl: string): Promise<ThreatIntelCheckResult> {
    if (!this.apiKey) {
      return {
        provider: this.name,
        target: normalizedUrl,
        status: 'unavailable',
        threatTypes: [],
        details: 'Google Safe Browsing API key is not configured on the server.',
        checkedAt: new Date().toISOString(),
      };
    }

    try {
      const endpoint = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(this.apiKey)}`;
      const response = await fetchWithTimeout(fetch, endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client: {
            clientId: 'letcheck-web',
            clientVersion: '1.0.0',
          },
          threatInfo: {
            threatTypes: [
              'MALWARE',
              'SOCIAL_ENGINEERING',
              'UNWANTED_SOFTWARE',
              'POTENTIALLY_HARMFUL_APPLICATION',
            ],
            platformTypes: ['ANY_PLATFORM'],
            threatEntryTypes: ['URL'],
            threatEntries: [{ url: normalizedUrl }],
          },
        }),
      });

      const checkedAt = new Date().toISOString();
      if (!response.ok) {
        return {
          provider: this.name,
          target: normalizedUrl,
          status: 'error',
          threatTypes: [],
          details: `Google Safe Browsing returned HTTP ${response.status}.`,
          checkedAt,
        };
      }

      const data = (await response.json()) as {
        matches?: Array<{ threatType?: string }>;
      };
      const matches = Array.isArray(data.matches) ? data.matches : [];
      if (matches.length > 0) {
        const threatTypes = Array.from(
          new Set(matches.map((m) => m.threatType || 'KNOWN_THREAT'))
        );
        return {
          provider: this.name,
          target: normalizedUrl,
          status: 'threat_found',
          threatTypes,
          details: `Confirmed threat match in Google Safe Browsing: ${threatTypes.join(', ')}.`,
          checkedAt,
        };
      }

      return {
        provider: this.name,
        target: normalizedUrl,
        status: 'checked_clean',
        threatTypes: [],
        details: 'No active threat match found in Google Safe Browsing at check time.',
        checkedAt,
      };
    } catch {
      return {
        provider: this.name,
        target: normalizedUrl,
        status: 'error',
        threatTypes: [],
        details: 'Google Safe Browsing lookup timed out or encountered a network error.',
        checkedAt: new Date().toISOString(),
      };
    }
  }
}

export class UrlhausProvider implements ThreatIntelProvider {
  public readonly name = 'URLhaus (abuse.ch)';
  private readonly authKey: string | undefined;

  constructor(authKey = process.env.URLHAUS_AUTH_KEY) {
    this.authKey = authKey?.trim() || undefined;
  }

  async checkUrl(
    normalizedUrl: string,
    hostname: string
  ): Promise<ThreatIntelCheckResult> {
    const headers: Record<string, string> = {
      'Content-Type': 'application/x-www-form-urlencoded',
    };
    if (this.authKey) {
      headers['Auth-Key'] = this.authKey;
    }

    try {
      const formBody = new URLSearchParams({ url: normalizedUrl }).toString();
      const response = await fetchWithTimeout(fetch, 'https://urlhaus-api.abuse.ch/v1/url/', {
        method: 'POST',
        headers,
        body: formBody,
      });
      const checkedAt = new Date().toISOString();

      if (response.status === 401 || response.status === 403) {
        return {
          provider: this.name,
          target: normalizedUrl,
          status: 'unavailable',
          threatTypes: [],
          details:
            'URLhaus API requires an Auth-Key on this server; this check was not run.',
          checkedAt,
        };
      }

      if (!response.ok) {
        return {
          provider: this.name,
          target: normalizedUrl,
          status: 'error',
          threatTypes: [],
          details: `URLhaus API returned HTTP ${response.status}.`,
          checkedAt,
        };
      }

      const data = (await response.json()) as {
        query_status?: string;
        threat?: string;
        url_status?: string;
        tags?: string[];
      };

      if (data.query_status === 'ok') {
        const threatTypes = [
          data.threat || 'malware_distribution',
          ...(Array.isArray(data.tags) ? data.tags.slice(0, 3) : []),
        ].filter(Boolean);
        return {
          provider: this.name,
          target: normalizedUrl,
          status: 'threat_found',
          threatTypes,
          details: `Confirmed in URLhaus database (status: ${data.url_status ?? 'listed'}, threat: ${data.threat ?? 'malicious'}).`,
          checkedAt,
        };
      }

      const hostBody = new URLSearchParams({ host: hostname }).toString();
      const hostRes = await fetchWithTimeout(
        fetch,
        'https://urlhaus-api.abuse.ch/v1/host/',
        {
          method: 'POST',
          headers,
          body: hostBody,
        },
        URLHAUS_HOST_TIMEOUT_MS
      );

      if (hostRes.ok) {
        const hostData = (await hostRes.json()) as {
          query_status?: string;
          url_count?: string | number;
        };
        if (
          hostData.query_status === 'ok' &&
          Number(hostData.url_count ?? 0) > 0
        ) {
          return {
            provider: this.name,
            target: hostname,
            status: 'threat_found',
            threatTypes: ['HOST_WITH_MALICIOUS_URLS'],
            details: `Host "${hostname}" has ${hostData.url_count} malicious URL record(s) in URLhaus.`,
            checkedAt,
          };
        }
      }

      const status: ProviderCheckStatus =
        data.query_status === 'no_results' ? 'checked_clean' : 'error';
      return {
        provider: this.name,
        target: normalizedUrl,
        status,
        threatTypes: [],
        details:
          status === 'checked_clean'
            ? 'No malicious URL or host record found in URLhaus at check time.'
            : `URLhaus returned unexpected status: ${data.query_status ?? 'unknown'}.`,
        checkedAt,
      };
    } catch {
      return {
        provider: this.name,
        target: normalizedUrl,
        status: 'error',
        threatTypes: [],
        details: 'URLhaus lookup timed out or encountered a network error.',
        checkedAt: new Date().toISOString(),
      };
    }
  }
}

export class ThreatIntelService {
  private readonly providers: ThreatIntelProvider[];

  constructor(providers?: ThreatIntelProvider[]) {
    if (providers) {
      this.providers = providers;
      return;
    }

    // Default keyless providers that work immediately without extra environment variables
    const activeProviders: ThreatIntelProvider[] = [
      new OpenPhishProvider(),
      new PhishStatsProvider(),
      new GoogleDnsProvider(),
    ];

    // Automatically include optional keyed providers when configured
    if (process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim()) {
      activeProviders.unshift(new GoogleSafeBrowsingProvider());
    }
    if (process.env.URLHAUS_AUTH_KEY?.trim()) {
      activeProviders.push(new UrlhausProvider());
    }

    this.providers = activeProviders;
  }

  getProviderNames(): string[] {
    return this.providers.map((p) => p.name);
  }

  async checkUrls(
    targets: Array<{
      normalizedUrl: string;
      hostname: string;
      isReservedDomain?: boolean;
    }>
  ): Promise<ThreatIntelCheckResult[]> {
    const limited = targets.slice(0, 3);
    const results: ThreatIntelCheckResult[] = [];
    for (const target of limited) {
      if (target.isReservedDomain) {
        const checkedAt = new Date().toISOString();
        for (const provider of this.providers) {
          results.push({
            provider: provider.name,
            target: target.normalizedUrl,
            status: 'not_checked',
            threatTypes: [],
            details: `Not checked against "${provider.name}" because "${target.hostname}" uses an IANA-reserved example or test domain rather than a live website.`,
            checkedAt,
          });
        }
        continue;
      }

      const checks = await Promise.all(
        this.providers.map((provider) =>
          provider.checkUrl(target.normalizedUrl, target.hostname)
        )
      );
      results.push(...checks);
    }
    return results;
  }
}
