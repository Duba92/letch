import type {
  ProviderCheckStatus,
  ThreatIntelCheckResult,
} from '../../src/types/letcheck.ts';

export interface ThreatIntelProvider {
  readonly name: string;
  checkUrl(normalizedUrl: string, hostname: string): Promise<ThreatIntelCheckResult>;
}

const PROVIDER_TIMEOUT_MS = 5000;
const OPENPHISH_CACHE_TTL_MS = 15 * 60 * 1000;

let openPhishCache: {
  fetchedAt: number;
  urls: Set<string>;
  hosts: Set<string>;
} | null = null;

export class OpenPhishProvider implements ThreatIntelProvider {
  public readonly name = 'OpenPhish Live Feed';

  private async loadFeed(): Promise<{ urls: Set<string>; hosts: Set<string> }> {
    const now = Date.now();
    if (
      openPhishCache &&
      now - openPhishCache.fetchedAt < OPENPHISH_CACHE_TTL_MS
    ) {
      return openPhishCache;
    }

    const response = await fetch('https://openphish.com/feed.txt', {
      signal: AbortSignal.timeout(PROVIDER_TIMEOUT_MS),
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

    openPhishCache = { fetchedAt: now, urls, hosts };
    return openPhishCache;
  }

  async checkUrl(
    normalizedUrl: string,
    hostname: string
  ): Promise<ThreatIntelCheckResult> {
    const checkedAt = new Date().toISOString();
    try {
      const feed = await this.loadFeed();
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
        details: `Checked against ${feed.urls.size} active OpenPhish entries; no match found.`,
        checkedAt,
      };
    } catch {
      return {
        provider: this.name,
        target: normalizedUrl,
        status: 'error',
        threatTypes: [],
        details: 'OpenPhish live feed lookup timed out or could not be reached.',
        checkedAt,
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
    const checkedAt = new Date().toISOString();
    const lowerHost = hostname.toLowerCase();
    try {
      const exactEndpoint = `https://api.phishstats.info/api/phishing?_where=${encodeURIComponent(`(url,eq,${normalizedUrl})`)}&_fields=url,title,score,ip&_size=3`;
      const res = await this.fetchFn(exactEndpoint, {
        signal: AbortSignal.timeout(PROVIDER_TIMEOUT_MS),
      });

      if (!res.ok) {
        return {
          provider: this.name,
          target: normalizedUrl,
          status: 'error',
          threatTypes: [],
          details: `PhishStats API returned HTTP ${res.status}.`,
          checkedAt,
        };
      }

      const records = (await res.json()) as Array<{
        url?: string;
        score?: number;
        title?: string;
      }>;

      if (Array.isArray(records) && records.length > 0) {
        return {
          provider: this.name,
          target: normalizedUrl,
          status: 'threat_found',
          threatTypes: ['PHISHING_REPORT'],
          details: `Matched reported phishing entry in PhishStats (score: ${records[0]?.score ?? 'reported'}).`,
          checkedAt,
        };
      }

      // Check domain host in recent PhishStats reports only for non-multi-tenant hosts,
      // and verify the reported URL's actual hostname (never matching query parameters).
      if (!MULTI_TENANT_PLATFORMS.has(lowerHost)) {
        const hostEndpoint = `https://api.phishstats.info/api/phishing?_where=${encodeURIComponent(`(url,like,~://${lowerHost}/~)`)}&_fields=url,score&_size=5`;
        const hostRes = await this.fetchFn(hostEndpoint, {
          signal: AbortSignal.timeout(PROVIDER_TIMEOUT_MS),
        });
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
              checkedAt,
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
        checkedAt,
      };
    } catch {
      return {
        provider: this.name,
        target: normalizedUrl,
        status: 'error',
        threatTypes: [],
        details: 'PhishStats API timed out or encountered a network error.',
        checkedAt,
      };
    }
  }
}

export class GoogleDnsProvider implements ThreatIntelProvider {
  public readonly name = 'Google Public DNS Lookup';

  async checkUrl(
    normalizedUrl: string,
    hostname: string
  ): Promise<ThreatIntelCheckResult> {
    const checkedAt = new Date().toISOString();
    // Skip raw IP addresses since they do not use domain DNS resolution
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(hostname) || hostname.includes(':')) {
      return {
        provider: this.name,
        target: hostname,
        status: 'skipped',
        threatTypes: [],
        details: 'Skipped DNS lookup for raw IP literal.',
        checkedAt,
      };
    }

    try {
      const endpoint = `https://dns.google/resolve?name=${encodeURIComponent(hostname)}&type=A`;
      const res = await fetch(endpoint, {
        signal: AbortSignal.timeout(PROVIDER_TIMEOUT_MS),
      });

      if (!res.ok) {
        return {
          provider: this.name,
          target: hostname,
          status: 'error',
          threatTypes: [],
          details: `DNS lookup returned HTTP ${res.status}.`,
          checkedAt,
        };
      }

      const data = (await res.json()) as {
        Status?: number;
        Answer?: Array<{ data?: string }>;
      };

      if (data.Status === 3) {
        return {
          provider: this.name,
          target: hostname,
          status: 'checked_clean',
          threatTypes: ['DNS_NXDOMAIN'],
          details: `Domain "${hostname}" does not currently exist in public DNS (NXDOMAIN) — be careful of broken or taken-down scam links.`,
          checkedAt,
        };
      }

      if (data.Status === 0 && Array.isArray(data.Answer) && data.Answer.length > 0) {
        return {
          provider: this.name,
          target: hostname,
          status: 'checked_clean',
          threatTypes: [],
          details: `Domain "${hostname}" resolves in public DNS (${data.Answer.length} record(s)); note that resolving does not mean a site is safe.`,
          checkedAt,
        };
      }

      return {
        provider: this.name,
        target: hostname,
        status: 'checked_clean',
        threatTypes: [],
        details: `DNS check completed for "${hostname}" (status ${data.Status ?? 'unknown'}).`,
        checkedAt,
      };
    } catch {
      return {
        provider: this.name,
        target: normalizedUrl,
        status: 'error',
        threatTypes: [],
        details: 'Public DNS lookup timed out or encountered a network error.',
        checkedAt,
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
    const checkedAt = new Date().toISOString();
    if (!this.apiKey) {
      return {
        provider: this.name,
        target: normalizedUrl,
        status: 'unavailable',
        threatTypes: [],
        details: 'Google Safe Browsing API key is not configured on the server.',
        checkedAt,
      };
    }

    try {
      const endpoint = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(this.apiKey)}`;
      const response = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: AbortSignal.timeout(PROVIDER_TIMEOUT_MS),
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
        checkedAt,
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
    const checkedAt = new Date().toISOString();
    const headers: Record<string, string> = {
      'Content-Type': 'application/x-www-form-urlencoded',
    };
    if (this.authKey) {
      headers['Auth-Key'] = this.authKey;
    }

    try {
      const formBody = new URLSearchParams({ url: normalizedUrl }).toString();
      const response = await fetch('https://urlhaus-api.abuse.ch/v1/url/', {
        method: 'POST',
        headers,
        body: formBody,
        signal: AbortSignal.timeout(PROVIDER_TIMEOUT_MS),
      });

      if (response.status === 401 || response.status === 403) {
        return {
          provider: this.name,
          target: normalizedUrl,
          status: 'unavailable',
          threatTypes: [],
          details:
            'URLhaus API requires an Auth-Key on this server; this check was skipped.',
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
      const hostRes = await fetch('https://urlhaus-api.abuse.ch/v1/host/', {
        method: 'POST',
        headers,
        body: hostBody,
        signal: AbortSignal.timeout(PROVIDER_TIMEOUT_MS),
      });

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
        checkedAt,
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
    targets: Array<{ normalizedUrl: string; hostname: string }>
  ): Promise<ThreatIntelCheckResult[]> {
    const limited = targets.slice(0, 3);
    const results: ThreatIntelCheckResult[] = [];
    for (const target of limited) {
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
