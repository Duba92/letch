import crypto from 'node:crypto';
import net from 'node:net';
import type { NextFunction, Request, Response } from 'express';

export type DeploymentPlatform = 'vercel' | 'cloudrun' | 'standard';

export interface RateLimitDecision {
  allowed: boolean;
  remaining: number;
  retryAfterSeconds: number;
}

export interface RateLimitStore {
  readonly kind: string;
  consume(
    key: string,
    windowMs: number,
    maxRequests: number,
    now?: number
  ): Promise<RateLimitDecision>;
}

interface RateLimitEntry {
  timestamps: number[];
  expiresAt: number;
}

export function normalizeAndValidateIp(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  let candidate = raw.trim();
  if (!candidate || candidate.length > 64) return null;

  // Strip IPv6 brackets and optional port: "[2001:db8::1]:443" -> "2001:db8::1"
  const bracketedIpv6 = /^\[([^\]]+)\](?::\d{1,5})?$/.exec(candidate);
  if (bracketedIpv6) {
    candidate = bracketedIpv6[1];
  } else {
    // Strip IPv4 port suffix if present: "203.0.113.5:8080" -> "203.0.113.5"
    const ipv4WithPort = /^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/.exec(candidate);
    if (ipv4WithPort && net.isIP(ipv4WithPort[1]) === 4) {
      candidate = ipv4WithPort[1];
    }
  }

  // Normalize IPv4-mapped IPv6 addresses (e.g. "::ffff:192.0.2.1" -> "192.0.2.1")
  const mappedPrefix = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(candidate);
  if (mappedPrefix && net.isIP(mappedPrefix[1]) === 4) {
    candidate = mappedPrefix[1];
  }

  const version = net.isIP(candidate);
  if (version !== 4 && version !== 6) {
    return null;
  }

  return candidate.toLowerCase();
}

/**
 * Parses a comma-separated forwarding header from the RIGHT (proxy-appended end),
 * never blindly trusting leftmost client-supplied values.
 */
export function parseForwardedHeaderRightmost(
  headerValue: string | string[] | undefined,
  trustedHops = 1
): string | null {
  if (!headerValue) return null;

  const rawList = Array.isArray(headerValue)
    ? headerValue.flatMap((v) => v.split(','))
    : headerValue.split(',');

  const entries = rawList.map((s) => s.trim()).filter(Boolean);
  if (entries.length === 0) return null;

  const hops = Math.max(1, Math.floor(trustedHops));
  const targetIndex = Math.max(0, entries.length - hops);
  return normalizeAndValidateIp(entries[targetIndex]);
}

export function detectDeploymentPlatform(
  env: NodeJS.ProcessEnv = process.env
): DeploymentPlatform {
  if (env.VERCEL === '1' || Boolean(env.VERCEL_ENV)) {
    return 'vercel';
  }
  if (Boolean(env.K_SERVICE)) {
    return 'cloudrun';
  }
  return 'standard';
}

const TRUST_PROXY_KEYWORDS = new Set(['loopback', 'linklocal', 'uniquelocal']);

function stripOuterQuotes(value: string): string {
  const trimmed = value.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

export function resolveTrustProxySetting(
  env: NodeJS.ProcessEnv = process.env
): boolean | number | string {
  const platform = detectDeploymentPlatform(env);
  const platformDefault: boolean | number =
    platform === 'vercel' || platform === 'cloudrun' ? 1 : false;

  const raw = env.TRUST_PROXY ? stripOuterQuotes(env.TRUST_PROXY) : '';
  if (!raw) {
    return platformDefault;
  }

  const lower = raw.toLowerCase();
  if (lower === 'false') return false;
  if (lower === 'true') {
    // Never blindly trust all hops behind Cloud Run / Vercel (prevents X-Forwarded-For leftmost spoofing)
    if (platform === 'cloudrun' || platform === 'vercel') {
      console.warn(
        `[LetCheck] TRUST_PROXY=true is unsafe on ${platform}; clamping to 1 trusted proxy hop.`
      );
      return 1;
    }
    return true;
  }
  if (/^\d+$/.test(raw)) {
    const hops = Number(raw);
    return hops >= 0 && hops <= 10 ? hops : platformDefault;
  }
  if (TRUST_PROXY_KEYWORDS.has(lower)) {
    return lower;
  }

  // Validate single IP or CIDR subnet before passing to Express trust proxy
  const [ipPart, prefixPart] = raw.split('/');
  const ipVersion = net.isIP(ipPart);
  if (ipVersion === 4 || ipVersion === 6) {
    if (prefixPart === undefined) return raw;
    const prefix = Number(prefixPart);
    const maxPrefix = ipVersion === 4 ? 32 : 128;
    if (/^\d+$/.test(prefixPart) && prefix >= 0 && prefix <= maxPrefix) {
      return raw;
    }
  }

  console.warn(
    '[LetCheck] Ignoring invalid TRUST_PROXY value; using platform-safe default.'
  );
  return platformDefault;
}

export interface ClientIpResolution {
  ip: string | null;
  key: string;
  source:
    | 'vercel-forwarded-for'
    | 'vercel-real-ip'
    | 'express-req-ip'
    | 'forwarded-rightmost'
    | 'socket'
    | 'fallback';
}

export function extractClientIp(
  req: Pick<Request, 'ip' | 'headers' | 'socket' | 'app'>,
  options?: {
    trustProxy?: boolean | number | string;
    platform?: DeploymentPlatform;
  }
): ClientIpResolution {
  const effectiveTrustProxy =
    options?.trustProxy !== undefined
      ? options.trustProxy
      : ((req.app?.get?.('trust proxy') as
          | boolean
          | number
          | string
          | undefined) ?? false);

  const trustEnabled =
    effectiveTrustProxy !== false && effectiveTrustProxy !== 0;
  const platform = options?.platform ?? detectDeploymentPlatform();

  if (trustEnabled) {
    // 1. On Vercel, prefer Vercel's documented edge-set headers which cannot be spoofed by end users
    if (platform === 'vercel') {
      const vercelIp = parseForwardedHeaderRightmost(
        req.headers?.['x-vercel-forwarded-for'],
        1
      );
      if (vercelIp) {
        return { ip: vercelIp, key: vercelIp, source: 'vercel-forwarded-for' };
      }

      const rawRealIp = req.headers?.['x-real-ip'];
      const realIpCandidate = Array.isArray(rawRealIp) ? rawRealIp[0] : rawRealIp;
      const vercelRealIp = normalizeAndValidateIp(realIpCandidate);
      if (vercelRealIp) {
        return { ip: vercelRealIp, key: vercelRealIp, source: 'vercel-real-ip' };
      }
    }

    // 2. Use Express's proxy-aware req.ip (computed from the right per trust proxy config),
    //    strictly validating it as an IPv4 or IPv6 address.
    const validatedReqIp = normalizeAndValidateIp(req.ip);
    if (validatedReqIp) {
      return { ip: validatedReqIp, key: validatedReqIp, source: 'express-req-ip' };
    }

    // 3. Fallback if req was not passed through Express's req.ip resolver (e.g. direct middleware test)
    const hopCount =
      typeof effectiveTrustProxy === 'number' && effectiveTrustProxy > 0
        ? effectiveTrustProxy
        : 1;
    const rightmostXff = parseForwardedHeaderRightmost(
      req.headers?.['x-forwarded-for'],
      hopCount
    );
    if (rightmostXff) {
      return { ip: rightmostXff, key: rightmostXff, source: 'forwarded-rightmost' };
    }
  } else {
    // Proxy trust is disabled: ignore all forwarding headers and only accept validated direct peer IP
    const directReqIp = normalizeAndValidateIp(req.ip);
    if (directReqIp) {
      return { ip: directReqIp, key: directReqIp, source: 'socket' };
    }
  }

  // 4. Direct TCP socket peer address fallback
  const socketIp = normalizeAndValidateIp(req.socket?.remoteAddress);
  if (socketIp) {
    return { ip: socketIp, key: socketIp, source: 'socket' };
  }

  // 5. IP unavailable: use a time-bounded fallback bucket so legitimate users are never permanently blocked
  return { ip: null, key: 'unidentified', source: 'fallback' };
}

export class MemoryRateLimitStore implements RateLimitStore {
  public readonly kind = 'memory';
  private readonly store = new Map<string, RateLimitEntry>();
  private cleanupTimer: ReturnType<typeof setInterval> | null = null;

  constructor(cleanupIntervalMs = 60_000) {
    this.cleanupTimer = setInterval(() => {
      const now = Date.now();
      for (const [key, entry] of this.store.entries()) {
        if (entry.expiresAt <= now) {
          this.store.delete(key);
        }
      }
    }, cleanupIntervalMs);
    this.cleanupTimer.unref();
  }

  async consume(
    key: string,
    windowMs: number,
    maxRequests: number,
    now = Date.now()
  ): Promise<RateLimitDecision> {
    const cutoff = now - windowMs;
    const entry = this.store.get(key) ?? {
      timestamps: [],
      expiresAt: now + windowMs,
    };
    entry.timestamps = entry.timestamps.filter((ts) => ts > cutoff);

    if (entry.timestamps.length >= maxRequests) {
      const oldest = entry.timestamps[0] ?? now;
      entry.expiresAt = oldest + windowMs;
      const retryAfterSeconds = Math.max(
        1,
        Math.ceil((oldest + windowMs - now) / 1000)
      );
      return {
        allowed: false,
        remaining: 0,
        retryAfterSeconds,
      };
    }

    entry.timestamps.push(now);
    entry.expiresAt = now + windowMs;
    this.store.set(key, entry);

    return {
      allowed: true,
      remaining: Math.max(0, maxRequests - entry.timestamps.length),
      retryAfterSeconds: 0,
    };
  }
}

const SLIDING_WINDOW_LUA = `
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]
local cutoff = now - window
redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local count = redis.call('ZCARD', key)
if count >= limit then
  local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
  local oldestTs = tonumber(oldest[2]) or now
  return {0, 0, oldestTs}
end
redis.call('ZADD', key, now, member)
redis.call('PEXPIRE', key, window)
return {1, limit - (count + 1), now}
`.trim();

export type UpstashRedisHealthStatus =
  | 'CONFIGURED'
  | 'CONNECTED'
  | 'DISCONNECTED'
  | 'AUTHENTICATION_ERROR'
  | 'NOT_CONFIGURED';

export type UpstashConfigState = 'NOT_CONFIGURED' | 'INVALID_CONFIG' | 'CONFIGURED';

export interface UpstashConfigValidation {
  state: UpstashConfigState;
  hasUrl: boolean;
  hasToken: boolean;
  restUrl?: string;
  restToken?: string;
  reason?: string;
}

export interface RateLimitHealthSnapshot {
  mode: 'distributed' | 'in_memory_fallback' | 'in_memory';
  redisStatus: UpstashRedisHealthStatus;
}

export class UpstashRedisError extends Error {
  public readonly category: 'AUTHENTICATION_ERROR' | 'DISCONNECTED';

  constructor(
    category: 'AUTHENTICATION_ERROR' | 'DISCONNECTED',
    message: string
  ) {
    super(message);
    this.name = 'UpstashRedisError';
    this.category = category;
  }
}

export function redactUpstashSecrets(
  message: string,
  restUrl?: string,
  restToken?: string
): string {
  let clean = message;
  if (restToken) {
    clean = clean.split(restToken).join('[REDACTED_TOKEN]');
  }
  if (restUrl) {
    clean = clean.split(restUrl).join('[REDACTED_REDIS_URL]');
  }
  return clean
    .replace(/(Bearer\s+)[A-Za-z0-9._~+/-]+=*/gi, '$1[REDACTED]')
    .replace(/https?:\/\/[^/\s]+upstash\.io[^\s]*/gi, '[REDACTED_REDIS_URL]');
}

export function validateUpstashConfig(
  env: NodeJS.ProcessEnv = process.env
): UpstashConfigValidation {
  let restUrl = env.UPSTASH_REDIS_REST_URL
    ? stripOuterQuotes(env.UPSTASH_REDIS_REST_URL)
    : '';
  let restToken = env.UPSTASH_REDIS_REST_TOKEN
    ? stripOuterQuotes(env.UPSTASH_REDIS_REST_TOKEN)
    : '';

  if (restUrl.startsWith('UPSTASH_REDIS_REST_URL=')) {
    restUrl = stripOuterQuotes(restUrl.slice('UPSTASH_REDIS_REST_URL='.length));
  }
  if (restToken.startsWith('UPSTASH_REDIS_REST_TOKEN=')) {
    restToken = stripOuterQuotes(restToken.slice('UPSTASH_REDIS_REST_TOKEN='.length));
  }
  if (/^Bearer\s+/i.test(restToken)) {
    restToken = restToken.replace(/^Bearer\s+/i, '').trim();
  }

  const hasUrl = Boolean(restUrl);
  const hasToken = Boolean(restToken);

  if (!hasUrl && !hasToken) {
    return {
      state: 'NOT_CONFIGURED',
      hasUrl: false,
      hasToken: false,
    };
  }

  if (!hasUrl || !hasToken) {
    return {
      state: 'INVALID_CONFIG',
      hasUrl,
      hasToken,
      reason: !hasUrl
        ? 'UPSTASH_REDIS_REST_TOKEN is set without UPSTASH_REDIS_REST_URL.'
        : 'UPSTASH_REDIS_REST_URL is set without UPSTASH_REDIS_REST_TOKEN.',
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(restUrl);
  } catch {
    return {
      state: 'INVALID_CONFIG',
      hasUrl: true,
      hasToken: true,
      reason: 'UPSTASH_REDIS_REST_URL is not a valid URL.',
    };
  }

  if (parsed.protocol !== 'https:') {
    return {
      state: 'INVALID_CONFIG',
      hasUrl: true,
      hasToken: true,
      reason: 'UPSTASH_REDIS_REST_URL must use the https:// protocol.',
    };
  }

  if (parsed.username || parsed.password) {
    return {
      state: 'INVALID_CONFIG',
      hasUrl: true,
      hasToken: true,
      reason: 'UPSTASH_REDIS_REST_URL must not embed URL credentials; pass credentials via UPSTASH_REDIS_REST_TOKEN.',
    };
  }

  return {
    state: 'CONFIGURED',
    hasUrl: true,
    hasToken: true,
    restUrl: restUrl.replace(/\/+$/, ''),
    restToken,
  };
}

export class UpstashRedisRestRateLimitStore implements RateLimitStore {
  public readonly kind = 'upstash-redis-rest';
  private readonly restUrl: string;
  private readonly restToken: string;
  private readonly keyPrefix: string;
  private readonly fetchFn: typeof fetch;
  private readonly timeoutMs: number;

  constructor(options: {
    restUrl: string;
    restToken: string;
    keyPrefix?: string;
    fetchFn?: typeof fetch;
    timeoutMs?: number;
  }) {
    const trimmedUrl = options.restUrl.trim().replace(/\/+$/, '');
    const trimmedToken = options.restToken.trim();

    let parsed: URL;
    try {
      parsed = new URL(trimmedUrl);
    } catch {
      throw new UpstashRedisError(
        'DISCONNECTED',
        'Invalid Upstash Redis REST URL.'
      );
    }
    if (parsed.protocol !== 'https:') {
      throw new UpstashRedisError(
        'DISCONNECTED',
        'Upstash Redis REST URL must use HTTPS.'
      );
    }
    if (!trimmedToken) {
      throw new UpstashRedisError(
        'AUTHENTICATION_ERROR',
        'Upstash Redis REST token is empty.'
      );
    }

    this.restUrl = trimmedUrl;
    this.restToken = trimmedToken;
    this.keyPrefix = options.keyPrefix ?? 'letcheck:rl:';
    this.fetchFn = options.fetchFn ?? fetch;
    this.timeoutMs = options.timeoutMs ?? 2000;
  }

  private async executeCommand(command: string[]): Promise<unknown> {
    let response: globalThis.Response;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const timeoutPromise = new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          controller.abort();
          reject(new Error(`Upstash Redis request timed out after ${this.timeoutMs}ms.`));
        }, this.timeoutMs);
      });

      response = await Promise.race([
        this.fetchFn(this.restUrl, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${this.restToken}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(command),
          signal: controller.signal,
        }),
        timeoutPromise,
      ]);
    } catch (err) {
      const msg = redactUpstashSecrets(
        err instanceof Error ? err.message : 'Network error connecting to Redis.',
        this.restUrl,
        this.restToken
      );
      throw new UpstashRedisError('DISCONNECTED', msg);
    } finally {
      if (timer) clearTimeout(timer);
    }

    if (response.status === 401 || response.status === 403) {
      throw new UpstashRedisError(
        'AUTHENTICATION_ERROR',
        `Redis REST authentication failed (HTTP ${response.status}).`
      );
    }

    if (!response.ok) {
      throw new UpstashRedisError(
        'DISCONNECTED',
        `Redis REST endpoint returned HTTP ${response.status}.`
      );
    }

    let payload: { result?: unknown; error?: string };
    try {
      payload = (await response.json()) as { result?: unknown; error?: string };
    } catch {
      throw new UpstashRedisError(
        'DISCONNECTED',
        'Redis REST endpoint returned a malformed JSON response.'
      );
    }

    if (payload.error) {
      const safeErr = redactUpstashSecrets(
        String(payload.error),
        this.restUrl,
        this.restToken
      );
      const isAuthErr = /unauthorized|invalid\s*token|wrongpass|noauth|noperm|auth/i.test(
        safeErr
      );
      throw new UpstashRedisError(
        isAuthErr ? 'AUTHENTICATION_ERROR' : 'DISCONNECTED',
        safeErr
      );
    }

    return payload.result;
  }

  async ping(): Promise<boolean> {
    const res = await this.executeCommand(['PING']);
    return res === 'PONG';
  }

  async checkHealth(): Promise<UpstashRedisHealthStatus> {
    try {
      const pong = await this.ping();
      if (!pong) return 'DISCONNECTED';
      // Verify read-only Lua EVAL capability without touching any rate-limit keys
      const evalRes = await this.executeCommand(['EVAL', 'return 1', '0']);
      return Number(evalRes) === 1 ? 'CONNECTED' : 'DISCONNECTED';
    } catch (err) {
      if (err instanceof UpstashRedisError) {
        return err.category;
      }
      return 'DISCONNECTED';
    }
  }

  async consume(
    key: string,
    windowMs: number,
    maxRequests: number,
    now = Date.now()
  ): Promise<RateLimitDecision> {
    const redisKey = `${this.keyPrefix}${key}`;
    const member = `${now}-${crypto.randomUUID()}`;

    const rawResult = await this.executeCommand([
      'EVAL',
      SLIDING_WINDOW_LUA,
      '1',
      redisKey,
      String(now),
      String(windowMs),
      String(maxRequests),
      member,
    ]);

    if (!Array.isArray(rawResult) || rawResult.length < 3) {
      throw new UpstashRedisError(
        'DISCONNECTED',
        'Unexpected Redis EVAL response payload.'
      );
    }

    const allowed = Number(rawResult[0]) === 1;
    const remaining = Math.max(0, Number(rawResult[1]) || 0);
    const oldestTs = Number(rawResult[2]) || now;
    const retryAfterSeconds = allowed
      ? 0
      : Math.max(1, Math.ceil((oldestTs + windowMs - now) / 1000));

    return { allowed, remaining, retryAfterSeconds };
  }
}

let warnedInMemoryProduction = false;
let warnedInvalidUpstashConfig = false;

export function createDefaultRateLimitStore(
  env: NodeJS.ProcessEnv = process.env
): RateLimitStore {
  const validation = validateUpstashConfig(env);

  if (validation.state === 'CONFIGURED' && validation.restUrl && validation.restToken) {
    return new UpstashRedisRestRateLimitStore({
      restUrl: validation.restUrl,
      restToken: validation.restToken,
    });
  }

  if (validation.state === 'INVALID_CONFIG' && !warnedInvalidUpstashConfig) {
    warnedInvalidUpstashConfig = true;
    console.error(
      `[LetCheck] Invalid Upstash Redis configuration: ${validation.reason ?? 'configuration error'} Falling back to per-instance in-memory rate limiting.`
    );
  } else if (
    validation.state === 'NOT_CONFIGURED' &&
    !warnedInMemoryProduction &&
    (env.VERCEL === '1' || Boolean(env.VERCEL_ENV) || env.NODE_ENV === 'production')
  ) {
    warnedInMemoryProduction = true;
    console.warn(
      '[LetCheck] Distributed rate-limit store is not configured (UPSTASH_REDIS_REST_URL / UPSTASH_REDIS_REST_TOKEN). Using per-instance in-memory rate limiting.'
    );
  }

  return new MemoryRateLimitStore();
}

export function createRateLimiterWithHealth(options?: {
  windowMs?: number;
  maxRequests?: number;
  store?: RateLimitStore;
  fallbackStore?: RateLimitStore;
  trustProxy?: boolean | number | string;
  platform?: DeploymentPlatform;
  env?: NodeJS.ProcessEnv;
  probeRedisOnHealth?: boolean;
}) {
  const windowMs = options?.windowMs ?? 60_000;
  const maxRequests = options?.maxRequests ?? 30;
  const env = options?.env ?? process.env;
  const configValidation = options?.store
    ? null
    : validateUpstashConfig(env);
  const primaryStore = options?.store ?? createDefaultRateLimitStore(env);
  const fallbackStore = options?.fallbackStore ?? new MemoryRateLimitStore();
  const probeRedisOnHealth = options?.probeRedisOnHealth ?? true;

  let runtimeFallbackReason: 'DISCONNECTED' | 'AUTHENTICATION_ERROR' | null = null;
  let lastLoggedFallbackAt = 0;

  const middleware = async (
    req: Request,
    res: Response,
    next: NextFunction
  ): Promise<void> => {
    const resolved = extractClientIp(req, {
      trustProxy: options?.trustProxy,
      platform: options?.platform,
    });

    let decision: RateLimitDecision;
    try {
      decision = await primaryStore.consume(resolved.key, windowMs, maxRequests);
      if (runtimeFallbackReason !== null) {
        runtimeFallbackReason = null;
      }
    } catch (err) {
      const category: 'AUTHENTICATION_ERROR' | 'DISCONNECTED' =
        err instanceof UpstashRedisError && err.category === 'AUTHENTICATION_ERROR'
          ? 'AUTHENTICATION_ERROR'
          : 'DISCONNECTED';
      runtimeFallbackReason = category;

      const now = Date.now();
      if (now - lastLoggedFallbackAt >= 30_000) {
        lastLoggedFallbackAt = now;
        const safeMsg = redactUpstashSecrets(
          err instanceof Error ? err.message : 'Redis store error'
        );
        console.error(
          `[LetCheck] Distributed rate-limit store unavailable (${category}: ${safeMsg}). Using local in-memory fallback policy.`
        );
      }

      // Explicit fallback policy: degrade to local sliding-window store so traffic remains protected without permanent lockouts
      try {
        decision = await fallbackStore.consume(
          resolved.key,
          windowMs,
          maxRequests
        );
      } catch {
        next();
        return;
      }
    }

    res.setHeader('X-RateLimit-Limit', String(maxRequests));
    res.setHeader('X-RateLimit-Remaining', String(decision.remaining));

    if (!decision.allowed) {
      res.setHeader('Retry-After', String(decision.retryAfterSeconds));
      res.status(429).json({
        error:
          'Too many check requests. Please wait a moment before trying again.',
        retryAfterSeconds: decision.retryAfterSeconds,
      });
      return;
    }

    next();
  };

  const getHealthStatus = async (): Promise<RateLimitHealthSnapshot> => {
    if (primaryStore instanceof UpstashRedisRestRateLimitStore) {
      if (!probeRedisOnHealth) {
        return runtimeFallbackReason
          ? { mode: 'in_memory_fallback', redisStatus: runtimeFallbackReason }
          : { mode: 'distributed', redisStatus: 'CONFIGURED' };
      }

      const liveStatus = await primaryStore.checkHealth();
      if (liveStatus === 'CONNECTED') {
        runtimeFallbackReason = null;
        return { mode: 'distributed', redisStatus: 'CONNECTED' };
      }
      runtimeFallbackReason =
        liveStatus === 'AUTHENTICATION_ERROR'
          ? 'AUTHENTICATION_ERROR'
          : 'DISCONNECTED';
      return { mode: 'in_memory_fallback', redisStatus: liveStatus };
    }

    if (configValidation?.state === 'INVALID_CONFIG') {
      return { mode: 'in_memory_fallback', redisStatus: 'DISCONNECTED' };
    }

    return { mode: 'in_memory', redisStatus: 'NOT_CONFIGURED' };
  };

  return {
    middleware,
    getHealthStatus,
    primaryStore,
    fallbackStore,
  };
}

export function createRateLimiter(options?: {
  windowMs?: number;
  maxRequests?: number;
  store?: RateLimitStore;
  fallbackStore?: RateLimitStore;
  trustProxy?: boolean | number | string;
  platform?: DeploymentPlatform;
}) {
  return createRateLimiterWithHealth(options).middleware;
}

export function buildContentSecurityPolicy(
  isProd = process.env.NODE_ENV === 'production',
  platform: DeploymentPlatform = detectDeploymentPlatform()
): string {
  const connectSrc = isProd ? "connect-src 'self'" : "connect-src 'self' ws: wss:";
  const frameAncestors =
    platform === 'vercel'
      ? "frame-ancestors 'self'"
      : "frame-ancestors 'self' https://*.google.com https://localhost.corp.google.com:26001";
  return [
    "default-src 'self'",
    "base-uri 'self'",
    "object-src 'none'",
    "form-action 'self'",
    "script-src 'self'",
    "script-src-attr 'none'",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com data:",
    "img-src 'self' data: blob:",
    connectSrc,
    frameAncestors,
  ].join('; ');
}

export function applySecurityHeaders(
  _req: Request,
  res: Response,
  next: NextFunction
): void {
  res.setHeader('Content-Security-Policy', buildContentSecurityPolicy());
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-DNS-Prefetch-Control', 'off');
  res.setHeader(
    'Permissions-Policy',
    'camera=(), microphone=(), geolocation=()'
  );
  res.setHeader('Cache-Control', 'no-store');
  next();
}

export function normalizeAllowedOrigin(rawOrigin: string): string | null {
  const candidate = stripOuterQuotes(rawOrigin);
  if (!candidate || candidate === '*' || candidate.endsWith('/')) {
    return null;
  }
  try {
    const parsed = new URL(candidate);
    if (
      (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') ||
      parsed.pathname !== '/' ||
      Boolean(parsed.search) ||
      Boolean(parsed.hash) ||
      Boolean(parsed.username) ||
      Boolean(parsed.password)
    ) {
      return null;
    }
    return parsed.origin.toLowerCase();
  } catch {
    return null;
  }
}

export function createCorsMiddleware(
  allowedOrigins?: string[],
  env: NodeJS.ProcessEnv = process.env
) {
  const rawList =
    allowedOrigins ??
    (env.ALLOWED_ORIGINS ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

  const configuredOrigins = new Set<string>();
  for (const entry of rawList) {
    const normalized = normalizeAllowedOrigin(entry);
    if (normalized) {
      configuredOrigins.add(normalized);
    }
  }

  if (allowedOrigins === undefined) {
    const appUrl = env.APP_URL ? stripOuterQuotes(env.APP_URL) : '';
    if (appUrl && appUrl !== 'MY_APP_URL') {
      const normalizedAppUrl = normalizeAllowedOrigin(appUrl);
      if (normalizedAppUrl) {
        configuredOrigins.add(normalizedAppUrl);
      }
    }

    if (env.VERCEL === '1' || Boolean(env.VERCEL_ENV)) {
      const vercelHosts = [
        env.VERCEL_URL,
        env.VERCEL_BRANCH_URL,
        env.VERCEL_PROJECT_PRODUCTION_URL,
      ];
      for (const rawHost of vercelHosts) {
        if (!rawHost) continue;
        const clean = stripOuterQuotes(rawHost);
        if (!clean || /\s/.test(clean)) continue;
        const candidate = /^https?:\/\//i.test(clean)
          ? clean
          : `https://${clean}`;
        const normalized = normalizeAllowedOrigin(candidate);
        if (normalized) {
          configuredOrigins.add(normalized);
        }
      }
    }
  }

  return (req: Request, res: Response, next: NextFunction): void => {
    const originHeader = req.headers.origin;
    if (!originHeader) {
      next();
      return;
    }

    let requestOrigin: string;
    try {
      requestOrigin = new URL(originHeader).origin.toLowerCase();
    } catch {
      res.status(403).json({ error: 'Invalid Origin header.' });
      return;
    }

    const forwardedHost = req.headers['x-forwarded-host'];
    const hostHeader =
      (Array.isArray(forwardedHost) ? forwardedHost[0] : forwardedHost) ??
      req.headers.host;

    let sameHostOrigin = false;
    if (hostHeader) {
      const cleanHost = hostHeader.split(',')[0].trim().toLowerCase();
      const parsedHost = new URL(requestOrigin).host.toLowerCase();
      sameHostOrigin = parsedHost === cleanHost;
    }

    const isAllowed = sameHostOrigin || configuredOrigins.has(requestOrigin);
    if (!isAllowed) {
      if (req.method === 'OPTIONS') {
        res.status(403).json({ error: 'Cross-origin request blocked by CORS policy.' });
        return;
      }
      // Do not grant Access-Control-Allow-Origin to disallowed origins
      next();
      return;
    }

    res.setHeader('Access-Control-Allow-Origin', originHeader);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }

    next();
  };
}

