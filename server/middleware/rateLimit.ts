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

export function resolveTrustProxySetting(
  env: NodeJS.ProcessEnv = process.env
): boolean | number | string {
  const raw = env.TRUST_PROXY?.trim();
  if (raw) {
    const lower = raw.toLowerCase();
    if (lower === 'true') return true;
    if (lower === 'false') return false;
    if (/^\d+$/.test(raw)) return Number(raw);
    return raw;
  }

  const platform = detectDeploymentPlatform(env);
  if (platform === 'vercel' || platform === 'cloudrun') {
    return 1;
  }

  return false;
}

export interface ClientIpResolution {
  ip: string | null;
  key: string;
  source:
    | 'vercel-forwarded-for'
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
    // 1. On Vercel, prefer Vercel's documented edge-set header which cannot be spoofed by end users
    if (platform === 'vercel') {
      const vercelIp = parseForwardedHeaderRightmost(
        req.headers?.['x-vercel-forwarded-for'],
        1
      );
      if (vercelIp) {
        return { ip: vercelIp, key: vercelIp, source: 'vercel-forwarded-for' };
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

export class UpstashRedisRestRateLimitStore implements RateLimitStore {
  public readonly kind = 'upstash-redis-rest';
  private readonly restUrl: string;
  private readonly restToken: string;
  private readonly keyPrefix: string;
  private readonly fetchFn: typeof fetch;

  constructor(options: {
    restUrl: string;
    restToken: string;
    keyPrefix?: string;
    fetchFn?: typeof fetch;
  }) {
    this.restUrl = options.restUrl.replace(/\/+$/, '');
    this.restToken = options.restToken;
    this.keyPrefix = options.keyPrefix ?? 'letcheck:rl:';
    this.fetchFn = options.fetchFn ?? fetch;
  }

  async consume(
    key: string,
    windowMs: number,
    maxRequests: number,
    now = Date.now()
  ): Promise<RateLimitDecision> {
    const redisKey = `${this.keyPrefix}${key}`;
    const member = `${now}-${crypto.randomUUID()}`;

    const response = await this.fetchFn(this.restUrl, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${this.restToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify([
        'EVAL',
        SLIDING_WINDOW_LUA,
        '1',
        redisKey,
        String(now),
        String(windowMs),
        String(maxRequests),
        member,
      ]),
      signal: AbortSignal.timeout(2000),
    });

    if (!response.ok) {
      throw new Error(`Upstash Redis REST returned HTTP ${response.status}`);
    }

    const payload = (await response.json()) as {
      result?: [number | string, number | string, number | string];
      error?: string;
    };

    if (payload.error || !Array.isArray(payload.result)) {
      throw new Error(payload.error || 'Malformed Upstash Redis REST response');
    }

    const allowed = Number(payload.result[0]) === 1;
    const remaining = Math.max(0, Number(payload.result[1]) || 0);
    const oldestTs = Number(payload.result[2]) || now;
    const retryAfterSeconds = allowed
      ? 0
      : Math.max(1, Math.ceil((oldestTs + windowMs - now) / 1000));

    return { allowed, remaining, retryAfterSeconds };
  }
}

let warnedInMemoryProduction = false;

export function createDefaultRateLimitStore(
  env: NodeJS.ProcessEnv = process.env
): RateLimitStore {
  const restUrl = env.UPSTASH_REDIS_REST_URL?.trim();
  const restToken = env.UPSTASH_REDIS_REST_TOKEN?.trim();

  if (restUrl && restToken) {
    return new UpstashRedisRestRateLimitStore({ restUrl, restToken });
  }

  if (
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

export function createRateLimiter(options?: {
  windowMs?: number;
  maxRequests?: number;
  store?: RateLimitStore;
  fallbackStore?: RateLimitStore;
  trustProxy?: boolean | number | string;
  platform?: DeploymentPlatform;
}) {
  const windowMs = options?.windowMs ?? 60_000;
  const maxRequests = options?.maxRequests ?? 30;
  const primaryStore = options?.store ?? createDefaultRateLimitStore();
  const fallbackStore = options?.fallbackStore ?? new MemoryRateLimitStore();

  return async (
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
    } catch {
      // Fall back to local sliding-window store if distributed store is temporarily unreachable
      try {
        decision = await fallbackStore.consume(
          resolved.key,
          windowMs,
          maxRequests
        );
      } catch {
        // Never permanently block requests if all limit stores fail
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
}

export function applySecurityHeaders(
  _req: Request,
  res: Response,
  next: NextFunction
): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader(
    'Permissions-Policy',
    'camera=(), microphone=(), geolocation=()'
  );
  res.setHeader('Cache-Control', 'no-store');
  next();
}
