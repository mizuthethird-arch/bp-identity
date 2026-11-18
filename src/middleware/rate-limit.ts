import rateLimit from 'express-rate-limit';

export interface IpLimiterOptions {
  /** Length of the window in milliseconds. */
  windowMs: number;
  /** Requests allowed per IP in one window. */
  limit: number;
  /** Message returned with the RATE_LIMITED code. Says nothing about accounts. */
  message: string;
  /** Count only failed answers (4xx and 5xx), so a shared venue IP is not locked by successes. */
  failuresOnly?: boolean;
}

/**
 * A per-IP limiter for an auth route. The 429 carries code RATE_LIMITED and a Retry-After
 * header in seconds. Each call creates its own store, so each app instance and each test
 * keeps separate counters. The store is in memory: with more than one API instance, use a
 * shared store (Valkey) before relying on this limit across instances.
 */
export function createIpLimiter(options: IpLimiterOptions): ReturnType<typeof rateLimit> {
  return rateLimit({
    windowMs: options.windowMs,
    limit: options.limit,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    skipSuccessfulRequests: options.failuresOnly === true,
    message: { error: { code: 'RATE_LIMITED', message: options.message } },
  });
}

/** 10 login attempts per minute per IP. Failed requests only. */
export function createLoginLimiter(): ReturnType<typeof rateLimit> {
  return createIpLimiter({
    windowMs: 60 * 1000,
    limit: 10,
    failuresOnly: true,
    message: 'Too many login attempts. Try again in a minute.',
  });
}
