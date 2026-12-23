import { createHash } from 'node:crypto';
import type { NextFunction, Request, RequestHandler, Response } from 'express';
import type { Redis } from 'ioredis';

export interface RateLimitHit {
  count: number;
  /** Milliseconds until the window of this key ends. */
  resetMs: number;
}

/** Counts hits per key in a fixed window. */
export interface RateLimitStore {
  hit(key: string, windowMs: number): Promise<RateLimitHit>;
  /** Takes one hit back, for a request that ended well under a failures-only rule. */
  undo(key: string): Promise<void>;
}

export interface RateLimitRule {
  /** Prefix of the stored key, such as magic-link-email. */
  name: string;
  limit: number;
  windowMs: number;
  /** The value to count by. Answers undefined to skip the rule for this request. */
  key: (req: Request) => string | undefined;
  /**
   * Counts only requests answered with 400 or above, so a shared venue IP is not locked by successes.
   * A route sets res.locals.notAFailure when such an answer is a normal step.
   */
  failuresOnly?: boolean;
  /** Counts only requests answered with one of these statuses. Takes precedence over failuresOnly. */
  statuses?: readonly number[];
}

const RATE_LIMITED = {
  error: { code: 'rate_limited', message: 'Too many requests. Try again later.' },
};

export function sendRateLimited(res: Response, retryAfterSeconds: number): void {
  res.setHeader('Retry-After', String(retryAfterSeconds));
  res.status(429).json(RATE_LIMITED);
}

export function hashKey(value: string): string {
  return createHash('sha256').update(value).digest('base64url');
}

export const byIp = (req: Request): string | undefined => req.ip;

/** The acting staff member. Only set after requireStaff, so the rule skips anonymous requests. */
export const byStaff = (req: Request): string | undefined => req.staff?.staffId;

/** Counts by a string field of the JSON body, lower-cased and trimmed, such as the email. */
export function byBodyField(field: string): (req: Request) => string | undefined {
  return (req) => {
    const value: unknown = (req.body as Record<string, unknown> | undefined)?.[field];
    return typeof value === 'string' ? value.trim().toLowerCase() : undefined;
  };
}

/** In-process store for unit tests and a single instance. */
export function createMemoryStore(now: () => number = Date.now): RateLimitStore {
  const windows = new Map<string, { count: number; endsAt: number }>();
  return {
    hit(key, windowMs) {
      const time = now();
      let entry = windows.get(key);
      if (entry === undefined || entry.endsAt <= time) {
        entry = { count: 0, endsAt: time + windowMs };
        windows.set(key, entry);
      }
      entry.count += 1;
      return Promise.resolve({ count: entry.count, resetMs: entry.endsAt - time });
    },
    undo(key) {
      const entry = windows.get(key);
      if (entry !== undefined) entry.count -= 1;
      return Promise.resolve();
    },
  };
}

/** Valkey store shared by every instance: INCR, then a PEXPIRE set only on the first hit. */
export function createValkeyStore(client: Redis, prefix = 'rl:'): RateLimitStore {
  return {
    async hit(key, windowMs) {
      const fullKey = prefix + key;
      const results = await client
        .multi()
        .incr(fullKey)
        .pexpire(fullKey, windowMs, 'NX')
        .pttl(fullKey)
        .exec();
      const count = Number(results?.[0]?.[1]);
      const ttl = Number(results?.[2]?.[1]);
      return { count, resetMs: ttl > 0 ? ttl : windowMs };
    },
    async undo(key) {
      await client.decr(prefix + key);
    },
  };
}

/** Takes the hit back when the response status is not one the rule counts. */
function undoUnlessCounted(
  store: RateLimitStore,
  key: string,
  res: Response,
  counts: (status: number) => boolean,
): void {
  res.on('finish', () => {
    if (!counts(res.statusCode)) store.undo(key).catch(() => undefined);
  });
}

/**
 * Counts each request against every rule and answers 429 rate_limited with Retry-After
 * when any rule is over its limit. Keys are hashed, so no IP or email reaches the store.
 */
export function rateLimit(store: RateLimitStore, rules: RateLimitRule[]): RequestHandler {
  return async (req: Request, res: Response, next: NextFunction) => {
    try {
      let waitMs = 0;
      for (const rule of rules) {
        const value = rule.key(req);
        if (value === undefined) continue;
        const key = `${rule.name}:${hashKey(value)}`;
        const hit = await store.hit(key, rule.windowMs);
        if (hit.count > rule.limit) waitMs = Math.max(waitMs, hit.resetMs);
        if (rule.statuses !== undefined) {
          const statuses = rule.statuses;
          undoUnlessCounted(store, key, res, (status) => statuses.includes(status));
        } else if (rule.failuresOnly === true) {
          undoUnlessCounted(
            store,
            key,
            res,
            (status) => status >= 400 && res.locals['notAFailure'] !== true,
          );
        }
      }
      if (waitMs === 0) {
        next();
        return;
      }
      sendRateLimited(res, Math.ceil(waitMs / 1000));
    } catch (error) {
      next(error);
    }
  };
}
