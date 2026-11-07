import rateLimit from 'express-rate-limit';

/**
 * 10 login attempts per minute per IP.
 * Failed requests only: a shared venue IP must not lock out the team after
 * ten successes. Each app gets its own limiter store, so tests and multiple
 * app instances never share counters.
 */
export function createLoginLimiter(): ReturnType<typeof rateLimit> {
  return rateLimit({
    windowMs: 60 * 1000,
    limit: 10,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    skipSuccessfulRequests: true,
    message: {
      error: { code: 'RATE_LIMITED', message: 'Too many login attempts. Try again in a minute.' },
    },
  });
}
