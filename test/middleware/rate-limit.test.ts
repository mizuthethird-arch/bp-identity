import express from 'express';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createIpLimiter } from '../../src/middleware/rate-limit.js';

// A per-IP limiter answers 429 with RATE_LIMITED and Retry-After in seconds, and its window
// resets after the period. With failuresOnly, only 4xx and 5xx answers are counted.

function appWith(limiter: express.RequestHandler): express.Express {
  const app = express();
  app.get('/ping', limiter, (req, res) => {
    res.status(req.query['fail'] === '1' ? 401 : 200).json({ ok: true });
  });
  return app;
}

describe('createIpLimiter', () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date('2026-01-01T00:00:00.000Z'));
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('answers 429 with RATE_LIMITED and Retry-After once the limit is spent', async () => {
    const app = appWith(createIpLimiter({ windowMs: 60_000, limit: 2, message: 'Slow down.' }));
    await request(app).get('/ping').expect(200);
    await request(app).get('/ping').expect(200);

    const limited = await request(app).get('/ping');
    expect(limited.status).toBe(429);
    expect(limited.body).toEqual({ error: { code: 'rate_limited', message: 'Slow down.' } });
    const retryAfter = Number(limited.headers['retry-after']);
    expect(Number.isInteger(retryAfter)).toBe(true);
    expect(retryAfter).toBeGreaterThan(0);
    expect(retryAfter).toBeLessThanOrEqual(60);
  });

  it('allows requests again once the window has passed', async () => {
    const app = appWith(createIpLimiter({ windowMs: 60_000, limit: 1, message: 'Slow down.' }));
    await request(app).get('/ping').expect(200);
    await request(app).get('/ping').expect(429);

    vi.setSystemTime(new Date('2026-01-01T00:01:00.001Z'));
    await request(app).get('/ping').expect(200);
  });

  it('counts only failed answers when failuresOnly is set', async () => {
    const app = appWith(
      createIpLimiter({ windowMs: 60_000, limit: 2, failuresOnly: true, message: 'Slow down.' }),
    );
    for (let i = 0; i < 5; i += 1) {
      await request(app).get('/ping').expect(200);
    }
    await request(app).get('/ping?fail=1').expect(401);
    await request(app).get('/ping?fail=1').expect(401);
    await request(app).get('/ping?fail=1').expect(429);
  });
});
