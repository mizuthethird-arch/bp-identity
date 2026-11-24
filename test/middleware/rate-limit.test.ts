import express, { type Express } from 'express';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import {
  byBodyField,
  byIp,
  createMemoryStore,
  createValkeyStore,
  hashKey,
  rateLimit,
  type RateLimitRule,
  type RateLimitStore,
} from '../../src/middleware/rate-limit.js';

function appWith(store: RateLimitStore, rules: RateLimitRule[]): Express {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json());
  app.post('/x', rateLimit(store, rules), (req, res) => {
    res.status(req.query['fail'] === '1' ? 401 : 202).json({ status: 'done' });
  });
  return app;
}

describe('memory store', () => {
  it('counts per key, resets after the window and takes a hit back', async () => {
    let now = 1_000;
    const store = createMemoryStore(() => now);
    expect(await store.hit('a', 1_000)).toEqual({ count: 1, resetMs: 1_000 });
    now = 1_400;
    expect(await store.hit('a', 1_000)).toEqual({ count: 2, resetMs: 600 });
    await store.undo('a');
    expect(await store.hit('a', 1_000)).toEqual({ count: 2, resetMs: 600 });
    now = 2_000;
    expect(await store.hit('a', 1_000)).toEqual({ count: 1, resetMs: 1_000 });
    await store.undo('missing');
  });
});

describe('Valkey store', () => {
  it('increments, sets the expiry on the first hit only and decrements on undo', async () => {
    const calls: string[] = [];
    const chain = {
      incr: (key: string) => (calls.push(`incr ${key}`), chain),
      pexpire: (key: string, ms: number, mode: string) => (
        calls.push(`pexpire ${key} ${String(ms)} ${mode}`),
        chain
      ),
      pttl: (key: string) => (calls.push(`pttl ${key}`), chain),
      exec: () =>
        Promise.resolve([
          [null, 3],
          [null, 0],
          [null, 4_000],
        ]),
    };
    const client = {
      multi: () => chain,
      decr: (key: string) => (calls.push(`decr ${key}`), Promise.resolve(2)),
    };
    const store = createValkeyStore(client as never);
    expect(await store.hit('k', 5_000)).toEqual({ count: 3, resetMs: 4_000 });
    await store.undo('k');
    expect(calls).toEqual(['incr rl:k', 'pexpire rl:k 5000 NX', 'pttl rl:k', 'decr rl:k']);
  });

  it('falls back to the window when Valkey reports no ttl', async () => {
    const chain = {
      incr: () => chain,
      pexpire: () => chain,
      pttl: () => chain,
      exec: () => Promise.resolve(null),
    };
    const store = createValkeyStore({ multi: () => chain } as never);
    expect((await store.hit('k', 5_000)).resetMs).toBe(5_000);
  });
});

describe('rateLimit', () => {
  it('answers 429 rate_limited with Retry-After once a rule is over', async () => {
    const app = appWith(createMemoryStore(), [
      { name: 'ip', limit: 2, windowMs: 60_000, key: byIp },
    ]);
    await request(app).post('/x').expect(202);
    await request(app).post('/x').expect(202);
    const res = await request(app).post('/x');
    expect(res.status).toBe(429);
    expect(res.headers['retry-after']).toBe('60');
    expect(res.body).toEqual({
      error: { code: 'rate_limited', message: 'Too many requests. Try again later.' },
    });
  });

  it('keys by a body field, lower-cased and trimmed, and skips a missing one', async () => {
    const app = appWith(createMemoryStore(), [
      { name: 'email', limit: 1, windowMs: 60_000, key: byBodyField('email') },
    ]);
    await request(app).post('/x').send({ email: ' Ana@Bar.es' }).expect(202);
    await request(app).post('/x').send({ email: 'ana@bar.es' }).expect(429);
    await request(app).post('/x').send({}).expect(202);
    await request(app).post('/x').send({ email: 7 }).expect(202);
    await request(app).post('/x').expect(202);
  });

  it('with failuresOnly counts only answers of 400 and above', async () => {
    const app = appWith(createMemoryStore(), [
      { name: 'ip', limit: 2, windowMs: 60_000, key: byIp, failuresOnly: true },
    ]);
    for (let i = 0; i < 4; i += 1) await request(app).post('/x').expect(202);
    await request(app).post('/x?fail=1').expect(401);
    await request(app).post('/x?fail=1').expect(401);
    await request(app).post('/x').expect(429);
  });

  it('stores hashes only and ignores a failed undo', async () => {
    const keys: string[] = [];
    const store: RateLimitStore = {
      hit: (key) => (keys.push(key), Promise.resolve({ count: 1, resetMs: 1 })),
      undo: () => Promise.reject(new Error('valkey down')),
    };
    const app = appWith(store, [
      { name: 'ip', limit: 5, windowMs: 1_000, key: byIp, failuresOnly: true },
      { name: 'email', limit: 5, windowMs: 1_000, key: byBodyField('email') },
    ]);
    await request(app)
      .post('/x')
      .set('X-Forwarded-For', '10.0.0.9')
      .send({ email: 'ana@bar.es' })
      .expect(202);
    expect(keys).toEqual([`ip:${hashKey('10.0.0.9')}`, `email:${hashKey('ana@bar.es')}`]);
  });

  it('passes a store failure to the error handler', async () => {
    const store: RateLimitStore = {
      hit: () => Promise.reject(new Error('down')),
      undo: () => Promise.resolve(),
    };
    const app = appWith(store, [{ name: 'ip', limit: 1, windowMs: 1_000, key: byIp }]);
    await request(app).post('/x').expect(500);
  });
});
