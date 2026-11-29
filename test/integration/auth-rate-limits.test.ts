import { createHash } from 'node:crypto';
import { Writable } from 'node:stream';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { runMigrations } from '../helpers/migrate.js';
import { createLogger } from '../../src/logger.js';
import { createMemoryStore } from '../../src/middleware/rate-limit.js';
import { clearLoginFixtures, seedLoginFixtures } from '../helpers/login-fixtures.js';

const env = parseEnv(process.env);
const silent = new Writable({
  write: (_c, _e, cb) => {
    cb();
  },
});
const logger = createLogger('silent', silent);
const ORIGIN = 'http://127.0.0.1:5283';
const CSRF = 'csrf-rate-limit-test';
const KNOWN = 'encargado@example.com';
const UNKNOWN = 'nobody-here@example.com';

let pool: DbPool;

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
  const subjects = [KNOWN, UNKNOWN].map((email) =>
    createHash('sha256').update(email).digest('hex'),
  );
  await pool.query('DELETE FROM auth_attempts WHERE subject_hash IN (?)', [subjects]);
});

afterAll(async () => {
  await pool.query(
    `DELETE FROM magic_link_codes WHERE magic_link_id IN
    (SELECT id FROM magic_links WHERE user_id IN (SELECT id FROM users WHERE email LIKE '%@example.com'))`,
  );
  await pool.query(
    `DELETE FROM magic_links WHERE user_id IN (SELECT id FROM users WHERE email LIKE '%@example.com')`,
  );
  await pool.query(
    `DELETE FROM password_resets WHERE user_id IN (SELECT id FROM users WHERE email LIKE '%@example.com')`,
  );
  await clearLoginFixtures(pool);
  await pool.end();
});

type App = ReturnType<typeof createApp>;

function twoInstances(): readonly [App, App] {
  const rateLimitStore = createMemoryStore();
  const options = {
    env: { ...env, CORS_ORIGINS: [ORIGIN] },
    logger,
    pool,
    rateLimitStore,
    mailer: { send: () => Promise.resolve() },
  };
  return [createApp(options), createApp(options)] as const;
}

function csrfPost(
  app: ReturnType<typeof createApp>,
  path: string,
  ip: string,
  body: object,
): request.Test {
  return request(app)
    .post(path)
    .set('Origin', ORIGIN)
    .set('X-Forwarded-For', ip)
    .set('X-CSRF-Token', CSRF)
    .set('Cookie', `bp_csrf=${CSRF}`)
    .send(body);
}

async function answers(
  path: string,
  email: string,
  ipBase: string,
): Promise<Array<{ status: number; body: unknown }>> {
  const [a, b] = twoInstances();
  const out: Array<{ status: number; body: unknown }> = [];
  for (let i = 0; i < 5; i += 1) {
    const res = await csrfPost(i % 2 === 0 ? a : b, path, `${ipBase}.${String(i)}`, { email });
    out.push({ status: res.status, body: res.body });
  }
  return out;
}

describe('T037 limited answers reveal nothing about accounts', () => {
  it.each(['/api/v1/staff/auth/magic-link', '/api/v1/staff/auth/password/forgot'])(
    '%s answers a known and an unknown email the same, also once limited by email',
    async (path) => {
      const known = await answers(path, KNOWN, '10.20.0');
      const unknown = await answers(path, UNKNOWN, '10.20.1');
      expect(known).toEqual(unknown);
      expect(known[0]).toEqual({ status: 202, body: {} });
      expect(known[4]?.status).toBe(429);
    },
  );
});

describe('T037 limits on the real routes shared by two instances', () => {
  it('rejects the 11th failed login from one IP on the other instance', async () => {
    const [a, b] = twoInstances();
    for (let i = 0; i < 10; i += 1) {
      const res = await csrfPost(i % 2 === 0 ? a : b, '/api/v1/staff/auth/login', '10.30.0.1', {
        email: `attempt-${String(i)}@example.com`,
        password: 'wrong',
      });
      expect(res.status).not.toBe(429);
    }
    const res = await csrfPost(b, '/api/v1/staff/auth/login', '10.30.0.1', {
      email: 'attempt-10@example.com',
      password: 'wrong',
    });
    expect(res.status).toBe(429);
    expect((res.body as { error: { code: string } }).error.code).toBe('rate_limited');
    expect(Number(res.headers['retry-after'])).toBeGreaterThan(55);
    expect(Number(res.headers['retry-after'])).toBeLessThanOrEqual(60);
  });

  it('rejects the 21st magic-link verify from one IP', async () => {
    const [a, b] = twoInstances();
    for (let i = 0; i < 20; i += 1) {
      await csrfPost(i % 2 === 0 ? a : b, '/api/v1/staff/auth/magic-link/verify', '10.31.0.1', {
        token: 'x',
      });
    }
    expect(
      (await csrfPost(a, '/api/v1/staff/auth/magic-link/verify', '10.31.0.1', { token: 'x' }))
        .status,
    ).toBe(429);
  });

  it('rejects the 21st password reset from one IP', async () => {
    const [a, b] = twoInstances();
    for (let i = 0; i < 20; i += 1) {
      await csrfPost(i % 2 === 0 ? a : b, '/api/v1/staff/auth/password/reset', '10.32.0.1', {
        token: 'x',
      });
    }
    expect(
      (await csrfPost(b, '/api/v1/staff/auth/password/reset', '10.32.0.1', { token: 'x' })).status,
    ).toBe(429);
  });

  it('rejects the 6th failed PIN from one device', async () => {
    const [a, b] = twoInstances();
    const pin = (app: App, ip: string): request.Test =>
      csrfPost(app, '/api/v1/staff/auth/pin', ip, { pin: '0000' }).set(
        'Cookie',
        `bp_csrf=${CSRF}; __Secure-bp_dev=unknown-device`,
      );
    for (let i = 0; i < 5; i += 1)
      expect((await pin(i % 2 === 0 ? a : b, `10.33.0.${String(i)}`)).status).not.toBe(429);
    expect((await pin(a, '10.33.1.1')).status).toBe(429);
  });

  it('rejects the 61st refresh from one IP', async () => {
    const [a, b] = twoInstances();
    for (let i = 0; i < 60; i += 1)
      await csrfPost(i % 2 === 0 ? a : b, '/api/v1/staff/auth/refresh', '10.34.0.1', {});
    expect((await csrfPost(b, '/api/v1/staff/auth/refresh', '10.34.0.1', {})).status).toBe(429);
  });
});

describe('T049 staff login failures are limited per email', () => {
  it('limits a known and an unknown email after 5 failures, with the same answers', async () => {
    const [a, b] = twoInstances();
    const run = async (
      email: string,
      base: string,
    ): Promise<Array<{ status: number; body: unknown }>> => {
      const answers: Array<{ status: number; body: unknown }> = [];
      for (let i = 0; i < 6; i += 1) {
        const res = await csrfPost(
          i % 2 === 0 ? a : b,
          '/api/v1/staff/auth/login',
          `${base}.${String(i)}`,
          {
            email,
            password: 'wrong',
          },
        );
        answers.push({ status: res.status, body: res.body });
        if (res.status === 429) {
          expect(Number(res.headers['retry-after'])).toBeGreaterThan(840);
          expect(Number(res.headers['retry-after'])).toBeLessThanOrEqual(900);
        }
      }
      return answers;
    };
    const known = await run(KNOWN, '10.33.0');
    const unknown = await run(UNKNOWN, '10.33.1');
    expect(known).toEqual(unknown);
    expect(known[4]?.status).toBe(401);
    expect(known[5]).toEqual({
      status: 429,
      body: { error: { code: 'rate_limited', message: 'Too many requests. Try again later.' } },
    });
  });
});

describe('T049 pairing failures add up across addresses', () => {
  it('limits pairing guesses across addresses after 100 failed codes', async () => {
    const [a, b] = twoInstances();
    for (let i = 0; i < 100; i += 1) {
      const res = await csrfPost(
        i % 2 === 0 ? a : b,
        '/api/v1/devices/pair',
        `10.34.0.${String(i)}`,
        {
          code: '000000',
        },
      );
      expect(res.status).toBe(410);
    }
    const res = await csrfPost(b, '/api/v1/devices/pair', '10.34.1.1', { code: '000000' });
    expect(res.status).toBe(429);
    expect(res.body).toEqual({
      error: { code: 'rate_limited', message: 'Too many requests. Try again later.' },
    });
  });
});

describe('T049 audit fixes for the pairing ceiling', () => {
  it('does not let one address past its own limit use up the ceiling', async () => {
    const [a, b] = twoInstances();
    for (let i = 0; i < 60; i += 1) {
      await csrfPost(i % 2 === 0 ? a : b, '/api/v1/devices/pair', '10.34.4.1', { code: '000000' });
    }
    for (let i = 0; i < 95; i += 1) {
      const res = await csrfPost(a, '/api/v1/devices/pair', `10.34.5.${String(i)}`, {
        code: '000000',
      });
      expect(res.status).toBe(410);
    }
    const res = await csrfPost(b, '/api/v1/devices/pair', '10.34.6.1', { code: '000000' });
    expect(res.status).toBe(429);
  });

  it('does not count malformed pairing bodies toward the ceiling', async () => {
    const [a, b] = twoInstances();
    for (let i = 0; i < 100; i += 1) {
      const res = await csrfPost(
        i % 2 === 0 ? a : b,
        '/api/v1/devices/pair',
        `10.34.7.${String(i)}`,
        {},
      );
      expect(res.status).toBe(400);
    }
    const res = await csrfPost(b, '/api/v1/devices/pair', '10.34.8.1', { code: '000000' });
    expect(res.status).toBe(410);
  });
});
