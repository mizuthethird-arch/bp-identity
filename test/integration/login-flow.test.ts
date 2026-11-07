import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import request from 'supertest';
import { Writable } from 'node:stream';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { runMigrations } from '../../src/db/migrate.js';
import { verifySessionToken } from '../../src/auth/session-token.js';
import { seedLoginFixtures, clearLoginFixtures } from '../helpers/login-fixtures.js';

// End-to-end login flow against a real MySQL: no mocks for the repositories,
// the session service, the audit logger or the request context.

const env = parseEnv(process.env);
const silent = new Writable({
  write: (_c, _e, cb) => {
    cb();
  },
});
const logger = createLogger('silent', silent);
const PASSWORD = 'Str0ng!Pass#1';
const LOGIN_PATH = '/api/v1/staff/auth/login';

let pool: DbPool;

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
});

afterAll(async () => {
  await clearLoginFixtures(pool);
  await pool.end();
});

const makeApp = (): ReturnType<typeof createApp> =>
  createApp({ env: { ...env, CORS_ORIGINS: [] }, logger, pool });

function sidFrom(setCookie: unknown): string | undefined {
  const cookies = Array.isArray(setCookie) ? setCookie : [setCookie];
  const sid = cookies.find((c): c is string => typeof c === 'string' && c.startsWith('sid='));
  return sid?.slice('sid='.length).split(';')[0];
}

describe('login flow (integration)', () => {
  it('logs in, persists a session row with ip hash and user agent, and the JWT matches it', async () => {
    const res = await request(makeApp())
      .post(LOGIN_PATH)
      .set('User-Agent', 'IntegrationTest/1.0')
      .send({ email: 'encargado@example.com', password: PASSWORD });

    expect(res.status).toBe(200);
    const claims = await verifySessionToken(
      sidFrom(res.headers['set-cookie']) ?? '',
      env.JWT_SECRET,
    );
    expect(claims).not.toBeNull();

    const [rows] = await pool.query(
      `SELECT user_id, staff_id, surface, auth_method, ip_hash, user_agent, revoked_at
         FROM identity_sessions WHERE id = ?`,
      [claims?.sid],
    );
    const row = (rows as Array<Record<string, unknown>>)[0];
    expect(row).toBeDefined();
    expect(row?.['user_id']).toBe(claims?.sub);
    expect(row?.['surface']).toBe('panel');
    expect(row?.['auth_method']).toBe('password');
    expect(row?.['user_agent']).toBe('IntegrationTest/1.0');
    expect(row?.['revoked_at']).toBeNull();
    expect(Buffer.isBuffer(row?.['ip_hash'])).toBe(true);
    expect((row?.['ip_hash'] as Buffer).length).toBe(32);
  });

  it('stores no raw IP address anywhere in the session row', async () => {
    const res = await request(makeApp())
      .post(LOGIN_PATH)
      .send({ email: 'encargado@example.com', password: PASSWORD });
    const claims = await verifySessionToken(
      sidFrom(res.headers['set-cookie']) ?? '',
      env.JWT_SECRET,
    );

    const [rows] = await pool.query('SELECT ip_hash FROM identity_sessions WHERE id = ?', [
      claims?.sid,
    ]);
    const hash = (rows as Array<{ ip_hash: Buffer }>)[0]?.ip_hash.toString('hex') ?? '';
    expect(hash).not.toContain('127.0.0.1');
    expect(hash).toHaveLength(64);
  });

  it('returns 403 and writes no session when the user has no active staff membership', async () => {
    const res = await request(makeApp())
      .post(LOGIN_PATH)
      .send({ email: 'customer@example.com', password: PASSWORD });

    expect(res.status).toBe(403);
    expect(res.headers['set-cookie']).toBeUndefined();
    const [rows] = await pool.query(
      `SELECT COUNT(*) AS n FROM identity_sessions
        WHERE user_id = (SELECT id FROM identity_users WHERE email = 'customer@example.com')`,
    );
    expect((rows as Array<{ n: number }>)[0]?.n).toBe(0);
  });

  it('returns 401 without a session for a locked account with the right password', async () => {
    const res = await request(makeApp())
      .post(LOGIN_PATH)
      .send({ email: 'locked@example.com', password: PASSWORD });

    expect(res.status).toBe(401);
    expect(res.headers['set-cookie']).toBeUndefined();
  });

  it('accepts an email with surrounding whitespace and mixed case', async () => {
    const res = await request(makeApp())
      .post(LOGIN_PATH)
      .send({ email: '  Encargado@Example.COM ', password: PASSWORD });

    expect(res.status).toBe(200);
    const body = res.body as { user: { email: string } };
    expect(body.user.email).toBe('encargado@example.com');
  });

  it('returns the same 401 body for a wrong password and an unknown email', async () => {
    const wrong = await request(makeApp())
      .post(LOGIN_PATH)
      .send({ email: 'encargado@example.com', password: 'WrongPass!99' });
    const unknown = await request(makeApp())
      .post(LOGIN_PATH)
      .send({ email: 'nobody-here@example.com', password: PASSWORD });

    expect(wrong.status).toBe(401);
    expect(unknown.status).toBe(401);
    expect(wrong.body).toEqual(unknown.body);
  });

  it('updates last_login_at and last_access_at on success', async () => {
    await request(makeApp())
      .post(LOGIN_PATH)
      .send({ email: 'encargado@example.com', password: PASSWORD });

    const [rows] = await pool.query(
      `SELECT u.last_login_at AS login_at, sm.last_access_at AS access_at, sm.last_access_surface AS surface
         FROM identity_users u
         JOIN identity_staff_members sm ON sm.user_id = u.id
        WHERE u.email = 'encargado@example.com'`,
    );
    const row = (rows as Array<Record<string, unknown>>)[0];
    expect(row?.['login_at']).toBeInstanceOf(Date);
    expect(row?.['access_at']).toBeInstanceOf(Date);
    expect(row?.['surface']).toBe('panel');
  });
});
