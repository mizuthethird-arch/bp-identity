import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import request from 'supertest';
import { createHash } from 'node:crypto';
import { Writable } from 'node:stream';
import type { RowDataPacket } from 'mysql2';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { runMigrations } from '../../src/db/migrate.js';
import { seedLoginFixtures, clearLoginFixtures, VENUE_ID } from '../helpers/login-fixtures.js';
import { loginCsrf } from '../helpers/login-csrf.js';

// A session opened by remember-device login has a fixed lifetime. Refresh must not
// slide it past that cap. Ordinary sessions still slide. Real MySQL, no mocks.

const env = parseEnv(process.env);
const silent = new Writable({
  write: (_c, _e, cb) => {
    cb();
  },
});
const logger = createLogger('silent', silent);
const PASSWORD = 'Str0ng!Pass#1';
const EMAIL = 'encargado@example.com';
const ORIGIN = 'http://127.0.0.1:5283';
const LOGIN = '/api/v1/staff/auth/login';
const REFRESH = '/api/v1/staff/auth/refresh';
const ME = '/api/v1/staff/auth/me';
const CAP_MS = env.STAFF_REMEMBERED_REFRESH_TTL_SECONDS * 1000;

let pool: DbPool;

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
});

afterAll(async () => {
  await pool.query(
    `DELETE FROM identity_device_tokens WHERE device_id IN
    (SELECT id FROM identity_devices WHERE venue_id = ?)`,
    [VENUE_ID],
  );
  await pool.query(`DELETE FROM identity_devices WHERE venue_id = ?`, [VENUE_ID]);
  await clearLoginFixtures(pool);
  await pool.end();
});

const makeApp = (): ReturnType<typeof createApp> =>
  createApp({ env: { ...env, CORS_ORIGINS: [ORIGIN] }, logger, pool });

function setCookies(res: { headers: Record<string, unknown> }): string[] {
  const raw = res.headers['set-cookie'];
  if (raw === undefined) return [];
  if (Array.isArray(raw)) return raw.filter((v): v is string => typeof v === 'string');
  return typeof raw === 'string' ? [raw] : [];
}

function cookieValue(lines: string[], name: string): string | undefined {
  const line = lines.find((l) => l.startsWith(`${name}=`));
  if (!line) return undefined;
  return line.slice(name.length + 1).split(';')[0];
}

function sha256(value: string): Buffer {
  return createHash('sha256').update(value, 'utf8').digest();
}

interface Cookies {
  access: string;
  refresh: string;
  csrf: string;
}

async function login(remember: boolean): Promise<Cookies> {
  const res = await request(makeApp())
    .post(LOGIN)
    .use(loginCsrf())
    .set('Origin', ORIGIN)
    .send({ email: EMAIL, password: PASSWORD, remember_device: remember });
  const lines = setCookies(res);
  return {
    access: cookieValue(lines, 'bp_s_at') ?? '',
    refresh: cookieValue(lines, 'bp_s_rt') ?? '',
    csrf: cookieValue(lines, 'bp_csrf') ?? '',
  };
}

async function sessionFor(refreshToken: string): Promise<{
  id: string;
  expiresAt: Date;
  deviceId: string | null;
}> {
  const [rows] = await pool.query<RowDataPacket[]>(
    `SELECT s.id, s.expires_at, s.device_id
       FROM identity_refresh_tokens rt
       JOIN identity_sessions s ON s.id = rt.session_id
      WHERE rt.token_hash = ?`,
    [sha256(refreshToken)],
  );
  const row = rows[0];
  if (!row) throw new Error('no session for that refresh token');
  return {
    id: String(row.id),
    expiresAt: row.expires_at as Date,
    deviceId: row.device_id === null ? null : String(row.device_id),
  };
}

function refreshWith(cookies: Cookies): request.Test {
  return request(makeApp())
    .post(REFRESH)
    .set('Origin', ORIGIN)
    .set('X-CSRF-Token', cookies.csrf)
    .set('Cookie', `bp_s_rt=${cookies.refresh}; bp_csrf=${cookies.csrf}`);
}

function meWith(accessToken: string): request.Test {
  return request(makeApp()).get(ME).set('Cookie', `bp_s_at=${accessToken}`);
}

describe('remembered sessions have a fixed lifetime', () => {
  it('a remembered login caps the session at the remembered lifetime', async () => {
    const cookies = await login(true);
    const session = await sessionFor(cookies.refresh);

    expect(session.deviceId).not.toBeNull();
    const expected = Date.now() + CAP_MS;
    expect(Math.abs(session.expiresAt.getTime() - expected)).toBeLessThan(60 * 1000);
  });

  it('refreshing a remembered session does not extend its expiry', async () => {
    const cookies = await login(true);
    const before = await sessionFor(cookies.refresh);

    const res = await refreshWith(cookies);
    expect(res.status).toBe(204);
    const rotated = cookieValue(setCookies(res), 'bp_s_rt') ?? '';
    const after = await sessionFor(rotated);

    expect(after.id).toBe(before.id);
    expect(after.expiresAt.getTime()).toBe(before.expiresAt.getTime());
  });

  it('a remembered session past its cap is refused by refresh and by /me', async () => {
    const cookies = await login(true);
    const session = await sessionFor(cookies.refresh);
    await pool.query('UPDATE identity_sessions SET expires_at = ? WHERE id = ?', [
      new Date(Date.now() - 1000),
      session.id,
    ]);

    const refreshed = await refreshWith(cookies);
    expect(refreshed.status).toBe(401);
    expect((refreshed.body as { error: { code: string } }).error.code).toBe('session_expired');

    expect((await meWith(cookies.access)).status).toBe(401);
  });

  it('an ordinary login still slides its expiry when it refreshes', async () => {
    const cookies = await login(false);
    const before = await sessionFor(cookies.refresh);
    expect(before.deviceId).toBeNull();

    const res = await refreshWith(cookies);
    expect(res.status).toBe(204);
    const rotated = cookieValue(setCookies(res), 'bp_s_rt') ?? '';
    const after = await sessionFor(rotated);

    expect(after.expiresAt.getTime()).toBeGreaterThan(before.expiresAt.getTime());
  });
});
