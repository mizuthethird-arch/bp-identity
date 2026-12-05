import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import request from 'supertest';
import { decodeJwt } from 'jose';
import { createHash } from 'node:crypto';
import { Writable } from 'node:stream';
import type { RowDataPacket } from 'mysql2';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { runMigrations } from '../helpers/migrate.js';
import { seedLoginFixtures, clearLoginFixtures, VENUE_ID } from '../helpers/login-fixtures.js';
import { loginCsrf } from '../helpers/login-csrf.js';

// Remembered-device flow against a real MySQL: login with remember_device, then
// GET /api/v1/staff/auth/device. No mocks for repositories, services or cookies.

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
const DEVICE = '/api/v1/staff/auth/device';
const DEVICE_COOKIE = '__Secure-bp_dev';

let pool: DbPool;

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
});

afterAll(async () => {
  await pool.query(`DELETE FROM devices WHERE venue_id = ?`, [VENUE_ID]);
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

function deviceLine(lines: string[]): string | undefined {
  return lines.find((l) => l.startsWith(`${DEVICE_COOKIE}=`));
}

function errorCode(body: unknown): string | undefined {
  return (body as { error?: { code?: string } }).error?.code;
}

async function loginRemembered(
  existingDevice?: string,
): Promise<{ res: request.Response; token: string; lines: string[] }> {
  const deviceCookies = existingDevice === undefined ? [] : [`${DEVICE_COOKIE}=${existingDevice}`];
  const res = await request(makeApp())
    .post(LOGIN)
    .use(loginCsrf(...deviceCookies))
    .send({ email: EMAIL, password: PASSWORD, remember_device: true });
  const lines = setCookies(res);
  return { res, token: cookieValue(lines, DEVICE_COOKIE) ?? '', lines };
}

function sha256(value: string): Buffer {
  return createHash('sha256').update(value, 'utf8').digest();
}

interface DeviceTokenRow extends RowDataPacket {
  device_id: string;
  token_hash: Buffer;
  remembered_staff_id: string | null;
  expires_at: Date;
  remember_expires_at: Date;
}

async function deviceRowFor(token: string): Promise<DeviceTokenRow | undefined> {
  const [rows] = await pool.query<DeviceTokenRow[]>(
    `SELECT id AS device_id, token_hash, remembered_staff_id, expires_at, remember_expires_at
       FROM devices WHERE token_hash = ?`,
    [sha256(token)],
  );
  return rows[0];
}

describe('login with remember_device', () => {
  it('sets the device cookie with the required attributes only', async () => {
    const { lines } = await loginRemembered();
    const line = deviceLine(lines);
    expect(line).toBeDefined();
    const attributes = (line ?? '').split(';').map((a) => a.trim());
    expect(attributes).toEqual(
      expect.arrayContaining([
        'HttpOnly',
        'Secure',
        'SameSite=Strict',
        'Path=/api/v1',
        'Max-Age=2592000',
      ]),
    );
    expect(attributes.some((a) => a.startsWith('Domain='))).toBe(false);
  });

  it('sets no device cookie when remember_device is false', async () => {
    const res = await request(makeApp())
      .post(LOGIN)
      .use(loginCsrf())
      .send({ email: EMAIL, password: PASSWORD, remember_device: false });
    expect(res.status).toBe(200);
    expect(deviceLine(setCookies(res))).toBeUndefined();
  });

  it('never puts the raw device token in the response body', async () => {
    const { res, token } = await loginRemembered();
    expect(token.length).toBeGreaterThan(20);
    expect(JSON.stringify(res.body)).not.toContain(token);
  });

  it('stores only the SHA-256 hash of the device token', async () => {
    const { token } = await loginRemembered();
    const row = await deviceRowFor(token);
    expect(row).toBeDefined();
    expect(row?.token_hash.equals(sha256(token))).toBe(true);
    const [rows] = await pool.query<RowDataPacket[]>('SELECT * FROM devices');
    expect(JSON.stringify(rows)).not.toContain(token);
  });

  it('reuses the same device row when the cookie for that venue is sent again', async () => {
    const first = await loginRemembered();
    const before = await deviceRowFor(first.token);
    const second = await loginRemembered(first.token);
    expect(second.token).not.toBe(first.token);
    const after = await deviceRowFor(second.token);
    expect(after?.device_id).toBe(before?.device_id);
    expect(await deviceRowFor(first.token)).toBeUndefined();
  });
});

describe('GET /api/v1/staff/auth/device', () => {
  it('returns the masked staff identity without ids or tokens and sends no-store', async () => {
    const { token } = await loginRemembered();
    const res = await request(makeApp()).get(DEVICE).set('Cookie', `${DEVICE_COOKIE}=${token}`);
    expect(res.status).toBe(200);
    expect(res.headers['cache-control']).toBe('no-store');
    expect(res.body).toEqual({
      device: { name: null, kind: 'panel_browser' },
      staff: { display_name: 'Encargado Test', initials: 'E', email_masked: 'e***@example.com' },
      locked_until: null,
    });
    expect(JSON.stringify(res.body)).not.toContain(token);
  });

  it('returns 404 device_not_remembered without a cookie', async () => {
    const res = await request(makeApp()).get(DEVICE);
    expect(res.status).toBe(404);
    expect(errorCode(res.body)).toBe('device_not_remembered');
  });

  it('returns 401 device_revoked and clears the cookie for an unknown token', async () => {
    const res = await request(makeApp())
      .get(DEVICE)
      .set('Cookie', `${DEVICE_COOKIE}=not-a-real-token`);
    expect(res.status).toBe(401);
    expect(errorCode(res.body)).toBe('device_revoked');
    expect(deviceLine(setCookies(res))).toMatch(/Max-Age=0/);
  });

  it('returns 401 device_revoked once the device is revoked', async () => {
    const { token } = await loginRemembered();
    const row = await deviceRowFor(token);
    await pool.query('UPDATE devices SET revoked_at = NOW(3) WHERE id = ?', [row?.device_id]);
    try {
      const res = await request(makeApp()).get(DEVICE).set('Cookie', `${DEVICE_COOKIE}=${token}`);
      expect(res.status).toBe(401);
      expect(errorCode(res.body)).toBe('device_revoked');
    } finally {
      await pool.query('UPDATE devices SET revoked_at = NULL WHERE id = ?', [row?.device_id]);
    }
  });

  it('returns 401 when the idle expiry has passed', async () => {
    const { token } = await loginRemembered();
    const row = await deviceRowFor(token);
    await pool.query('UPDATE devices SET expires_at = NOW(3) - INTERVAL 1 DAY WHERE id = ?', [
      row?.device_id,
    ]);
    const res = await request(makeApp()).get(DEVICE).set('Cookie', `${DEVICE_COOKIE}=${token}`);
    expect(res.status).toBe(401);
    expect(errorCode(res.body)).toBe('device_revoked');
  });

  it('returns 404 device_not_remembered once the remembered person is cleared', async () => {
    const { token } = await loginRemembered();
    const row = await deviceRowFor(token);
    await pool.query('UPDATE devices SET remembered_staff_id = NULL WHERE id = ?', [
      row?.device_id,
    ]);
    const res = await request(makeApp()).get(DEVICE).set('Cookie', `${DEVICE_COOKIE}=${token}`);
    expect(res.status).toBe(404);
    expect(errorCode(res.body)).toBe('device_not_remembered');
  });

  it('reports locked_until while the device PIN lockout is active', async () => {
    const { token } = await loginRemembered();
    const row = await deviceRowFor(token);
    const lockedUntil = new Date(Date.now() + 15 * 60 * 1000);
    await pool.query('UPDATE devices SET pin_locked_until = ? WHERE id = ?', [
      lockedUntil,
      row?.device_id,
    ]);
    const res = await request(makeApp()).get(DEVICE).set('Cookie', `${DEVICE_COOKIE}=${token}`);
    expect(res.status).toBe(200);
    expect((res.body as { locked_until: string | null }).locked_until).toBe(
      lockedUntil.toISOString(),
    );
  });

  it('returns 500 when the database is unreachable', async () => {
    const { token } = await loginRemembered();
    const broken = createPool({ ...env, DB_HOST: '127.0.0.1', DB_PORT: 1, DB_CONNECTION_LIMIT: 1 });
    try {
      const app = createApp({ env: { ...env, CORS_ORIGINS: [ORIGIN] }, logger, pool: broken });
      const res = await request(app).get(DEVICE).set('Cookie', `${DEVICE_COOKIE}=${token}`);
      expect(res.status).toBe(500);
    } finally {
      await broken.end();
    }
  });

  it('returns 401 when the hard 90-day limit has passed, even if recently used', async () => {
    const { token } = await loginRemembered();
    const row = await deviceRowFor(token);
    await pool.query(
      `UPDATE devices
          SET remember_expires_at = NOW(3) - INTERVAL 1 DAY, expires_at = NOW(3) + INTERVAL 30 DAY
        WHERE id = ?`,
      [row?.device_id],
    );
    const res = await request(makeApp()).get(DEVICE).set('Cookie', `${DEVICE_COOKIE}=${token}`);
    expect(res.status).toBe(401);
    expect(errorCode(res.body)).toBe('device_revoked');
  });
});

describe('the access token of a remembered sign-in', () => {
  it('names the device, so revoking it can close what the token opened', async () => {
    const { lines, res } = await loginRemembered();
    expect(res.status).toBe(200);
    const access = cookieValue(lines, 'bp_s_at') ?? '';
    const [rows] = await pool.query<RowDataPacket[]>(
      'SELECT device_id FROM sessions WHERE id = ?',
      [decodeJwt(access)['sid']],
    );
    expect(decodeJwt(access)['dev']).toBe(rows[0]?.['device_id']);
    expect(typeof decodeJwt(access)['dev']).toBe('string');
  });

  it('names no device when the sign-in is not remembered', async () => {
    const res = await request(makeApp())
      .post(LOGIN)
      .use(loginCsrf())
      .send({ email: EMAIL, password: PASSWORD });
    expect(decodeJwt(cookieValue(setCookies(res), 'bp_s_at') ?? '')['dev']).toBeUndefined();
  });
});
