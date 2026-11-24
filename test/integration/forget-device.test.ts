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

// "Forget this device" against a real MySQL: the device is revoked, its sessions
// end, and the cookie is cleared. No mocks.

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
const CSRF = 'csrf-test-value';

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

function errorCode(body: unknown): string | undefined {
  return (body as { error?: { code?: string } }).error?.code;
}

function sha256(value: string): Buffer {
  return createHash('sha256').update(value, 'utf8').digest();
}

async function rememberDevice(): Promise<string> {
  const res = await request(makeApp())
    .post(LOGIN)
    .use(loginCsrf())
    .send({ email: EMAIL, password: PASSWORD, remember_device: true });
  const token = cookieValue(setCookies(res), DEVICE_COOKIE);
  if (token === undefined) throw new Error('login did not set the device cookie');
  return token;
}

async function deviceIdOf(token: string): Promise<string> {
  const [rows] = await pool.query<RowDataPacket[]>(
    'SELECT device_id FROM identity_device_tokens WHERE token_hash = ? OR prev_token_hash = ?',
    [sha256(token), sha256(token)],
  );
  return String(rows[0]?.device_id);
}

async function activeSessionsOn(deviceId: string): Promise<number> {
  const [rows] = await pool.query<RowDataPacket[]>(
    'SELECT COUNT(*) AS n FROM identity_sessions WHERE device_id = ? AND revoked_at IS NULL',
    [deviceId],
  );
  return Number(rows[0]?.n ?? 0);
}

function forget(deviceToken: string | null, withCsrf = true): request.Test {
  const req = request(makeApp()).delete(DEVICE).set('Origin', ORIGIN);
  const cookies: string[] = [];
  if (deviceToken !== null) cookies.push(`${DEVICE_COOKIE}=${deviceToken}`);
  if (withCsrf) {
    cookies.push(`bp_csrf=${CSRF}`);
    req.set('X-CSRF-Token', CSRF);
  }
  if (cookies.length > 0) req.set('Cookie', cookies.join('; '));
  return req;
}

function device(token: string): request.Test {
  return request(makeApp()).get(DEVICE).set('Cookie', `${DEVICE_COOKIE}=${token}`);
}

describe('DELETE /api/v1/staff/auth/device', () => {
  it('revokes the device and clears the device cookie', async () => {
    const token = await rememberDevice();
    const res = await forget(token);

    expect(res.status).toBe(204);
    expect(res.headers['cache-control']).toBe('no-store');
    expect(
      setCookies(res).some((l) => l.startsWith(`${DEVICE_COOKIE}=`) && l.includes('Max-Age=0')),
    ).toBe(true);

    const after = await device(token);
    expect(after.status).toBe(401);
    expect(errorCode(after.body)).toBe('device_revoked');
  });

  it('ends every session that was opened on the forgotten device', async () => {
    const token = await rememberDevice();
    const deviceId = await deviceIdOf(token);
    expect(await activeSessionsOn(deviceId)).toBeGreaterThan(0);

    expect((await forget(token)).status).toBe(204);

    expect(await activeSessionsOn(deviceId)).toBe(0);
  });

  it('leaves other remembered devices working', async () => {
    const forgotten = await rememberDevice();
    const kept = await rememberDevice();

    expect((await forget(forgotten)).status).toBe(204);

    expect((await device(kept)).status).toBe(200);
  });

  it('is idempotent: a second forget still returns 204', async () => {
    const token = await rememberDevice();
    expect((await forget(token)).status).toBe(204);
    expect((await forget(token)).status).toBe(204);
  });

  it('returns 204 without a device cookie and changes nothing', async () => {
    const res = await forget(null);
    expect(res.status).toBe(204);
  });

  it('returns 204 and clears the cookie for an unknown token', async () => {
    const res = await forget('not-a-real-token');
    expect(res.status).toBe(204);
    expect(
      setCookies(res).some((l) => l.startsWith(`${DEVICE_COOKIE}=`) && l.includes('Max-Age=0')),
    ).toBe(true);
  });

  it('returns 403 csrf when the X-CSRF-Token header is missing', async () => {
    const token = await rememberDevice();
    const res = await forget(token, false);
    expect(res.status).toBe(403);
    expect(errorCode(res.body)).toBe('csrf');
    expect((await device(token)).status).toBe(200);
  });
});
