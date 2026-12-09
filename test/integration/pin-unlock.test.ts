import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { createHash } from 'node:crypto';
import { Writable } from 'node:stream';
import type { RowDataPacket } from 'mysql2';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { runMigrations } from '../helpers/migrate.js';
import { createPinService } from '../../src/auth/pin.service.js';
import { seedLoginFixtures, clearLoginFixtures, VENUE_ID } from '../helpers/login-fixtures.js';
import { loginCsrf } from '../helpers/login-csrf.js';

// PIN unlock of a remembered device against a real MySQL.

const env = parseEnv(process.env);
const silent = new Writable({
  write: (_c, _e, cb) => {
    cb();
  },
});
const logger = createLogger('silent', silent);
const PASSWORD = 'Str0ng!Pass#1';
const EMAIL = 'encargado@example.com';
const PIN = '4321';
const ORIGIN = 'http://127.0.0.1:5283';
const LOGIN = '/api/v1/staff/auth/login';
const DEVICE = '/api/v1/staff/auth/device';
const UNLOCK = '/api/v1/staff/auth/pin';
const DEVICE_COOKIE = '__Secure-bp_dev';
const CSRF = 'csrf-test-value';

let pool: DbPool;
let staffId: string;

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
  const [rows] = await pool.query<RowDataPacket[]>(
    `SELECT sm.id FROM staff_members sm
       JOIN users u ON u.id = sm.user_id
      WHERE u.email = ? AND sm.is_active = 1`,
    [EMAIL],
  );
  staffId = String(rows[0]?.id);
  await createPinService({ pool }).setPin(staffId, PIN);
});

beforeEach(async () => {
  // Staff-level PIN counters carry over between tests unless cleared.
  await pool.query(
    'UPDATE staff_pins SET failed_count = 0, locked_until = NULL WHERE staff_id = ?',
    [staffId],
  );
});

afterAll(async () => {
  await pool.query(`DELETE FROM devices WHERE venue_id = ?`, [VENUE_ID]);
  await pool.query('DELETE FROM staff_pins WHERE staff_id = ?', [staffId]);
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

function unlock(deviceToken: string | null, pin: unknown, withCsrf = true): request.Test {
  const req = request(makeApp()).post(UNLOCK).set('Origin', ORIGIN).send({ pin });
  const cookies: string[] = [];
  if (deviceToken !== null) cookies.push(`${DEVICE_COOKIE}=${deviceToken}`);
  if (withCsrf) {
    cookies.push(`bp_csrf=${CSRF}`);
    req.set('X-CSRF-Token', CSRF);
  }
  if (cookies.length > 0) req.set('Cookie', cookies.join('; '));
  return req;
}

function accessClaims(token: string): Record<string, unknown> {
  const payload = Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8');
  return JSON.parse(payload) as Record<string, unknown>;
}

function device(token: string): request.Test {
  return request(makeApp()).get(DEVICE).set('Cookie', `${DEVICE_COOKIE}=${token}`);
}

async function setDeviceRow(token: string, columns: string, values: unknown[]): Promise<void> {
  const [rows] = await pool.query<RowDataPacket[]>(
    'SELECT id AS device_id FROM devices WHERE token_hash = ? OR prev_token_hash = ?',
    [sha256(token), sha256(token)],
  );
  const deviceId = String(rows[0]?.device_id);
  await pool.query(`UPDATE devices SET ${columns} WHERE id = ?`, [...values, deviceId]);
}

describe('POST /api/v1/staff/auth/pin', () => {
  it('unlocks with the correct PIN, rotates the device token and sets session cookies', async () => {
    const token = await rememberDevice();
    const res = await unlock(token, PIN);

    expect(res.status).toBe(200);
    expect(res.headers['cache-control']).toBe('no-store');
    const lines = setCookies(res);
    expect(cookieValue(lines, 'bp_s_at')).toBeTruthy();
    expect(cookieValue(lines, 'bp_s_rt')).toBeTruthy();
    const rotated = cookieValue(lines, DEVICE_COOKIE);
    expect(rotated).toBeTruthy();
    expect(rotated).not.toBe(token);
    expect(JSON.stringify(res.body)).not.toContain(rotated ?? '');
    expect(res.body).toMatchObject({ staff: { id: staffId } });

    const [sessions] = await pool.query<RowDataPacket[]>(
      `SELECT auth_method FROM sessions
        WHERE staff_id = ? ORDER BY created_at DESC LIMIT 1`,
      [staffId],
    );
    expect(sessions[0]?.auth_method).toBe('pin');
  });

  it('signs the device name in the access token, so ordering keeps it on each change', async () => {
    const token = await rememberDevice();
    await setDeviceRow(token, 'name = ?', ['Barra 1']);
    const res = await unlock(token, PIN);
    const access = cookieValue(setCookies(res), 'bp_s_at') ?? '';
    const claims = accessClaims(access);
    expect(typeof claims['dev']).toBe('string');
    expect(claims['device_name']).toBe('Barra 1');
  });

  it('signs no device name for a device that has none', async () => {
    const token = await rememberDevice();
    const res = await unlock(token, PIN);
    const access = cookieValue(setCookies(res), 'bp_s_at') ?? '';
    const claims = accessClaims(access);
    expect(claims).not.toHaveProperty('device_name');
  });

  it('keeps the previous token valid for the grace window, then rejects it', async () => {
    const token = await rememberDevice();
    const res = await unlock(token, PIN);
    expect(res.status).toBe(200);

    expect((await device(token)).status).toBe(200);

    await setDeviceRow(token, 'prev_valid_until = ?', [new Date(Date.now() - 1000)]);
    const after = await device(token);
    expect(after.status).toBe(401);
    expect(errorCode(after.body)).toBe('device_revoked');
  });

  it('returns 401 wrong_pin with attempts_left inside the error object', async () => {
    const token = await rememberDevice();
    const res = await unlock(token, '9999');
    expect(res.status).toBe(401);
    expect(errorCode(res.body)).toBe('wrong_pin');
    expect((res.body as { error: { attempts_left: number } }).error.attempts_left).toBe(4);
  });

  it('locks the device after 5 wrong PINs and rejects a correct PIN while locked', async () => {
    const token = await rememberDevice();
    for (let i = 0; i < 4; i += 1) {
      expect((await unlock(token, '9999')).status).toBe(401);
    }
    const fifth = await unlock(token, '9999');
    expect(fifth.status).toBe(423);
    expect(errorCode(fifth.body)).toBe('locked');
    expect((fifth.body as { error: { locked_until: string } }).error.locked_until).toEqual(
      expect.any(String),
    );

    const correct = await unlock(token, PIN);
    expect(correct.status).toBe(423);
    expect(errorCode(correct.body)).toBe('locked');
  });

  it('issues a csrf cookie from GET device so a fresh PIN screen can unlock', async () => {
    const token = await rememberDevice();
    const read = await device(token);
    expect(read.status).toBe(200);
    const csrfToken = cookieValue(setCookies(read), 'bp_csrf') ?? '';
    expect(csrfToken).not.toBe('');

    const res = await request(makeApp())
      .post(UNLOCK)
      .set('Origin', ORIGIN)
      .set('X-CSRF-Token', csrfToken)
      .set('Cookie', `${DEVICE_COOKIE}=${token}; bp_csrf=${csrfToken}`)
      .send({ pin: PIN });
    expect(res.status).toBe(200);
  });

  it('refuses a correct PIN on another device while the person is locked across devices', async () => {
    const first = await rememberDevice();
    const second = await rememberDevice();
    for (let i = 0; i < 4; i += 1) {
      expect((await unlock(first, '9999')).status).toBe(401);
    }
    // The fifth wrong PIN in total locks the person, so this one is already refused.
    expect((await unlock(second, '9999')).status).toBe(423);

    const correct = await unlock(second, PIN);
    expect(correct.status).toBe(423);
    expect(errorCode(correct.body)).toBe('locked');
  });

  it('a successful password login clears the device PIN lock', async () => {
    const token = await rememberDevice();
    for (let i = 0; i < 4; i += 1) {
      expect((await unlock(token, '9999')).status).toBe(401);
    }
    expect((await unlock(token, '9999')).status).toBe(423);

    const login = await request(makeApp())
      .post(LOGIN)
      .use(loginCsrf(`${DEVICE_COOKIE}=${token}`))
      .send({ email: EMAIL, password: PASSWORD, remember_device: true });
    expect(login.status).toBe(200);
    const newToken = cookieValue(setCookies(login), DEVICE_COOKIE) ?? '';
    expect(newToken).not.toBe('');

    const correct = await unlock(newToken, PIN);
    expect(correct.status).toBe(200);
  });

  it('returns 404 device_not_remembered without the device cookie', async () => {
    const res = await unlock(null, PIN);
    expect(res.status).toBe(404);
    expect(errorCode(res.body)).toBe('device_not_remembered');
  });

  it('returns 401 device_revoked and clears the cookie for an unknown token', async () => {
    const res = await unlock('not-a-real-token', PIN);
    expect(res.status).toBe(401);
    expect(errorCode(res.body)).toBe('device_revoked');
    expect(
      setCookies(res).some((l) => l.startsWith(`${DEVICE_COOKIE}=`) && l.includes('Max-Age=0')),
    ).toBe(true);
  });

  it('returns 403 csrf when the X-CSRF-Token header is missing', async () => {
    const token = await rememberDevice();
    const res = await unlock(token, PIN, false);
    expect(res.status).toBe(403);
    expect(errorCode(res.body)).toBe('csrf');
  });

  it('returns 404 pin_not_set when the remembered person has no PIN', async () => {
    const token = await rememberDevice();
    await pool.query('DELETE FROM staff_pins WHERE staff_id = ?', [staffId]);
    try {
      const res = await unlock(token, PIN);
      expect(res.status).toBe(404);
      expect(errorCode(res.body)).toBe('pin_not_set');
    } finally {
      await createPinService({ pool }).setPin(staffId, PIN);
    }
  });

  it('returns 400 for a PIN that is not 4 to 8 digits', async () => {
    const token = await rememberDevice();
    const res = await unlock(token, 'abc');
    expect(res.status).toBe(400);
    expect(errorCode(res.body)).toBe('validation_error');
  });
});
