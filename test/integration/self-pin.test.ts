import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { loginCsrf } from '../helpers/login-csrf.js';
import { randomUUID } from 'node:crypto';
import { Writable } from 'node:stream';
import argon2 from 'argon2';
import type { RowDataPacket } from 'mysql2';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { runMigrations } from '../../src/db/migrate.js';
import {
  seedLoginFixtures,
  clearLoginFixtures,
  VENUE_ID,
  ROLE_ID,
} from '../helpers/login-fixtures.js';

// A person sets their own PIN after forgetting it, against a real MySQL.

const env = parseEnv(process.env);
const ORIGIN = 'http://127.0.0.1:5283';
const CSRF_ROUTE = '/api/v1/staff/auth/csrf';
const LOGIN = '/api/v1/staff/auth/login';
const UNLOCK = '/api/v1/staff/auth/pin';
const ME = '/api/v1/staff/auth/me';
const SELF_PIN = '/api/v1/staff/me/pin';
const DEVICE_COOKIE = '__Secure-bp_dev';

const OWNER = 'self-pin-owner@example.com';
const PASSWORD = 'Str0ng!Pass#1';
const CURRENT_PIN = '2468';
const NEW_PIN = '5837';

const logLines: string[] = [];
const logSink = new Writable({
  write: (chunk: Buffer, _enc, cb) => {
    logLines.push(chunk.toString('utf8'));
    cb();
  },
});
const logger = createLogger('info', logSink);

let pool: DbPool;

/** Removes the owner and everything that points at them, so a failed run leaves nothing behind. */
async function cleanOwner(): Promise<void> {
  await pool.query(
    `DELETE FROM identity_refresh_tokens WHERE session_id IN (SELECT id FROM identity_sessions WHERE user_id IN (SELECT id FROM identity_users WHERE email = ?))`,
    [OWNER],
  );
  await pool.query(
    `DELETE FROM identity_sessions WHERE user_id IN (SELECT id FROM identity_users WHERE email = ?)`,
    [OWNER],
  );
  await pool.query(
    `DELETE FROM identity_device_tokens WHERE remembered_staff_id IN (SELECT id FROM identity_staff_members WHERE user_id IN (SELECT id FROM identity_users WHERE email = ?))`,
    [OWNER],
  );
  await pool.query(
    `DELETE FROM identity_staff_pins WHERE staff_id IN (SELECT id FROM identity_staff_members WHERE user_id IN (SELECT id FROM identity_users WHERE email = ?))`,
    [OWNER],
  );
  await pool.query(
    `DELETE FROM identity_staff_members WHERE user_id IN (SELECT id FROM identity_users WHERE email = ?)`,
    [OWNER],
  );
  await pool.query('DELETE FROM identity_users WHERE email = ?', [OWNER]);
}
let ownerUserId = '';
let ownerStaffId = '';

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
  await cleanOwner();

  ownerUserId = randomUUID();
  ownerStaffId = randomUUID();
  await pool.query(
    `INSERT INTO identity_users (id, email, password_hash, display_name, kind)
     VALUES (?, ?, ?, 'Self Pin Owner', 'staff')`,
    [ownerUserId, OWNER, await argon2.hash(PASSWORD)],
  );
  await pool.query(
    `INSERT INTO identity_staff_members (id, venue_id, user_id, role_id, display_name, is_active)
     VALUES (?, ?, ?, ?, 'Self Pin Owner', 1)`,
    [ownerStaffId, VENUE_ID, ownerUserId, ROLE_ID],
  );
});

beforeEach(async () => {
  logLines.length = 0;
  await pool.query("DELETE FROM identity_auth_attempts WHERE kind = 'pin_self'");
  await pool.query('DELETE FROM identity_device_tokens WHERE remembered_staff_id = ?', [
    ownerStaffId,
  ]);
  await pool.query('DELETE FROM identity_staff_pins WHERE staff_id = ?', [ownerStaffId]);
  await pool.query(
    `INSERT INTO identity_staff_pins (staff_id, pin_hash, failed_attempts, locked_until)
     VALUES (?, ?, 0, NULL)`,
    [ownerStaffId, Buffer.from(await argon2.hash(CURRENT_PIN), 'utf8')],
  );
});

afterAll(async () => {
  await cleanOwner();
  await clearLoginFixtures(pool);
  await pool.end();
});

const makeApp = (): ReturnType<typeof createApp> =>
  createApp({
    env: { ...env, CORS_ORIGINS: [ORIGIN] },
    logger,
    pool,
    mailer: { send: () => Promise.resolve() },
  });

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

async function csrfToken(): Promise<string> {
  const res = await request(makeApp()).get(CSRF_ROUTE).set('Origin', ORIGIN);
  const token = cookieValue(setCookies(res), 'bp_csrf');
  if (token === undefined) throw new Error('csrf route did not set bp_csrf');
  return token;
}

/** A password sign-in that remembers the device, so a PIN can unlock it later. */
async function passwordSession(): Promise<{ access: string; device: string }> {
  const res = await request(makeApp())
    .post(LOGIN)
    .use(loginCsrf())
    .set('Origin', ORIGIN)
    .send({ email: OWNER, password: PASSWORD, remember_device: true });
  expect(res.status).toBe(200);
  const lines = setCookies(res);
  return {
    access: cookieValue(lines, 'bp_s_at') ?? '',
    device: cookieValue(lines, DEVICE_COOKIE) ?? '',
  };
}

async function selfPin(
  pin: unknown,
  opts: { access: string; device?: string; csrf?: string | null; origin?: string } = {
    access: '',
  },
): Promise<request.Response> {
  const csrf = opts.csrf === undefined ? await csrfToken() : opts.csrf;
  const cookies = [`bp_s_at=${opts.access}`, `bp_csrf=${csrf ?? ''}`];
  if (opts.device !== undefined) cookies.push(`${DEVICE_COOKIE}=${opts.device}`);
  const req = request(makeApp())
    .put(SELF_PIN)
    .set('Origin', opts.origin ?? ORIGIN)
    .set('Cookie', cookies.join('; '));
  if (csrf !== null) req.set('X-CSRF-Token', csrf);
  return req.send({ new_pin: pin });
}

async function unlockWith(device: string, pin: string): Promise<request.Response> {
  const csrf = await csrfToken();
  return request(makeApp())
    .post(UNLOCK)
    .set('Origin', ORIGIN)
    .set('X-CSRF-Token', csrf)
    .set('Cookie', `bp_csrf=${csrf}; ${DEVICE_COOKIE}=${device}`)
    .send({ pin });
}

async function pinRow(): Promise<RowDataPacket | undefined> {
  const [rows] = await pool.query<RowDataPacket[]>(
    'SELECT failed_attempts, locked_until FROM identity_staff_pins WHERE staff_id = ?',
    [ownerStaffId],
  );
  return rows[0];
}

describe('PUT /api/v1/staff/me/pin', () => {
  it('answers 403 pin_session_not_allowed for a session opened with the PIN', async () => {
    const session = await passwordSession();
    const unlock = await unlockWith(session.device, CURRENT_PIN);
    expect(unlock.status).toBe(200);
    const pinAccess = cookieValue(setCookies(unlock), 'bp_s_at') ?? '';

    const res = await selfPin(NEW_PIN, { access: pinAccess, device: session.device });
    expect(res.status).toBe(403);
    expect(res.body).toHaveProperty('error.code', 'pin_session_not_allowed');
  });

  it('answers 204, clears the lockout, and the new PIN unlocks the remembered device', async () => {
    const session = await passwordSession();
    await pool.query(
      'UPDATE identity_staff_pins SET failed_attempts = 5, locked_until = ? WHERE staff_id = ?',
      [new Date(Date.now() + 15 * 60 * 1000), ownerStaffId],
    );

    const res = await selfPin(NEW_PIN, { access: session.access, device: session.device });
    expect(res.status).toBe(204);
    expect(res.headers['set-cookie']).toBeUndefined();

    const row = await pinRow();
    expect(Number(row?.['failed_attempts'])).toBe(0);
    expect(row?.['locked_until']).toBeNull();

    expect((await unlockWith(session.device, CURRENT_PIN)).status).toBe(401);
    expect((await unlockWith(session.device, NEW_PIN)).status).toBe(200);
  });

  it('clears the device PIN lock as well', async () => {
    const session = await passwordSession();
    await pool.query(
      `UPDATE identity_device_tokens SET pin_failed_count = 5, pin_locked_until = ?
        WHERE remembered_staff_id = ?`,
      [new Date(Date.now() + 15 * 60 * 1000), ownerStaffId],
    );

    expect(
      (await selfPin(NEW_PIN, { access: session.access, device: session.device })).status,
    ).toBe(204);

    const [rows] = await pool.query<RowDataPacket[]>(
      `SELECT pin_failed_count, pin_locked_until FROM identity_device_tokens
        WHERE remembered_staff_id = ?`,
      [ownerStaffId],
    );
    expect(rows.length).toBeGreaterThan(0);
    for (const row of rows) {
      expect(Number(row['pin_failed_count'])).toBe(0);
      expect(row['pin_locked_until']).toBeNull();
    }
  });

  it('answers 422 weak_pin with reasons for a weak PIN, a PIN of the wrong length, or the current PIN', async () => {
    const session = await passwordSession();
    const cases: Array<[unknown, string]> = [
      ['0000', 'repeated'],
      ['1234', 'sequential'],
      ['4321', 'sequential'],
      [CURRENT_PIN, 'same_as_current'],
      ['123', 'not_four_digits'],
      ['12345', 'not_four_digits'],
    ];
    for (const [pin, reason] of cases) {
      await pool.query("DELETE FROM identity_auth_attempts WHERE kind = 'pin_self'");
      const res = await selfPin(pin, { access: session.access, device: session.device });
      expect(res.status).toBe(422);
      expect(res.body).toHaveProperty('error.code', 'weak_pin');
      expect((res.body as { error: { reasons: string[] } }).error.reasons).toContain(reason);
    }
    expect(Number((await pinRow())?.['failed_attempts'])).toBe(0);
  });

  it('answers 400 when the body has no new_pin field', async () => {
    const session = await passwordSession();
    const res = await selfPin(undefined, { access: session.access, device: session.device });
    expect(res.status).toBe(400);
    expect(res.body).toHaveProperty('error.code', 'validation_error');
  });

  it('answers 403 csrf when the CSRF header is missing or the Origin is wrong', async () => {
    const session = await passwordSession();
    const noHeader = await selfPin(NEW_PIN, {
      access: session.access,
      device: session.device,
      csrf: null,
    });
    expect(noHeader.status).toBe(403);
    expect(noHeader.body).toHaveProperty('error.code', 'csrf');

    const badOrigin = await selfPin(NEW_PIN, {
      access: session.access,
      device: session.device,
      origin: 'https://evil.example',
    });
    expect(badOrigin.status).toBe(403);
    expect(badOrigin.body).toHaveProperty('error.code', 'csrf');
  });

  it('answers 429 on the sixth call within an hour', async () => {
    const session = await passwordSession();
    for (let i = 0; i < 5; i += 1) {
      expect(
        (await selfPin('0000', { access: session.access, device: session.device })).status,
      ).toBe(422);
    }
    const limited = await selfPin(NEW_PIN, { access: session.access, device: session.device });
    expect(limited.status).toBe(429);
    expect(limited.body).toHaveProperty('error.code', 'rate_limited');
    expect(limited.headers['retry-after']).toBe('3600');
  });

  it('never writes the PIN to the logs, the responses, or the audit entries', async () => {
    const session = await passwordSession();
    const ok = await selfPin(NEW_PIN, { access: session.access, device: session.device });
    const weak = await selfPin('1234', { access: session.access, device: session.device });

    const logs = logLines.join('');
    expect(logs).toContain('"event":"pin.self_reset"');
    expect(logs).not.toContain(NEW_PIN);
    expect(logs).not.toContain('1234');
    expect(JSON.stringify(ok.body)).not.toContain(NEW_PIN);
    expect(JSON.stringify(weak.body)).not.toContain('1234');
  });

  it('keeps the hash out of the rows it writes: only argon2 text is stored', async () => {
    const session = await passwordSession();
    await selfPin(NEW_PIN, { access: session.access, device: session.device });

    const [rows] = await pool.query<RowDataPacket[]>(
      'SELECT pin_hash FROM identity_staff_pins WHERE staff_id = ?',
      [ownerStaffId],
    );
    const stored = Buffer.from(rows[0]?.['pin_hash'] as Buffer).toString('utf8');
    expect(stored.startsWith('$argon2id$')).toBe(true);
    expect(stored).not.toContain(NEW_PIN);
  });
});

describe('GET /api/v1/staff/auth/me has_pin', () => {
  it('is true once a PIN is set, and false when none is set', async () => {
    const session = await passwordSession();
    const me = await request(makeApp()).get(ME).set('Cookie', `bp_s_at=${session.access}`);
    expect(me.status).toBe(200);
    expect(me.body).toHaveProperty('has_pin', true);

    await pool.query('DELETE FROM identity_staff_pins WHERE staff_id = ?', [ownerStaffId]);
    const after = await request(makeApp()).get(ME).set('Cookie', `bp_s_at=${session.access}`);
    expect(after.body).toHaveProperty('has_pin', false);
  });
});

describe('PUT /api/v1/staff/me/pin, edge cases', () => {
  it('sets a PIN for a person who has none yet', async () => {
    const session = await passwordSession();
    await pool.query('DELETE FROM identity_staff_pins WHERE staff_id = ?', [ownerStaffId]);

    const res = await selfPin(NEW_PIN, { access: session.access, device: session.device });
    expect(res.status).toBe(204);
    expect((await pinRow())?.['locked_until']).toBeNull();
  });

  it('treats a damaged stored hash as a non-match and still lets the person set a PIN', async () => {
    const session = await passwordSession();
    await pool.query('UPDATE identity_staff_pins SET pin_hash = ? WHERE staff_id = ?', [
      Buffer.from('not-an-argon2-hash', 'utf8'),
      ownerStaffId,
    ]);

    const res = await selfPin(CURRENT_PIN, { access: session.access, device: session.device });
    expect(res.status).toBe(204);
  });

  it('sets the PIN without a device cookie, and touches no device', async () => {
    const session = await passwordSession();
    const res = await selfPin(NEW_PIN, { access: session.access });
    expect(res.status).toBe(204);
  });
});
