import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { loginCsrf } from '../helpers/login-csrf.js';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { Writable } from 'node:stream';
import argon2 from 'argon2';
import type { RowDataPacket } from 'mysql2';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { runMigrations } from '../../src/db/migrate.js';
import type { Mailer, MailMessage } from '../../src/mail/mailer.js';
import {
  seedLoginFixtures,
  clearLoginFixtures,
  VENUE_ID,
  ROLE_ID,
} from '../helpers/login-fixtures.js';

// Staff forgot / reset password against a real MySQL. Mail is captured in memory.

const env = parseEnv(process.env);
const ORIGIN = 'http://127.0.0.1:5283';
const PANEL_URL = 'http://127.0.0.1:5283';
const CSRF_ROUTE = '/api/v1/staff/auth/csrf';
const FORGOT = '/api/v1/staff/auth/password/forgot';
const RESET = '/api/v1/staff/auth/password/reset';
const LOGIN = '/api/v1/staff/auth/login';
const ME = '/api/v1/staff/auth/me';
const REFRESH = '/api/v1/staff/auth/refresh';

const OWNER = 'reset-owner@example.com';
const OLD_PASSWORD = 'Old-Passw0rd!#1';
const NEW_PASSWORD = 'Brand-New-Pass#2';
const CUSTOMER = 'customer@example.com';
const INACTIVE = 'inactive_staff@example.com';

class CapturingMailer implements Mailer {
  readonly sent: MailMessage[] = [];

  send(message: MailMessage): Promise<void> {
    this.sent.push(message);
    return Promise.resolve();
  }
}

const mailer = new CapturingMailer();
const logLines: string[] = [];
const logSink = new Writable({
  write: (chunk: Buffer, _enc, cb) => {
    logLines.push(chunk.toString('utf8'));
    cb();
  },
});
const logger = createLogger('info', logSink);

let pool: DbPool;
let ownerUserId = '';
let ownerStaffId = '';

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);

  ownerUserId = randomUUID();
  ownerStaffId = randomUUID();
  await pool.query(
    `INSERT INTO identity_users (id, email, password_hash, display_name, kind)
     VALUES (?, ?, ?, 'Reset Owner', 'staff')`,
    [ownerUserId, OWNER, await argon2.hash(OLD_PASSWORD)],
  );
  await pool.query(
    `INSERT INTO identity_staff_members (id, venue_id, user_id, role_id, display_name, is_active)
     VALUES (?, ?, ?, ?, 'Reset Owner', 1)`,
    [ownerStaffId, VENUE_ID, ownerUserId, ROLE_ID],
  );
});

beforeEach(async () => {
  mailer.sent.length = 0;
  logLines.length = 0;
  await pool.query(
    "DELETE FROM identity_auth_attempts WHERE kind IN ('password_reset', 'magic_link', 'login')",
  );
  await pool.query('UPDATE identity_staff_members SET is_active = 1 WHERE id = ?', [ownerStaffId]);
  await pool.query('UPDATE identity_users SET password_hash = ? WHERE id = ?', [
    await argon2.hash(OLD_PASSWORD),
    ownerUserId,
  ]);
});

afterAll(async () => {
  await pool.query(
    'DELETE FROM identity_refresh_tokens WHERE session_id IN (SELECT id FROM identity_sessions WHERE user_id = ?)',
    [ownerUserId],
  );
  await pool.query('DELETE FROM identity_sessions WHERE user_id = ?', [ownerUserId]);
  await pool.query('DELETE FROM identity_password_resets WHERE user_id = ?', [ownerUserId]);
  await pool.query('DELETE FROM identity_magic_links WHERE user_id = ?', [ownerUserId]);
  await pool.query('DELETE FROM identity_staff_members WHERE id = ?', [ownerStaffId]);
  await pool.query('DELETE FROM identity_users WHERE id = ?', [ownerUserId]);
  await clearLoginFixtures(pool);
  await pool.end();
});

const makeApp = (): ReturnType<typeof createApp> =>
  createApp({
    env: { ...env, CORS_ORIGINS: [ORIGIN], PANEL_URL },
    logger,
    pool,
    mailer,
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

function errorCode(body: unknown): string | undefined {
  return (body as { error?: { code?: string } }).error?.code;
}

function sha256(value: string): Buffer {
  return createHash('sha256').update(value, 'utf8').digest();
}

async function csrfToken(): Promise<string> {
  const res = await request(makeApp()).get(CSRF_ROUTE).set('Origin', ORIGIN);
  const token = cookieValue(setCookies(res), 'bp_csrf');
  if (token === undefined) throw new Error('csrf route did not set bp_csrf');
  return token;
}

async function forgot(email: string, ip?: string): Promise<request.Response> {
  const csrf = await csrfToken();
  const req = request(makeApp())
    .post(FORGOT)
    .set('Origin', ORIGIN)
    .set('X-CSRF-Token', csrf)
    .set('Cookie', `bp_csrf=${csrf}`);
  if (ip !== undefined) req.set('X-Forwarded-For', ip);
  return req.send({ email });
}

async function resetWith(token: unknown, newPassword: string): Promise<request.Response> {
  const csrf = await csrfToken();
  return request(makeApp())
    .post(RESET)
    .set('Origin', ORIGIN)
    .set('X-CSRF-Token', csrf)
    .set('Cookie', `bp_csrf=${csrf}`)
    .send({ token, new_password: newPassword });
}

async function login(email: string, password: string): Promise<request.Response> {
  return request(makeApp())
    .post(LOGIN)
    .use(loginCsrf())
    .set('Origin', ORIGIN)
    .send({ email, password });
}

function tokenFromLatestEmail(): string {
  const message = mailer.sent[mailer.sent.length - 1];
  const match = /#token=([A-Za-z0-9_-]+)/.exec(message?.text ?? '');
  if (!match?.[1]) throw new Error('email has no reset link');
  return match[1];
}

/** Inserts a reset row whose token the test knows, with a chosen expiry. */
async function insertReset(token: string, expiresAt: Date): Promise<void> {
  await pool.query(
    `INSERT INTO identity_password_resets (id, user_id, token_hash, expires_at, created_at)
     VALUES (?, ?, ?, ?, NOW(3))`,
    [randomUUID(), ownerUserId, sha256(token), expiresAt],
  );
}

async function resetRowFor(token: string): Promise<RowDataPacket | undefined> {
  const [rows] = await pool.query<RowDataPacket[]>(
    'SELECT used_at FROM identity_password_resets WHERE token_hash = ?',
    [sha256(token)],
  );
  return rows[0];
}

function accessFrom(res: request.Response): string {
  return cookieValue(setCookies(res), 'bp_s_at') ?? '';
}

describe('POST /api/v1/staff/auth/password/forgot', () => {
  it('answers 202 and sends nothing for an unknown, customer-only or deactivated email', async () => {
    for (const email of ['nobody@example.com', CUSTOMER, INACTIVE]) {
      const res = await forgot(email);
      expect(res.status).toBe(202);
    }
    expect(mailer.sent).toHaveLength(0);
  });

  it('sends one email with the panel reset link to an active staff member', async () => {
    const res = await forgot(OWNER);
    expect(res.status).toBe(202);
    expect(mailer.sent).toHaveLength(1);
    expect(mailer.sent[0]?.to).toBe(OWNER);
    expect(mailer.sent[0]?.text).toContain(`${PANEL_URL}/auth/reset#token=`);
    expect(mailer.sent[0]?.subject).toBe('Restablece tu contraseña de Bar Praza');
  });

  it('answers 429 after three requests for the same email within an hour', async () => {
    for (let i = 0; i < 3; i += 1) {
      expect((await forgot(OWNER)).status).toBe(202);
    }
    const limited = await forgot(OWNER);
    expect(limited.status).toBe(429);
    expect(errorCode(limited.body)).toBe('rate_limited');
    expect(limited.headers['retry-after']).toBe('3600');
  });

  it('invalidates the earlier reset when a newer one is requested', async () => {
    await forgot(OWNER);
    const first = tokenFromLatestEmail();
    await forgot(OWNER);
    const second = tokenFromLatestEmail();

    expect((await resetWith(first, NEW_PASSWORD)).status).toBe(410);
    expect((await resetWith(second, NEW_PASSWORD)).status).toBe(204);
  });

  it('answers 429 after ten requests from one IP within fifteen minutes', async () => {
    const ip = '203.0.113.9';
    for (let i = 0; i < 10; i += 1) {
      expect((await forgot(`ip-${String(i)}@example.com`, ip)).status).toBe(202);
    }
    const limited = await forgot('ip-last@example.com', ip);
    expect(limited.status).toBe(429);
    expect(limited.headers['retry-after']).toBe('900');
  });
});

describe('POST /api/v1/staff/auth/password/reset', () => {
  it('answers 204, the old password fails and the new one signs in', async () => {
    await forgot(OWNER);
    const res = await resetWith(tokenFromLatestEmail(), NEW_PASSWORD);
    expect(res.status).toBe(204);

    expect((await login(OWNER, OLD_PASSWORD)).status).toBe(401);
    expect((await login(OWNER, NEW_PASSWORD)).status).toBe(200);
  });

  it('ends the access cookie of an open session with 401 on /me', async () => {
    const before = await login(OWNER, OLD_PASSWORD);
    expect(before.status).toBe(200);
    const access = accessFrom(before);
    expect((await request(makeApp()).get(ME).set('Cookie', `bp_s_at=${access}`)).status).toBe(200);

    await forgot(OWNER);
    expect((await resetWith(tokenFromLatestEmail(), NEW_PASSWORD)).status).toBe(204);

    const me = await request(makeApp()).get(ME).set('Cookie', `bp_s_at=${access}`);
    expect(me.status).toBe(401);
  });

  it('revokes the refresh token of an open session, so refresh fails afterwards', async () => {
    const before = await login(OWNER, OLD_PASSWORD);
    const refresh = cookieValue(setCookies(before), 'bp_s_rt') ?? '';

    await forgot(OWNER);
    expect((await resetWith(tokenFromLatestEmail(), NEW_PASSWORD)).status).toBe(204);

    const csrf = await csrfToken();
    const res = await request(makeApp())
      .post(REFRESH)
      .set('Origin', ORIGIN)
      .set('X-CSRF-Token', csrf)
      .set('Cookie', `bp_csrf=${csrf}; bp_s_rt=${refresh}`);
    expect(res.status).toBe(401);
  });

  it('answers 410 for a token that was already used', async () => {
    await forgot(OWNER);
    const token = tokenFromLatestEmail();
    expect((await resetWith(token, NEW_PASSWORD)).status).toBe(204);

    const again = await resetWith(token, 'Another-Pass#3');
    expect(again.status).toBe(410);
    expect(errorCode(again.body)).toBe('link_expired');
  });

  it('answers 410 for a token whose 30-minute window has closed', async () => {
    const token = randomBytes(32).toString('base64url');
    await insertReset(token, new Date(Date.now() - 1000));

    const res = await resetWith(token, NEW_PASSWORD);
    expect(res.status).toBe(410);
    expect(errorCode(res.body)).toBe('link_expired');
  });

  it('answers 400 invalid_link for an unknown token', async () => {
    const res = await resetWith(randomBytes(32).toString('base64url'), NEW_PASSWORD);
    expect(res.status).toBe(400);
    expect(errorCode(res.body)).toBe('invalid_link');
  });

  it('answers 403 when the staff member was deactivated after the reset was requested', async () => {
    await forgot(OWNER);
    const token = tokenFromLatestEmail();
    await pool.query('UPDATE identity_staff_members SET is_active = 0 WHERE id = ?', [
      ownerStaffId,
    ]);

    const res = await resetWith(token, NEW_PASSWORD);
    expect(res.status).toBe(403);
    expect(errorCode(res.body)).toBe('no_panel_access');
    expect((await resetRowFor(token))?.['used_at']).toBeNull();
    expect((await login(OWNER, OLD_PASSWORD)).status).toBe(403);
  });

  it('answers 422 weak_password with the reasons for a short, same-as-email or common password', async () => {
    await forgot(OWNER);
    const token = tokenFromLatestEmail();

    const short = await resetWith(token, 'Short#1');
    expect(short.status).toBe(422);
    expect(errorCode(short.body)).toBe('weak_password');
    expect((short.body as { error: { reasons: string[] } }).error.reasons).toContain('too_short');

    const sameAsEmail = await resetWith(token, OWNER.toUpperCase());
    expect((sameAsEmail.body as { error: { reasons: string[] } }).error.reasons).toContain(
      'same_as_email',
    );

    const common = await resetWith(token, 'password1234');
    expect((common.body as { error: { reasons: string[] } }).error.reasons).toContain('too_common');

    // A weak try does not spend the token.
    expect((await resetRowFor(token))?.['used_at']).toBeNull();
    expect((await resetWith(token, NEW_PASSWORD)).status).toBe(204);
  });

  it('answers 429 after twenty reset attempts from one IP within fifteen minutes', async () => {
    const ip = '203.0.113.77';
    for (let i = 0; i < 20; i += 1) {
      const csrf = await csrfToken();
      await request(makeApp())
        .post(RESET)
        .set('Origin', ORIGIN)
        .set('X-CSRF-Token', csrf)
        .set('Cookie', `bp_csrf=${csrf}`)
        .set('X-Forwarded-For', ip)
        .send({ token: randomBytes(32).toString('base64url'), new_password: NEW_PASSWORD });
    }
    const csrf = await csrfToken();
    const limited = await request(makeApp())
      .post(RESET)
      .set('Origin', ORIGIN)
      .set('X-CSRF-Token', csrf)
      .set('Cookie', `bp_csrf=${csrf}`)
      .set('X-Forwarded-For', ip)
      .send({ token: randomBytes(32).toString('base64url'), new_password: NEW_PASSWORD });
    expect(limited.status).toBe(429);
    expect(limited.headers['retry-after']).toBe('900');
  });

  it('invalidates the other open magic links of the account', async () => {
    await forgot(OWNER);
    const token = tokenFromLatestEmail();
    const magic = randomBytes(32).toString('base64url');
    await pool.query(
      `INSERT INTO identity_magic_links (id, user_id, token_hash, remember_device, expires_at, created_at)
       VALUES (?, ?, ?, 0, ?, NOW(3))`,
      [randomUUID(), ownerUserId, sha256(magic), new Date(Date.now() + 15 * 60 * 1000)],
    );

    expect((await resetWith(token, NEW_PASSWORD)).status).toBe(204);

    const [rows] = await pool.query<RowDataPacket[]>(
      'SELECT used_at FROM identity_magic_links WHERE token_hash = ?',
      [sha256(magic)],
    );
    expect(rows[0]?.['used_at']).not.toBeNull();
  });

  it('emails a password-changed notice and writes a password.reset audit event', async () => {
    await forgot(OWNER);
    expect((await resetWith(tokenFromLatestEmail(), NEW_PASSWORD)).status).toBe(204);

    const notice = mailer.sent[mailer.sent.length - 1];
    expect(notice?.subject).toBe('Tu contraseña de Bar Praza se ha cambiado');
    expect(notice?.to).toBe(OWNER);
    expect(logLines.join('')).toContain('"event":"password.reset"');
  });

  it('never sets a cookie on any response, and never logs the token or the password', async () => {
    const responses = [
      await forgot(OWNER),
      await forgot('nobody@example.com'),
      await resetWith(randomBytes(32).toString('base64url'), NEW_PASSWORD),
      await resetWith('x', 'short'),
    ];
    const token = tokenFromLatestEmail();
    responses.push(await resetWith(token, NEW_PASSWORD));

    for (const res of responses) {
      expect(setCookies(res).filter((line) => !line.startsWith('bp_csrf='))).toEqual([]);
    }
    const logs = logLines.join('');
    expect(logs).not.toContain(token);
    expect(logs).not.toContain(NEW_PASSWORD);
    expect(logs).not.toContain(OLD_PASSWORD);
  });
});
