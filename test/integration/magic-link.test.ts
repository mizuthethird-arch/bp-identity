import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { decodeJwt } from 'jose';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { Writable } from 'node:stream';
import type { RowDataPacket } from 'mysql2';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { runMigrations } from '../helpers/migrate.js';
import type { Mailer, MailMessage } from '../../src/mail/mailer.js';
import { seedLoginFixtures, clearLoginFixtures, VENUE_ID } from '../helpers/login-fixtures.js';
import { loginCsrf } from '../helpers/login-csrf.js';

// Magic-link sign-in against a real MySQL. Mail goes to an in-memory capture, not to
// Mailpit, so the tests do not depend on the dev stack.

const env = parseEnv(process.env);
const ORIGIN = 'http://127.0.0.1:5283';
const CSRF_ROUTE = '/api/v1/staff/auth/csrf';
const REQUEST = '/api/v1/staff/auth/magic-link';
const VERIFY = '/api/v1/staff/auth/magic-link/verify';
const ME = '/api/v1/staff/auth/me';
const DEVICE_COOKIE = '__Secure-bp_dev';
const ENCARGADO = 'encargado@example.com';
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

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
});

beforeEach(async () => {
  mailer.sent.length = 0;
  logLines.length = 0;
  // Per-email and per-IP counters are rows here; clear them so each test starts fresh.
  await pool.query("DELETE FROM auth_attempts WHERE kind = 'magic_link'");
});

afterAll(async () => {
  await pool.query(
    `DELETE FROM magic_link_codes WHERE magic_link_id IN
    (SELECT id FROM magic_links WHERE user_id IN
      (SELECT id FROM users WHERE email LIKE '%@example.com'))`,
  );
  await pool.query(
    `DELETE FROM magic_links WHERE user_id IN
    (SELECT id FROM users WHERE email LIKE '%@example.com')`,
  );
  await pool.query(`DELETE FROM devices WHERE venue_id = ?`, [VENUE_ID]);
  await clearLoginFixtures(pool);
  await pool.end();
});

const makeApp = (): ReturnType<typeof createApp> =>
  createApp({
    env: { ...env, CORS_ORIGINS: [ORIGIN] },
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

/** Simulates the 2-minute cooldown passing for one email, so a second request is allowed. */
async function passCooldown(email: string): Promise<void> {
  await pool.query(
    "DELETE FROM auth_attempts WHERE kind = 'magic_link' AND outcome = 'requested' AND subject_hash = ?",
    [createHash('sha256').update(email, 'utf8').digest('hex')],
  );
}

async function csrfToken(): Promise<string> {
  const res = await request(makeApp()).get(CSRF_ROUTE).set('Origin', ORIGIN);
  const token = cookieValue(setCookies(res), 'bp_csrf');
  if (token === undefined) throw new Error('csrf route did not set bp_csrf');
  return token;
}

async function requestLink(
  email: string,
  extra: Record<string, unknown> = {},
  headers: Record<string, string> = {},
): Promise<request.Response> {
  const csrf = await csrfToken();
  return request(makeApp())
    .post(REQUEST)
    .set('Origin', ORIGIN)
    .set('X-CSRF-Token', csrf)
    .set('Cookie', `bp_csrf=${csrf}`)
    .set(headers)
    .send({ email, ...extra });
}

/** The link token is never sent in mail, so tests insert a link whose token they know. */
async function linkFor(email: string, options: { rememberDevice?: boolean } = {}): Promise<string> {
  const token = randomBytes(32).toString('base64url');
  await insertLink(email, token, options);
  return token;
}

function codeFromLatestEmail(): string {
  const code = mailer.sent[mailer.sent.length - 1]?.variables['code'];
  if (!code) throw new Error('email has no code');
  return code;
}

function verifyCode(email: string, code: string): request.Test {
  return request(makeApp())
    .post(VERIFY)
    .set('Origin', ORIGIN)
    .set('X-CSRF-Token', 'verify-csrf')
    .set('Cookie', 'bp_csrf=verify-csrf')
    .send({ email, code });
}

function verify(token: unknown, extra: Record<string, unknown> = {}): request.Test {
  return request(makeApp())
    .post(VERIFY)
    .set('Origin', ORIGIN)
    .set('X-CSRF-Token', 'verify-csrf')
    .set('Cookie', 'bp_csrf=verify-csrf')
    .send({ token, ...extra });
}

async function insertLink(
  email: string,
  token: string,
  options: { expiresAt?: Date; usedAt?: Date | null; rememberDevice?: boolean } = {},
): Promise<void> {
  const [rows] = await pool.query<RowDataPacket[]>('SELECT id FROM users WHERE email = ?', [email]);
  const userId = String(rows[0]?.id);
  await pool.query(
    `INSERT INTO magic_links
       (id, user_id, token_hash, remember_device, expires_at, used_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, NOW(3))`,
    [
      randomUUID(),
      userId,
      sha256(token),
      options.rememberDevice === true ? 1 : 0,
      options.expiresAt ?? new Date(Date.now() + 15 * 60 * 1000),
      options.usedAt ?? null,
    ],
  );
}

describe('POST /api/v1/staff/auth/magic-link (request)', () => {
  it('answers 202 and sends nothing for an unknown email', async () => {
    const res = await requestLink('nobody@example.com');
    expect(res.status).toBe(202);
    expect(mailer.sent).toHaveLength(0);
  });

  it('answers 202 and sends exactly one email with the code for a staff member', async () => {
    const res = await requestLink(ENCARGADO);
    expect(res.status).toBe(202);
    expect(mailer.sent).toHaveLength(1);
    expect(mailer.sent[0]).toEqual({
      template: 'staff_magic_link',
      to: ENCARGADO,
      locale: 'es',
      variables: { code: expect.stringMatching(/^\d{6}$/) as string },
    });
  });

  it('sends the code through notify with its own service token', async () => {
    const calls: { url: string | undefined; token: string; body: MailMessage }[] = [];
    const notify = createServer((req, res) => {
      let raw = '';
      req.on('data', (chunk: Buffer) => (raw += chunk.toString()));
      req.on('end', () => {
        const token = (req.headers.authorization ?? '').replace('Bearer ', '');
        calls.push({ url: req.url, token, body: JSON.parse(raw) as MailMessage });
        res.end('{}');
      });
    });
    await new Promise<void>((resolve) => notify.listen(0, '127.0.0.1', resolve));
    const port = String((notify.address() as AddressInfo).port);
    const app = createApp({
      env: { ...env, CORS_ORIGINS: [ORIGIN], NOTIFY_URL: `http://127.0.0.1:${port}` },
      logger,
      pool,
      serviceClients: [{ id: 'identity', scopes: ['notifications.send'], secret: 'secret' }],
    });
    const res = await request(app).post(REQUEST).use(loginCsrf()).send({ email: ENCARGADO });
    await new Promise((resolve) => notify.close(resolve));
    expect(res.status).toBe(202);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe('/internal/notifications');
    expect(calls[0]?.body).toMatchObject({ template: 'staff_magic_link', to: ENCARGADO });
    expect(decodeJwt(calls[0]?.token ?? '')).toMatchObject({ scope: 'notifications.send' });
  });

  it('sends nothing to a customer account that has no staff access', async () => {
    const res = await requestLink(CUSTOMER);
    expect(res.status).toBe(202);
    expect(mailer.sent).toHaveLength(0);
  });

  it('answers Galician when Accept-Language asks for gl', async () => {
    const res = await requestLink(ENCARGADO, {}, { 'Accept-Language': 'gl-ES,gl;q=0.9' });
    expect(res.status).toBe(202);
    expect(mailer.sent[0]?.locale).toBe('gl');
  });

  it('answers 429 with the 15-minute window as Retry-After after ten requests from one IP', async () => {
    const ip = '198.51.100.61';
    for (let i = 0; i < 10; i += 1) {
      expect(
        (await requestLink(`ip-limit-${String(i)}@example.com`, {}, { 'X-Forwarded-For': ip }))
          .status,
      ).toBe(202);
    }
    const limited = await requestLink('ip-limit-last@example.com', {}, { 'X-Forwarded-For': ip });
    expect(limited.status).toBe(429);
    expect(limited.headers['retry-after']).toBe('900');
  });

  it('makes a second request for the same email wait 30 seconds', async () => {
    expect((await requestLink(CUSTOMER)).status).toBe(202);
    const again = await requestLink(CUSTOMER);
    expect(again.status).toBe(429);
    expect(errorCode(again.body)).toBe('rate_limited');
    const seconds = Number(again.headers['retry-after']);
    expect(Number.isInteger(seconds)).toBe(true);
    expect(seconds).toBeGreaterThanOrEqual(1);
    expect(seconds).toBeLessThanOrEqual(30);
  });

  it('allows a new request for the same email once 30 seconds have passed', async () => {
    await pool.query(
      `INSERT INTO auth_attempts (id, kind, subject_hash, ip_hash, outcome, created_at)
       VALUES (UUID(), 'magic_link', ?, NULL, 'requested', NOW(3) - INTERVAL 40 SECOND)`,
      [createHash('sha256').update(CUSTOMER, 'utf8').digest('hex')],
    );
    expect((await requestLink(CUSTOMER)).status).toBe(202);
  });

  it('allows many requests for different emails from one IP within the IP limit', async () => {
    for (const email of ['a1@example.com', 'a2@example.com', 'a3@example.com']) {
      expect((await requestLink(email)).status).toBe(202);
    }
  });

  it('rejects a request without the X-CSRF-Token header', async () => {
    const csrf = await csrfToken();
    const res = await request(makeApp())
      .post(REQUEST)
      .set('Origin', ORIGIN)
      .set('Cookie', `bp_csrf=${csrf}`)
      .send({ email: ENCARGADO });
    expect(res.status).toBe(403);
    expect(errorCode(res.body)).toBe('csrf');
    expect(mailer.sent).toHaveLength(0);
  });

  it('never writes the token or the link to the logs', async () => {
    const token = await linkFor(ENCARGADO);
    expect(logLines.join('')).not.toContain(token);
    expect(logLines.join('')).not.toContain('#token=');
  });

  it('invalidates an earlier link when a new one is requested', async () => {
    const first = await linkFor(ENCARGADO);
    await passCooldown(ENCARGADO);
    await requestLink(ENCARGADO);

    expect((await verify(first)).status).toBe(410);
    expect((await verifyCode(ENCARGADO, codeFromLatestEmail())).status).toBe(200);
  });
});

describe('POST /api/v1/staff/auth/magic-link/verify', () => {
  it('signs in with a valid link: sets session cookies and returns the me body', async () => {
    const token = await linkFor(ENCARGADO);

    const res = await verify(token);
    expect(res.status).toBe(200);
    const lines = setCookies(res);
    const access = cookieValue(lines, 'bp_s_at');
    expect(access).toBeTruthy();
    expect(cookieValue(lines, 'bp_s_rt')).toBeTruthy();
    expect(res.body).toMatchObject({
      user: { email: ENCARGADO },
      staff: { role: 'owner' },
    });
    expect(res.body).toHaveProperty('staff.id');
    expect(res.body).toHaveProperty('staff.venueId');
    expect(res.body).not.toHaveProperty('staff_member');

    const me = await request(makeApp())
      .get(ME)
      .set('Cookie', `bp_s_at=${access ?? ''}`);
    expect(me.status).toBe(200);
  });

  it('sets the remembered device cookie when the link asked to remember the device', async () => {
    const res = await verify(await linkFor(ENCARGADO, { rememberDevice: true }));
    expect(res.status).toBe(200);
    expect(cookieValue(setCookies(res), DEVICE_COOKIE)).toBeTruthy();
  });

  it('signs in when a remembered-device cookie is already present', async () => {
    const first = await verify(await linkFor(ENCARGADO, { rememberDevice: true }));
    const deviceCookie = cookieValue(setCookies(first), DEVICE_COOKIE) ?? '';

    await passCooldown(ENCARGADO);
    await requestLink(ENCARGADO);
    const res = await request(makeApp())
      .post(VERIFY)
      .set('Origin', ORIGIN)
      .set('X-CSRF-Token', 'verify-csrf')
      .set('Cookie', `bp_csrf=verify-csrf; ${DEVICE_COOKIE}=${deviceCookie}`)
      .send({ token: await linkFor(ENCARGADO) });
    expect(res.status).toBe(200);
  });

  it('refuses a locked account with 403 no_panel_access', async () => {
    const token = randomBytes(32).toString('base64url');
    await insertLink('locked@example.com', token);

    const res = await verify(token);
    expect(res.status).toBe(403);
    expect(errorCode(res.body)).toBe('no_panel_access');
  });

  it('refuses a link that was already used with 410 link_expired', async () => {
    const token = await linkFor(ENCARGADO);
    expect((await verify(token)).status).toBe(200);

    const reused = await verify(token);
    expect(reused.status).toBe(410);
    expect(errorCode(reused.body)).toBe('link_expired');
  });

  it('refuses an expired link with 410 link_expired', async () => {
    const token = randomBytes(32).toString('base64url');
    await insertLink(ENCARGADO, token, { expiresAt: new Date(Date.now() - 1000) });

    const res = await verify(token);
    expect(res.status).toBe(410);
    expect(errorCode(res.body)).toBe('link_expired');
  });

  it('answers 400 invalid_link for an unknown token', async () => {
    const res = await verify(randomBytes(32).toString('base64url'));
    expect(res.status).toBe(400);
    expect(errorCode(res.body)).toBe('invalid_link');
  });

  it('answers 400 invalid_link for a malformed token', async () => {
    const res = await verify('not a token!');
    expect(res.status).toBe(400);
    expect(errorCode(res.body)).toBe('invalid_link');
  });

  it('answers 403 no_panel_access when the account is no longer an active staff member', async () => {
    const token = randomBytes(32).toString('base64url');
    await insertLink(INACTIVE, token);

    const res = await verify(token);
    expect(res.status).toBe(403);
    expect(errorCode(res.body)).toBe('no_panel_access');
  });

  it('never returns the token in a response body', async () => {
    const token = await linkFor(ENCARGADO);
    const res = await verify(token);
    expect(JSON.stringify(res.body)).not.toContain(token);
  });

  it('never writes the token to the logs during verify', async () => {
    const token = await linkFor(ENCARGADO);
    await verify(token);
    expect(logLines.join('')).not.toContain(token);
  });

  it('records each verify attempt as a magic_link row in auth_attempts', async () => {
    await verify(randomBytes(32).toString('base64url'));
    const [rows] = await pool.query<RowDataPacket[]>(
      "SELECT COUNT(*) AS n FROM auth_attempts WHERE kind = 'magic_link'",
    );
    expect(Number(rows[0]?.n)).toBeGreaterThan(0);
  });
});

describe('GET /api/v1/staff/auth/csrf', () => {
  it('sets a bp_csrf cookie for the pre-login pages', async () => {
    const res = await request(makeApp()).get(CSRF_ROUTE).set('Origin', ORIGIN);
    expect(res.status).toBe(204);
    expect(cookieValue(setCookies(res), 'bp_csrf')).toBeTruthy();
  });
});
