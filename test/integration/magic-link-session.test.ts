import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { Writable } from 'node:stream';
import type { RowDataPacket } from 'mysql2';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { runMigrations } from '../../src/db/migrate.js';
import type { Mailer, MailMessage } from '../../src/mail/mailer.js';
import { seedLoginFixtures, clearLoginFixtures, VENUE_ID } from '../helpers/login-fixtures.js';

// A magic-link sign-in must end in the same staff session as a password sign-in:
// the same claims, the same /me body, and no cookies on any failed verify.
// Mail goes to an in-memory capture, not to Mailpit.

const env = parseEnv(process.env);
const ORIGIN = 'http://127.0.0.1:5283';
const PANEL_URL = 'http://127.0.0.1:5283';
const CSRF_ROUTE = '/api/v1/staff/auth/csrf';
const LOGIN = '/api/v1/staff/auth/login';
const REQUEST = '/api/v1/staff/auth/magic-link';
const VERIFY = '/api/v1/staff/auth/magic-link/verify';
const ME = '/api/v1/staff/auth/me';
const ENCARGADO = 'encargado@example.com';
const PASSWORD = 'Str0ng!Pass#1';
const LOCKED = 'locked@example.com';
const INACTIVE = 'inactive_staff@example.com';

class CapturingMailer implements Mailer {
  readonly sent: MailMessage[] = [];

  send(message: MailMessage): Promise<void> {
    this.sent.push(message);
    return Promise.resolve();
  }
}

const mailer = new CapturingMailer();
const logSink = new Writable({
  write: (_chunk: Buffer, _enc, cb) => {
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
  await pool.query("DELETE FROM identity_auth_attempts WHERE kind = 'magic_link'");
});

afterAll(async () => {
  await pool.query(
    `DELETE FROM identity_magic_link_codes WHERE magic_link_id IN
    (SELECT id FROM identity_magic_links WHERE user_id IN
      (SELECT id FROM identity_users WHERE email LIKE '%@example.com'))`,
  );
  await pool.query(
    `DELETE FROM identity_magic_links WHERE user_id IN
    (SELECT id FROM identity_users WHERE email LIKE '%@example.com')`,
  );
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

/** Decodes the payload of a JWT. Only used on tokens the test itself just received. */
function jwtClaims(jwt: string): Record<string, unknown> {
  const [, payload = ''] = jwt.split('.');
  return JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as Record<string, unknown>;
}

async function csrfToken(): Promise<string> {
  const res = await request(makeApp()).get(CSRF_ROUTE).set('Origin', ORIGIN);
  const token = cookieValue(setCookies(res), 'bp_csrf');
  if (token === undefined) throw new Error('csrf route did not set bp_csrf');
  return token;
}

async function requestLink(email: string): Promise<void> {
  const csrf = await csrfToken();
  const res = await request(makeApp())
    .post(REQUEST)
    .set('Origin', ORIGIN)
    .set('X-CSRF-Token', csrf)
    .set('Cookie', `bp_csrf=${csrf}`)
    .send({ email });
  if (res.status !== 202) throw new Error(`magic-link request answered ${String(res.status)}`);
}

function latestEmailText(): string {
  const message = mailer.sent[mailer.sent.length - 1];
  if (!message) throw new Error('no email was sent');
  return message.text;
}

function tokenFromLatestEmail(): string {
  const match = /#token=([A-Za-z0-9_-]+)/.exec(latestEmailText());
  if (!match?.[1]) throw new Error('email has no token link');
  return match[1];
}

function codeFromLatestEmail(): string {
  const match = /\b(\d{3}) (\d{3})\b/.exec(latestEmailText());
  if (!match?.[1] || !match[2]) throw new Error('email has no code');
  return match[1] + match[2];
}

async function verifyWithToken(token: unknown): Promise<request.Response> {
  const res = await request(makeApp())
    .post(VERIFY)
    .set('Origin', ORIGIN)
    .set('X-CSRF-Token', 'verify-csrf')
    .set('Cookie', 'bp_csrf=verify-csrf')
    .send({ token });
  return res;
}

async function verifyWithCode(email: string, code: string): Promise<request.Response> {
  const res = await request(makeApp())
    .post(VERIFY)
    .set('Origin', ORIGIN)
    .set('X-CSRF-Token', 'verify-csrf')
    .set('Cookie', 'bp_csrf=verify-csrf')
    .send({ email, code });
  return res;
}

async function passwordLogin(email: string): Promise<request.Response> {
  const res = await request(makeApp())
    .post(LOGIN)
    .set('Origin', ORIGIN)
    .send({ email, password: PASSWORD });
  return res;
}

async function insertLink(email: string, token: string): Promise<void> {
  const [rows] = await pool.query<RowDataPacket[]>(
    'SELECT id FROM identity_users WHERE email = ?',
    [email],
  );
  await pool.query(
    `INSERT INTO identity_magic_links
       (id, user_id, token_hash, remember_device, expires_at, created_at)
     VALUES (?, ?, ?, 0, ?, NOW(3))`,
    [randomUUID(), String(rows[0]?.id), sha256(token), new Date(Date.now() + 15 * 60 * 1000)],
  );
}

describe('a magic-link sign-in ends in the same staff session as a password sign-in', () => {
  it('issues access claims that match a password sign-in, except amr and sid', async () => {
    const pwd = await passwordLogin(ENCARGADO);
    expect(pwd.status).toBe(200);
    const pwdAccess = cookieValue(setCookies(pwd), 'bp_s_at') ?? '';

    await requestLink(ENCARGADO);
    const link = await verifyWithToken(tokenFromLatestEmail());
    expect(link.status).toBe(200);
    const linkAccess = cookieValue(setCookies(link), 'bp_s_at') ?? '';

    const fromPassword = jwtClaims(pwdAccess);
    const fromLink = jwtClaims(linkAccess);
    expect(Object.keys(fromLink).sort()).toEqual(Object.keys(fromPassword).sort());
    expect(fromPassword['amr']).toBe('password');
    expect(fromLink['amr']).toBe('magic_link');

    const sameExceptSession = ['sub', 'stf', 'vid', 'rol', 'aud', 'iss'];
    for (const name of sameExceptSession) {
      expect(fromLink[name]).toEqual(fromPassword[name]);
    }
    expect(fromLink['sid']).not.toEqual(fromPassword['sid']);
  });

  it('answers /me with the same body for both sign-ins, apart from the session id and auth method', async () => {
    const pwd = await passwordLogin(ENCARGADO);
    const pwdAccess = cookieValue(setCookies(pwd), 'bp_s_at') ?? '';
    const pwdMe = await request(makeApp()).get(ME).set('Cookie', `bp_s_at=${pwdAccess}`);

    await requestLink(ENCARGADO);
    const link = await verifyWithToken(tokenFromLatestEmail());
    const linkAccess = cookieValue(setCookies(link), 'bp_s_at') ?? '';
    const linkMe = await request(makeApp()).get(ME).set('Cookie', `bp_s_at=${linkAccess}`);

    expect(pwdMe.status).toBe(200);
    expect(linkMe.status).toBe(200);
    const strip = (body: Record<string, unknown>): Record<string, unknown> => {
      const session = body['session'] as Record<string, unknown>;
      return { ...body, session: { surface: session['surface'] } };
    };
    expect(strip(linkMe.body as Record<string, unknown>)).toEqual(
      strip(pwdMe.body as Record<string, unknown>),
    );
    expect(linkMe.body).toHaveProperty('session.auth_method', 'magic_link');
    expect(pwdMe.body).toHaveProperty('session.auth_method', 'password');
  });

  it('stores the magic-link session with its staff id and auth_method magic_link', async () => {
    await requestLink(ENCARGADO);
    const link = await verifyWithCode(ENCARGADO, codeFromLatestEmail());
    expect(link.status).toBe(200);
    const sid = jwtClaims(cookieValue(setCookies(link), 'bp_s_at') ?? '')['sid'];
    const stf = jwtClaims(cookieValue(setCookies(link), 'bp_s_at') ?? '')['stf'];

    const [rows] = await pool.query<RowDataPacket[]>(
      'SELECT staff_id, auth_method, surface FROM identity_sessions WHERE id = ?',
      [sid],
    );
    expect(rows[0]).toMatchObject({ staff_id: stf, auth_method: 'magic_link', surface: 'panel' });
  });

  it('lets a magic-link access cookie pass the staff guard on /me', async () => {
    await requestLink(ENCARGADO);
    const link = await verifyWithToken(tokenFromLatestEmail());
    const access = cookieValue(setCookies(link), 'bp_s_at') ?? '';
    expect(jwtClaims(access)['amr']).toBe('magic_link');

    const me = await request(makeApp()).get(ME).set('Cookie', `bp_s_at=${access}`);
    expect(me.status).toBe(200);
  });
});

describe('a verify that does not sign in never sets cookies', () => {
  it.each([
    ['an unknown token', async (): Promise<request.Response> => verifyWithToken('x'.repeat(43))],
    ['a malformed token', async (): Promise<request.Response> => verifyWithToken('not a token!')],
    ['a missing body', async (): Promise<request.Response> => verifyWithToken(undefined)],
    [
      'a code that is not six digits',
      async (): Promise<request.Response> => verifyWithCode(ENCARGADO, '12'),
    ],
    [
      'a wrong code',
      async (): Promise<request.Response> => {
        await requestLink(ENCARGADO);
        const real = codeFromLatestEmail();
        return verifyWithCode(ENCARGADO, real === '000000' ? '111111' : '000000');
      },
    ],
    [
      'a link that was already used',
      async (): Promise<request.Response> => {
        await requestLink(ENCARGADO);
        const token = tokenFromLatestEmail();
        await verifyWithToken(token);
        return verifyWithToken(token);
      },
    ],
    [
      'an expired link',
      async (): Promise<request.Response> => {
        const token = randomBytes(32).toString('base64url');
        await pool.query(
          `INSERT INTO identity_magic_links
             (id, user_id, token_hash, remember_device, expires_at, created_at)
           VALUES (?, (SELECT id FROM identity_users WHERE email = ?), ?, 0, ?, NOW(3))`,
          [randomUUID(), ENCARGADO, sha256(token), new Date(Date.now() - 1000)],
        );
        return verifyWithToken(token);
      },
    ],
    [
      'a locked account',
      async (): Promise<request.Response> => {
        const token = randomBytes(32).toString('base64url');
        await insertLink(LOCKED, token);
        return verifyWithToken(token);
      },
    ],
    [
      'an account with no active staff membership',
      async (): Promise<request.Response> => {
        const token = randomBytes(32).toString('base64url');
        await insertLink(INACTIVE, token);
        return verifyWithToken(token);
      },
    ],
  ])('answers an error without Set-Cookie for %s', async (_name, run) => {
    const res = await run();
    expect(res.status).toBeGreaterThanOrEqual(400);
    expect(setCookies(res)).toEqual([]);
  });

  it('leaves the link unused when the person has no active staff membership', async () => {
    const token = randomBytes(32).toString('base64url');
    await insertLink(INACTIVE, token);

    const res = await verifyWithToken(token);
    expect(res.status).toBe(403);
    expect(errorCode(res.body)).toBe('no_panel_access');

    const [rows] = await pool.query<RowDataPacket[]>(
      'SELECT used_at FROM identity_magic_links WHERE token_hash = ?',
      [sha256(token)],
    );
    expect(rows[0]?.['used_at']).toBeNull();
  });
});
