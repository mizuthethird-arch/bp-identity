import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import argon2 from 'argon2';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { Writable } from 'node:stream';
import type { RowDataPacket } from 'mysql2';
import { customerRegisteredData } from '@barpraza/contracts';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import type { Mailer, MailMessage } from '../../src/mail/mailer.js';
import { runMigrations } from '../helpers/migrate.js';
import { seedLoginFixtures, clearLoginFixtures } from '../helpers/login-fixtures.js';
import { loginCsrf } from '../helpers/login-csrf.js';

class CapturingMailer implements Mailer {
  readonly sent: MailMessage[] = [];

  async send(message: MailMessage): Promise<void> {
    await Promise.resolve();
    this.sent.push(message);
  }
}

type App = ReturnType<typeof createApp>;

interface Customer {
  id: string;
  email: string;
}

interface Session {
  access: string;
  refresh: string;
}

interface AccountBody {
  user: { id: string; email: string; display_name: string; locale: string };
}

interface UserRow extends RowDataPacket {
  id: string;
  email: string;
  kind: string;
  password_hash: string;
  display_name: string;
  is_locked: number;
}

interface CountRow extends RowDataPacket {
  total: number | string;
}

interface SessionRow extends RowDataPacket {
  staff_id: string | null;
  revoked_at: Date | null;
}

interface PayloadRow extends RowDataPacket {
  payload: string;
}

const env = parseEnv(process.env);
const logger = createLogger(
  'silent',
  new Writable({
    write: (_c, _e, cb) => {
      cb();
    },
  }),
);
const mailer = new CapturingMailer();
const PASSWORD = 'Str0ng!Pass#1';
const NEW_PASSWORD = 'Another!Str0ng#7';
const ORIGIN = 'http://127.0.0.1:5283';
const STAFF_EMAIL = 'encargado@example.com';
const REGISTER = '/api/v1/auth/register';
const LOGIN = '/api/v1/auth/login';
const REFRESH = '/api/v1/auth/refresh';
const LOGOUT = '/api/v1/auth/logout';
const FORGOT = '/api/v1/auth/password/forgot';
const RESET = '/api/v1/auth/password/reset';
const ME = '/api/v1/me';
const ACCESS_COOKIE = `${env.COOKIE_NAME_PREFIX}bp_c_at`;
const REFRESH_COOKIE = 'bp_c_rt';
const REFRESH_PATH = '/api/v1/auth';
const LIMIT_PROBES = 40;
const HALF_HOUR_MS = 30 * 60 * 1000;
const HOSTILE_NAME = "<img src=x onerror=alert(1)>'); DROP TABLE users;--";

let pool: DbPool;

const makeApp = (): App =>
  createApp({ env: { ...env, CORS_ORIGINS: [ORIGIN] }, logger, pool, mailer });

function freshEmail(): string {
  return `customer-test-${randomUUID()}@example.com`;
}

function registration(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    email: freshEmail(),
    password: PASSWORD,
    display_name: 'Cliente Prueba',
    consents: { terms: true },
    ...overrides,
  };
}

function setCookies(res: { headers: Record<string, unknown> }): string[] {
  const raw = res.headers['set-cookie'];
  if (raw === undefined) return [];
  if (Array.isArray(raw)) return raw.filter((v): v is string => typeof v === 'string');
  return typeof raw === 'string' ? [raw] : [];
}

function cookieValue(lines: string[], name: string): string {
  const line = lines.find((l) => l.startsWith(`${name}=`));
  return line === undefined ? '' : (line.slice(name.length + 1).split(';')[0] ?? '');
}

function cookieLine(lines: string[], name: string): string {
  return lines.find((l) => l.startsWith(`${name}=`)) ?? '';
}

function errorCode(body: unknown): string | undefined {
  return (body as { error?: { code?: string } }).error?.code;
}

function accessCookie(session: Session): string {
  return `${ACCESS_COOKIE}=${session.access}`;
}

function refreshCookie(session: Session): string {
  return `${REFRESH_COOKIE}=${session.refresh}`;
}

function sha256(value: string): Buffer {
  return createHash('sha256').update(value, 'utf8').digest();
}

function randomToken(): string {
  return randomBytes(32).toString('base64url');
}

function postJson(
  url: string,
  body: object,
  cookies: string[] = [],
  app: App = makeApp(),
): request.Test {
  return request(app)
    .post(url)
    .use(loginCsrf(...cookies))
    .send(body);
}

function getWith(url: string, cookies: string[], app: App = makeApp()): request.Test {
  return request(app).get(url).set('Cookie', cookies.join('; '));
}

async function untilLimited(send: (attempt: number) => request.Test): Promise<request.Response> {
  let res = await send(0);
  for (let attempt = 1; attempt < LIMIT_PROBES && res.status !== 429; attempt += 1) {
    res = await send(attempt);
  }
  return res;
}

async function rowsOf<T extends RowDataPacket>(sql: string, params: unknown[] = []): Promise<T[]> {
  const [rows] = await pool.query<T[]>(sql, params);
  return rows;
}

async function countOf(sql: string, params: unknown[] = []): Promise<number> {
  const rows = await rowsOf<CountRow>(sql, params);
  return Number(rows[0]?.total);
}

async function userByEmail(email: string): Promise<UserRow> {
  const rows = await rowsOf<UserRow>(
    'SELECT id, email, kind, password_hash, display_name, is_locked FROM users WHERE email = ?',
    [email],
  );
  const row = rows[0];
  if (!row) throw new Error('user row not found');
  return row;
}

async function registeredData(
  path: '$.data.user_id' | '$.data.email',
  value: string,
): Promise<unknown[]> {
  const rows = await rowsOf<PayloadRow>(
    `SELECT CAST(payload AS CHAR) AS payload FROM outbox
      WHERE type = 'customer.registered'
        AND JSON_UNQUOTE(JSON_EXTRACT(payload, ?)) = ?`,
    [path, value],
  );
  return rows.map((row) => (JSON.parse(row.payload) as { data: unknown }).data);
}

async function removeFixtures(): Promise<void> {
  const users = `SELECT id FROM users WHERE email LIKE 'customer-test-%'`;
  await pool.query(
    `DELETE FROM refresh_tokens WHERE session_id IN (SELECT id FROM sessions WHERE user_id IN (${users}))`,
  );
  await pool.query(`DELETE FROM sessions WHERE user_id IN (${users})`);
  await pool.query(`DELETE FROM password_resets WHERE user_id IN (${users})`);
  await pool.query(`DELETE FROM outbox WHERE CAST(payload AS CHAR) LIKE '%customer-test-%'`);
  await pool.query(`DELETE FROM users WHERE email LIKE 'customer-test-%'`);
}

async function seedCustomer(
  options: { displayName?: string; locked?: boolean } = {},
): Promise<Customer> {
  const customer = { id: randomUUID(), email: freshEmail() };
  await pool.query(
    `INSERT INTO users (id, email, password_hash, display_name, kind, is_locked)
     VALUES (?, ?, ?, ?, 'customer', ?)`,
    [
      customer.id,
      customer.email,
      await argon2.hash(PASSWORD),
      options.displayName ?? 'Cliente Prueba',
      options.locked === true ? 1 : 0,
    ],
  );
  return customer;
}

async function issueResetToken(userId: string, expiresAt: Date): Promise<string> {
  const token = randomToken();
  await pool.query(
    `INSERT INTO password_resets (id, user_id, token_hash, expires_at) VALUES (?, ?, ?, ?)`,
    [randomUUID(), userId, sha256(token), expiresAt],
  );
  return token;
}

async function loginCustomer(email: string): Promise<Session> {
  const res = await postJson(LOGIN, { email, password: PASSWORD });
  expect(res.status).toBe(200);
  const lines = setCookies(res);
  return { access: cookieValue(lines, ACCESS_COOKIE), refresh: cookieValue(lines, REFRESH_COOKIE) };
}

async function refresh(session: Session): Promise<request.Response> {
  return postJson(REFRESH, {}, [refreshCookie(session)]);
}

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
  await removeFixtures();
});

beforeEach(async () => {
  mailer.sent.length = 0;
  await pool.query('DELETE FROM auth_attempts');
});

afterAll(async () => {
  await removeFixtures();
  await clearLoginFixtures(pool);
  await pool.end();
});

describe('POST /api/v1/auth/register', () => {
  it('creates a customer, sets the customer cookies and stores an argon2 hash', async () => {
    const email = freshEmail();

    const res = await postJson(REGISTER, registration({ email, display_name: 'Ana' }));

    expect(res.status).toBe(201);
    const lines = setCookies(res);
    expect(cookieValue(lines, ACCESS_COOKIE)).not.toBe('');
    expect(cookieValue(lines, REFRESH_COOKIE)).not.toBe('');
    const row = await userByEmail(email);
    expect(row.kind).toBe('customer');
    expect(row.display_name).toBe('Ana');
    expect(row.password_hash).toMatch(/^\$argon2id\$/);
    expect(await argon2.verify(row.password_hash, PASSWORD)).toBe(true);
  });

  it('queues exactly one customer.registered event with the accepted consents as a JSON string', async () => {
    const email = freshEmail();

    const res = await postJson(
      REGISTER,
      registration({ email, consents: { terms: true, marketing: true } }),
    );

    expect(res.status).toBe(201);
    const row = await userByEmail(email);
    const events = await registeredData('$.data.user_id', row.id);
    expect(events).toHaveLength(1);
    const [data] = events;
    expect(customerRegisteredData.safeParse(data).success).toBe(true);
    expect(data).toMatchObject({ user_id: row.id, venue_id: env.VENUE_ID, email });
    const consents = (data as { consents: string }).consents;
    expect(typeof consents).toBe('string');
    expect(JSON.parse(consents) as unknown).toMatchObject({ terms: true, marketing: true });
  });

  it('normalises the email to lower case before storing it', async () => {
    const lower = freshEmail();
    const mixed = lower
      .replace('customer-test-', 'CUSTOMER-Test-')
      .replace('@example.com', '@Example.COM');

    const res = await postJson(REGISTER, registration({ email: `  ${mixed}  ` }));

    expect(res.status).toBe(201);
    expect((await userByEmail(lower)).email).toBe(lower);
    expect(await countOf('SELECT COUNT(*) AS total FROM users WHERE email = ?', [lower])).toBe(1);
  });

  it('answers 422 weak_password with the reasons and creates no user', async () => {
    const email = freshEmail();

    const res = await postJson(REGISTER, registration({ email, password: 'short' }));

    expect(res.status).toBe(422);
    expect(errorCode(res.body)).toBe('weak_password');
    expect((res.body as { error: { reasons: string[] } }).error.reasons).toContain('too_short');
    expect(await countOf('SELECT COUNT(*) AS total FROM users WHERE email = ?', [email])).toBe(0);
  });

  it('rejects a password equal to the email and accepts the 10 and 128 character limits', async () => {
    const email = freshEmail();
    const sameAsEmail = await postJson(REGISTER, registration({ email, password: email }));
    expect(sameAsEmail.status).toBe(422);
    expect((sameAsEmail.body as { error: { reasons: string[] } }).error.reasons).toContain(
      'same_as_email',
    );

    const shortest = await postJson(REGISTER, registration({ password: 'Abcdef1!gh' }));
    const longest = await postJson(REGISTER, registration({ password: `Aa1!${'x'.repeat(124)}` }));
    expect(shortest.status).toBe(201);
    expect(longest.status).toBe(201);
  });

  it('rejects a 7 and a 129 character password with too_short and too_long', async () => {
    const tooShort = await postJson(REGISTER, registration({ password: 'Abcd1!g' }));
    const tooLong = await postJson(REGISTER, registration({ password: `Aa1!${'x'.repeat(125)}` }));

    expect(tooShort.status).toBe(422);
    expect((tooShort.body as { error: { reasons: string[] } }).error.reasons).toContain(
      'too_short',
    );
    expect(tooLong.status).toBe(422);
    expect((tooLong.body as { error: { reasons: string[] } }).error.reasons).toContain('too_long');
  });

  it('answers 400 validation_error when the terms are not accepted', async () => {
    const email = freshEmail();

    const declined = await postJson(REGISTER, registration({ email, consents: { terms: false } }));
    const missing = await postJson(REGISTER, registration({ email, consents: {} }));

    expect(declined.status).toBe(400);
    expect(errorCode(declined.body)).toBe('validation_error');
    expect(missing.status).toBe(400);
    expect(errorCode(missing.body)).toBe('validation_error');
    expect(await countOf('SELECT COUNT(*) AS total FROM users WHERE email = ?', [email])).toBe(0);
  });

  it('answers 400 validation_error for an empty body', async () => {
    const res = await request(makeApp()).post(REGISTER).use(loginCsrf());

    expect(res.status).toBe(400);
    expect(errorCode(res.body)).toBe('validation_error');
  });

  it('answers 400 for extra fields and creates no staff or other user row', async () => {
    const email = freshEmail();

    const kind = await postJson(REGISTER, registration({ email, kind: 'staff' }));
    const role = await postJson(REGISTER, registration({ email, role: 'owner' }));

    expect(kind.status).toBe(400);
    expect(errorCode(kind.body)).toBe('validation_error');
    expect(role.status).toBe(400);
    expect(await countOf('SELECT COUNT(*) AS total FROM users WHERE email = ?', [email])).toBe(0);
  });

  it('answers 400 for over-long fields and an unknown locale', async () => {
    const longName = await postJson(REGISTER, registration({ display_name: 'a'.repeat(81) }));
    const longEmail = await postJson(
      REGISTER,
      registration({ email: `${'a'.repeat(246)}@example.com` }),
    );
    const locale = await postJson(REGISTER, registration({ locale: 'en' }));

    expect(longName.status).toBe(400);
    expect(longEmail.status).toBe(400);
    expect(locale.status).toBe(400);
    expect(errorCode(locale.body)).toBe('validation_error');
  });

  it('stores a hostile display name verbatim and returns it as data', async () => {
    const email = freshEmail();

    const res = await postJson(REGISTER, registration({ email, display_name: HOSTILE_NAME }));

    expect(res.status).toBe(201);
    expect((res.body as AccountBody).user.display_name).toBe(HOSTILE_NAME);
    expect((await userByEmail(email)).display_name).toBe(HOSTILE_NAME);
  });

  it('answers the same 201 shape for a known email, with no cookies and one account-exists mail', async () => {
    const existing = await seedCustomer();
    const fresh = await postJson(REGISTER, registration());
    mailer.sent.length = 0;

    const known = await postJson(REGISTER, registration({ email: existing.email }));

    expect(fresh.status).toBe(201);
    expect(known.status).toBe(fresh.status);
    expect(Object.keys(known.body as object).sort()).toEqual(
      Object.keys(fresh.body as object).sort(),
    );
    expect(cookieValue(setCookies(known), ACCESS_COOKIE)).toBe('');
    expect(cookieValue(setCookies(known), REFRESH_COOKIE)).toBe('');
    expect(
      await countOf('SELECT COUNT(*) AS total FROM users WHERE email = ?', [existing.email]),
    ).toBe(1);
    expect(mailer.sent.filter((message) => message.to === existing.email)).toHaveLength(1);
  });

  it('lets two simultaneous registrations of one email create exactly one user and one event', async () => {
    const email = freshEmail();

    const results = await Promise.all([
      postJson(REGISTER, registration({ email, display_name: 'Primera' })),
      postJson(REGISTER, registration({ email, display_name: 'Segunda' })),
    ]);

    expect(results.map((r) => r.status)).toEqual([201, 201]);
    expect(results.filter((r) => cookieValue(setCookies(r), ACCESS_COOKIE) !== '')).toHaveLength(1);
    expect(await countOf('SELECT COUNT(*) AS total FROM users WHERE email = ?', [email])).toBe(1);
    expect(await registeredData('$.data.email', email)).toHaveLength(1);
  });

  it('answers 429 rate_limited after repeated registrations from one IP', async () => {
    const app = makeApp();

    const res = await untilLimited(() =>
      postJson(REGISTER, registration(), [], app).set('X-Forwarded-For', '198.51.100.20'),
    );

    expect(res.status).toBe(429);
    expect(errorCode(res.body)).toBe('rate_limited');
  });

  it('answers 429 rate_limited after repeated registrations for one email from many IPs', async () => {
    const app = makeApp();
    const email = freshEmail();

    const res = await untilLimited((attempt) =>
      postJson(REGISTER, registration({ email }), [], app).set(
        'X-Forwarded-For',
        `198.51.100.${String(attempt + 30)}`,
      ),
    );

    expect(res.status).toBe(429);
    expect(errorCode(res.body)).toBe('rate_limited');
  });

  it('answers 403 without the CSRF header [SEC]', async () => {
    const res = await request(makeApp()).post(REGISTER).set('Origin', ORIGIN).send(registration());

    expect(res.status).toBe(403);
  });
});

describe('POST /api/v1/auth/login', () => {
  it('answers 403 without the CSRF header [SEC]', async () => {
    const customer = await seedCustomer();

    const res = await request(makeApp())
      .post(LOGIN)
      .set('Origin', ORIGIN)
      .send({ email: customer.email, password: PASSWORD });

    expect(res.status).toBe(403);
  });

  it('answers 200 with the user and sets the customer cookies', async () => {
    const customer = await seedCustomer();

    const res = await postJson(LOGIN, { email: customer.email, password: PASSWORD });

    expect(res.status).toBe(200);
    expect(res.body).toEqual({
      user: {
        id: customer.id,
        email: customer.email,
        display_name: 'Cliente Prueba',
        locale: 'es',
      },
    });
    const lines = setCookies(res);
    expect(cookieValue(lines, ACCESS_COOKIE)).not.toBe('');
    expect(cookieValue(lines, REFRESH_COOKIE)).not.toBe('');
  });

  it('sets HttpOnly and Secure on both cookies and scopes the refresh cookie to /api/v1/auth', async () => {
    const customer = await seedCustomer();

    const res = await postJson(LOGIN, { email: customer.email, password: PASSWORD });

    expect(res.status).toBe(200);
    const lines = setCookies(res);
    const access = cookieLine(lines, ACCESS_COOKIE);
    const refreshLine = cookieLine(lines, REFRESH_COOKIE);
    expect(access).toContain('HttpOnly');
    expect(access).toContain('Secure');
    expect(refreshLine).toContain('HttpOnly');
    expect(refreshLine).toContain('Secure');
    expect(refreshLine).toContain(`Path=${REFRESH_PATH}`);
  });

  it('uses the __Host- prefix on the access cookie and keeps the refresh cookie unprefixed', async () => {
    const customer = await seedCustomer();
    const app = createApp({
      env: { ...env, CORS_ORIGINS: [ORIGIN], COOKIE_NAME_PREFIX: '__Host-' },
      logger,
      pool,
      mailer,
    });

    const res = await request(app)
      .post(LOGIN)
      .set('Origin', ORIGIN)
      .set('Cookie', '__Host-bp_csrf=host-csrf-token')
      .set('X-CSRF-Token', 'host-csrf-token')
      .send({ email: customer.email, password: PASSWORD });

    expect(res.status).toBe(200);
    const lines = setCookies(res);
    const access = cookieLine(lines, '__Host-bp_c_at');
    expect(access).toContain('Path=/');
    expect(access).toContain('Secure');
    expect(cookieLine(lines, 'bp_c_rt')).toContain(`Path=${REFRESH_PATH}`);
  });

  it('creates a customer session with no staff member', async () => {
    const customer = await seedCustomer();

    const res = await postJson(LOGIN, { email: customer.email, password: PASSWORD });

    expect(res.status).toBe(200);
    const sessions = await rowsOf<SessionRow>(
      'SELECT staff_id, revoked_at FROM sessions WHERE user_id = ?',
      [customer.id],
    );
    expect(sessions).toHaveLength(1);
    expect(sessions[0]?.staff_id).toBeNull();
    expect(sessions[0]?.revoked_at).toBeNull();
  });

  it('accepts an email with surrounding whitespace and mixed case', async () => {
    const customer = await seedCustomer();
    const mixed = `  ${customer.email.toUpperCase()}  `;

    const res = await postJson(LOGIN, { email: mixed, password: PASSWORD });

    expect(res.status).toBe(200);
  });

  it('answers the same 401 invalid_credentials for a wrong password, an unknown email, a staff account and a locked customer', async () => {
    const customer = await seedCustomer();
    const locked = await seedCustomer({ locked: true });

    const answers = await Promise.all([
      postJson(LOGIN, { email: customer.email, password: 'Wrong!Password#9' }),
      postJson(LOGIN, { email: freshEmail(), password: PASSWORD }),
      postJson(LOGIN, { email: STAFF_EMAIL, password: PASSWORD }),
      postJson(LOGIN, { email: locked.email, password: PASSWORD }),
    ]);

    const [reference] = answers;
    for (const answer of answers) {
      expect(answer.status).toBe(401);
      expect(errorCode(answer.body)).toBe('invalid_credentials');
      expect(answer.body).toEqual(reference.body);
      expect(cookieValue(setCookies(answer), ACCESS_COOKIE)).toBe('');
    }
  });

  it('answers 400 validation_error for an empty body, extra fields and a password over 1024 characters', async () => {
    const customer = await seedCustomer();
    const empty = await request(makeApp()).post(LOGIN).use(loginCsrf());
    const extra = await postJson(LOGIN, {
      email: customer.email,
      password: PASSWORD,
      role: 'owner',
    });
    const huge = await postJson(LOGIN, { email: customer.email, password: 'x'.repeat(1025) });

    expect(empty.status).toBe(400);
    expect(errorCode(empty.body)).toBe('validation_error');
    expect(extra.status).toBe(400);
    expect(huge.status).toBe(400);
  });

  it('answers 429 after repeated failures from one IP, whatever the email', async () => {
    const app = makeApp();

    const res = await untilLimited(() =>
      postJson(LOGIN, { email: freshEmail(), password: PASSWORD }, [], app).set(
        'X-Forwarded-For',
        '198.51.100.40',
      ),
    );

    expect(res.status).toBe(429);
    expect(errorCode(res.body)).toBe('rate_limited');
  });

  it('answers 429 after repeated failures for one email, whatever the IP', async () => {
    const customer = await seedCustomer();
    const app = makeApp();

    const res = await untilLimited((attempt) =>
      postJson(LOGIN, { email: customer.email, password: 'Wrong!Password#9' }, [], app).set(
        'X-Forwarded-For',
        `198.51.100.${String(attempt + 60)}`,
      ),
    );

    expect(res.status).toBe(429);
    expect(errorCode(res.body)).toBe('rate_limited');
  });
});

describe('POST /api/v1/auth/refresh', () => {
  it('rotates the refresh token: 204 with new cookies, and the old token is rejected', async () => {
    const customer = await seedCustomer();
    const session = await loginCustomer(customer.email);

    const res = await refresh(session);

    expect(res.status).toBe(204);
    const lines = setCookies(res);
    const rotated = cookieValue(lines, REFRESH_COOKIE);
    expect(rotated).not.toBe('');
    expect(rotated).not.toBe(session.refresh);
    expect(cookieLine(lines, REFRESH_COOKIE)).toContain(`Path=${REFRESH_PATH}`);
    const access = cookieValue(lines, ACCESS_COOKIE);
    expect(access).not.toBe('');
    expect((await getWith(ME, [`${ACCESS_COOKIE}=${access}`])).status).toBe(200);

    const old = await refresh(session);
    expect(old.status).toBe(401);
    expect(errorCode(old.body)).toBe('session_expired');
  });

  it('revokes the whole family when a rotated token is presented again, so the newest token fails too', async () => {
    const customer = await seedCustomer();
    const session = await loginCustomer(customer.email);
    const first = await refresh(session);
    const rotated = cookieValue(setCookies(first), REFRESH_COOKIE);

    const reuse = await refresh(session);
    const newest = await refresh({ access: '', refresh: rotated });

    expect(first.status).toBe(204);
    expect(reuse.status).toBe(401);
    expect(errorCode(reuse.body)).toBe('session_expired');
    expect(newest.status).toBe(401);
    expect(errorCode(newest.body)).toBe('session_expired');
  });

  it('answers 401 session_expired for an expired refresh token', async () => {
    const customer = await seedCustomer();
    const session = await loginCustomer(customer.email);
    await pool.query(
      `UPDATE refresh_tokens SET expires_at = ?
        WHERE session_id IN (SELECT id FROM sessions WHERE user_id = ?)`,
      [new Date(Date.now() - 1000), customer.id],
    );

    const res = await refresh(session);

    expect(res.status).toBe(401);
    expect(errorCode(res.body)).toBe('session_expired');
  });

  it('answers 401 session_expired without a refresh cookie', async () => {
    const res = await postJson(REFRESH, {});

    expect(res.status).toBe(401);
    expect(errorCode(res.body)).toBe('session_expired');
  });

  it('answers 401 session_expired once the session has been logged out', async () => {
    const customer = await seedCustomer();
    const session = await loginCustomer(customer.email);
    await postJson(LOGOUT, {}, [accessCookie(session), refreshCookie(session)]);

    const res = await refresh(session);

    expect(res.status).toBe(401);
    expect(errorCode(res.body)).toBe('session_expired');
  });

  it('answers 403 without the CSRF header [SEC]', async () => {
    const customer = await seedCustomer();
    const session = await loginCustomer(customer.email);

    const res = await request(makeApp())
      .post(REFRESH)
      .set('Origin', ORIGIN)
      .set('Cookie', refreshCookie(session))
      .send({});

    expect(res.status).toBe(403);
  });
});

describe('POST /api/v1/auth/logout', () => {
  it('answers 204, revokes the session and clears both customer cookies', async () => {
    const customer = await seedCustomer();
    const session = await loginCustomer(customer.email);

    const res = await postJson(LOGOUT, {}, [accessCookie(session), refreshCookie(session)]);

    expect(res.status).toBe(204);
    const lines = setCookies(res);
    expect(cookieLine(lines, ACCESS_COOKIE)).toContain('Max-Age=0');
    expect(cookieLine(lines, REFRESH_COOKIE)).toContain('Max-Age=0');
    const sessions = await rowsOf<SessionRow>(
      'SELECT staff_id, revoked_at FROM sessions WHERE user_id = ?',
      [customer.id],
    );
    expect(sessions[0]?.revoked_at).not.toBeNull();
    expect((await getWith(ME, [accessCookie(session)])).status).toBe(401);
    expect((await refresh(session)).status).toBe(401);
  });

  it('answers 204 and clears both cookies with only the access cookie', async () => {
    const customer = await seedCustomer();
    const session = await loginCustomer(customer.email);

    const res = await postJson(LOGOUT, {}, [accessCookie(session)]);

    expect(res.status).toBe(204);
    const lines = setCookies(res);
    expect(cookieLine(lines, ACCESS_COOKIE)).toContain('Max-Age=0');
    expect(cookieLine(lines, REFRESH_COOKIE)).toContain('Max-Age=0');
  });

  it('answers 401 when neither session cookie is sent', async () => {
    const res = await postJson(LOGOUT, {});

    expect(res.status).toBe(401);
    expect(errorCode(res.body)).toBe('session_expired');
  });

  it('answers 403 without the CSRF header [SEC]', async () => {
    const customer = await seedCustomer();
    const session = await loginCustomer(customer.email);

    const res = await request(makeApp())
      .post(LOGOUT)
      .set('Origin', ORIGIN)
      .set('Cookie', accessCookie(session))
      .send({});

    expect(res.status).toBe(403);
  });
});

describe('POST /api/v1/auth/password/forgot', () => {
  it('answers 403 without the CSRF header [SEC]', async () => {
    const res = await request(makeApp())
      .post(FORGOT)
      .set('Origin', ORIGIN)
      .send({ email: freshEmail() });

    expect(res.status).toBe(403);
  });

  it('answers 202 with the same body for a known and an unknown email', async () => {
    const customer = await seedCustomer();

    const known = await postJson(FORGOT, { email: customer.email });
    const unknown = await postJson(FORGOT, { email: freshEmail() });

    expect(known.status).toBe(202);
    expect(unknown.status).toBe(202);
    expect(known.text).toBe(unknown.text);
    expect(known.body).toEqual(unknown.body);
  });

  it('emails a reset link only to a known customer, never to an unknown or staff-only address', async () => {
    const customer = await seedCustomer();

    const known = await postJson(FORGOT, { email: customer.email });
    await postJson(FORGOT, { email: freshEmail() });
    await postJson(FORGOT, { email: STAFF_EMAIL });

    expect(known.status).toBe(202);
    expect(mailer.sent.map((message) => message.to)).toEqual([customer.email]);
  });

  it('links the customer to the public site reset page, not the staff panel one', async () => {
    const customer = await seedCustomer();

    await postJson(FORGOT, { email: customer.email });

    expect(mailer.sent[0]?.variables['link']).toContain('/restablecer#token=');
    expect(mailer.sent[0]?.variables['link']).not.toContain('/auth/reset');
  });

  it('answers 400 validation_error for a malformed email', async () => {
    const res = await postJson(FORGOT, { email: 'not-an-email' });

    expect(res.status).toBe(400);
    expect(errorCode(res.body)).toBe('validation_error');
  });

  it('answers 429 rate_limited after repeated requests for one email', async () => {
    const app = makeApp();
    const email = freshEmail();

    const res = await untilLimited((attempt) =>
      postJson(FORGOT, { email }, [], app).set(
        'X-Forwarded-For',
        `198.51.100.${String(attempt + 90)}`,
      ),
    );

    expect(res.status).toBe(429);
    expect(errorCode(res.body)).toBe('rate_limited');
  });

  it('answers 429 rate_limited after repeated requests from one IP', async () => {
    const app = makeApp();

    const res = await untilLimited(() =>
      postJson(FORGOT, { email: freshEmail() }, [], app).set('X-Forwarded-For', '198.51.100.50'),
    );

    expect(res.status).toBe(429);
    expect(errorCode(res.body)).toBe('rate_limited');
  });
});

describe('POST /api/v1/auth/password/reset', () => {
  it('answers 204, sets the new password and ends every session of the customer', async () => {
    const customer = await seedCustomer();
    const first = await loginCustomer(customer.email);
    const second = await loginCustomer(customer.email);
    const token = await issueResetToken(customer.id, new Date(Date.now() + HALF_HOUR_MS));

    const res = await postJson(RESET, { token, password: NEW_PASSWORD });

    expect(res.status).toBe(204);
    expect((await getWith(ME, [accessCookie(first)])).status).toBe(401);
    expect((await refresh(second)).status).toBe(401);
    const oldPassword = await postJson(LOGIN, { email: customer.email, password: PASSWORD });
    const newPassword = await postJson(LOGIN, { email: customer.email, password: NEW_PASSWORD });
    expect(oldPassword.status).toBe(401);
    expect(newPassword.status).toBe(200);
  });

  it('answers 410 for a token that was already used', async () => {
    const customer = await seedCustomer();
    const token = await issueResetToken(customer.id, new Date(Date.now() + HALF_HOUR_MS));
    await postJson(RESET, { token, password: NEW_PASSWORD });

    const again = await postJson(RESET, { token, password: NEW_PASSWORD });

    expect(again.status).toBe(410);
  });

  it('answers 410 for a token whose window has closed', async () => {
    const customer = await seedCustomer();
    const token = await issueResetToken(customer.id, new Date(Date.now() - 1000));

    const res = await postJson(RESET, { token, password: NEW_PASSWORD });

    expect(res.status).toBe(410);
  });

  it('answers 422 weak_password with the reasons and keeps the link usable', async () => {
    const customer = await seedCustomer();
    const token = await issueResetToken(customer.id, new Date(Date.now() + HALF_HOUR_MS));

    const weak = await postJson(RESET, { token, password: 'short' });
    const retry = await postJson(RESET, { token, password: NEW_PASSWORD });

    expect(weak.status).toBe(422);
    expect(errorCode(weak.body)).toBe('weak_password');
    expect((weak.body as { error: { reasons: string[] } }).error.reasons).toContain('too_short');
    expect(retry.status).toBe(204);
  });

  it('answers 400 for an unknown or malformed token', async () => {
    const unknown = await postJson(RESET, { token: randomToken(), password: NEW_PASSWORD });
    const malformed = await postJson(RESET, { token: 'short', password: NEW_PASSWORD });

    expect(unknown.status).toBe(400);
    expect(malformed.status).toBe(400);
  });

  it('answers 400 validation_error for an empty body', async () => {
    const res = await postJson(RESET, {});

    expect(res.status).toBe(400);
    expect(errorCode(res.body)).toBe('validation_error');
  });

  it('answers 429 rate_limited after repeated attempts from one IP', async () => {
    const app = makeApp();

    const res = await untilLimited(() =>
      postJson(RESET, { token: randomToken(), password: NEW_PASSWORD }, [], app).set(
        'X-Forwarded-For',
        '198.51.100.70',
      ),
    );

    expect(res.status).toBe(429);
    expect(errorCode(res.body)).toBe('rate_limited');
  });

  it('answers 403 without the CSRF header [SEC]', async () => {
    const res = await request(makeApp())
      .post(RESET)
      .set('Origin', ORIGIN)
      .send({ token: randomToken(), password: NEW_PASSWORD });

    expect(res.status).toBe(403);
  });
});
