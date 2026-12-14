import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import argon2 from 'argon2';
import { randomUUID } from 'node:crypto';
import { Writable } from 'node:stream';
import type { RowDataPacket } from 'mysql2';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import type { Mailer } from '../../src/mail/mailer.js';
import { runMigrations } from '../helpers/migrate.js';
import { seedLoginFixtures, clearLoginFixtures } from '../helpers/login-fixtures.js';
import { loginCsrf } from '../helpers/login-csrf.js';

type App = ReturnType<typeof createApp>;

interface Customer {
  id: string;
  email: string;
}

interface Session {
  access: string;
  refresh: string;
}

interface ProfileBody {
  id: string;
  email: string;
  display_name: string;
  locale: string;
}

interface SessionItem {
  id: string;
  created_at: string;
  last_seen_at: string;
  current: boolean;
}

interface SessionListBody {
  sessions: SessionItem[];
}

interface IdRow extends RowDataPacket {
  id: string;
}

interface CountRow extends RowDataPacket {
  total: number | string;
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
const mailer: Mailer = { send: () => Promise.resolve() };
const PASSWORD = 'Str0ng!Pass#1';
const ORIGIN = 'http://127.0.0.1:5283';
const STAFF_EMAIL = 'encargado@example.com';
const STAFF_LOGIN = '/api/v1/staff/auth/login';
const STAFF_ME = '/api/v1/staff/auth/me';
const STAFF_LIST = '/api/v1/staff';
const STAFF_REFRESH = '/api/v1/staff/auth/refresh';
const LOGIN = '/api/v1/auth/login';
const ME = '/api/v1/me';
const SESSIONS = '/api/v1/me/sessions';
const ACCESS_COOKIE = `${env.COOKIE_NAME_PREFIX}bp_c_at`;
const REFRESH_COOKIE = 'bp_c_rt';
const STAFF_ACCESS_COOKIE = `${env.COOKIE_NAME_PREFIX}bp_s_at`;
const HOSTILE_NAME = "<img src=x onerror=alert(1)>'); DROP TABLE users;--";
const SESSION_KEYS = ['created_at', 'current', 'id', 'last_seen_at'];

let pool: DbPool;

const makeApp = (): App =>
  createApp({ env: { ...env, CORS_ORIGINS: [ORIGIN] }, logger, pool, mailer });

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

function errorCode(body: unknown): string | undefined {
  return (body as { error?: { code?: string } }).error?.code;
}

function accessCookie(session: Session): string {
  return `${ACCESS_COOKIE}=${session.access}`;
}

function postWith(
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

function deleteWith(url: string, cookies: string[], app: App = makeApp()): request.Test {
  return request(app)
    .delete(url)
    .use(loginCsrf(...cookies));
}

async function rowsOf<T extends RowDataPacket>(sql: string, params: unknown[] = []): Promise<T[]> {
  const [rows] = await pool.query<T[]>(sql, params);
  return rows;
}

async function countOf(sql: string, params: unknown[] = []): Promise<number> {
  const rows = await rowsOf<CountRow>(sql, params);
  return Number(rows[0]?.total);
}

async function removeFixtures(): Promise<void> {
  const users = `SELECT id FROM users WHERE email LIKE 'customer-test-%'`;
  await pool.query(
    `DELETE FROM refresh_tokens WHERE session_id IN (SELECT id FROM sessions WHERE user_id IN (${users}))`,
  );
  await pool.query(`DELETE FROM sessions WHERE user_id IN (${users})`);
  await pool.query(`DELETE FROM password_resets WHERE user_id IN (${users})`);
  await pool.query(`DELETE FROM users WHERE email LIKE 'customer-test-%'`);
}

async function seedCustomer(displayName = 'Cliente Prueba'): Promise<Customer> {
  const customer = { id: randomUUID(), email: `customer-test-${randomUUID()}@example.com` };
  await pool.query(
    `INSERT INTO users (id, email, password_hash, display_name, kind) VALUES (?, ?, ?, ?, 'customer')`,
    [customer.id, customer.email, await argon2.hash(PASSWORD), displayName],
  );
  return customer;
}

async function loginCustomer(email: string): Promise<Session> {
  const res = await postWith(LOGIN, { email, password: PASSWORD });
  expect(res.status).toBe(200);
  const lines = setCookies(res);
  return { access: cookieValue(lines, ACCESS_COOKIE), refresh: cookieValue(lines, REFRESH_COOKIE) };
}

async function loginStaffAccess(): Promise<string> {
  const res = await postWith(STAFF_LOGIN, { email: STAFF_EMAIL, password: PASSWORD });
  expect(res.status).toBe(200);
  return cookieValue(setCookies(res), STAFF_ACCESS_COOKIE);
}

async function customerSessionIds(userId: string): Promise<string[]> {
  const rows = await rowsOf<IdRow>('SELECT id FROM sessions WHERE user_id = ? ORDER BY id', [
    userId,
  ]);
  return rows.map((row) => row.id).sort();
}

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
  await removeFixtures();
});

beforeEach(async () => {
  await pool.query('DELETE FROM auth_attempts');
});

afterAll(async () => {
  await removeFixtures();
  await clearLoginFixtures(pool);
  await pool.end();
});

describe('GET /api/v1/me', () => {
  it('answers 200 with the profile fields only and Cache-Control no-store', async () => {
    const customer = await seedCustomer();
    const session = await loginCustomer(customer.email);

    const res = await getWith(ME, [accessCookie(session)]);

    expect(res.status).toBe(200);
    expect(res.headers['cache-control']).toBe('no-store');
    expect(res.body).toEqual({
      id: customer.id,
      email: customer.email,
      display_name: 'Cliente Prueba',
      phone: null,
      locale: 'es',
    });
  });

  it('answers 401 session_expired without a customer access cookie', async () => {
    const res = await request(makeApp()).get(ME);

    expect(res.status).toBe(401);
    expect(errorCode(res.body)).toBe('session_expired');
    expect(res.headers['cache-control']).toBe('no-store');
  });

  it('returns a hostile display name as plain data', async () => {
    const customer = await seedCustomer(HOSTILE_NAME);
    const session = await loginCustomer(customer.email);

    const res = await getWith(ME, [accessCookie(session)]);

    expect(res.status).toBe(200);
    expect((res.body as ProfileBody).display_name).toBe(HOSTILE_NAME);
  });

  it('answers 401 for a staff access token presented as the customer cookie', async () => {
    const staffAccess = await loginStaffAccess();

    const res = await getWith(ME, [`${ACCESS_COOKIE}=${staffAccess}`]);

    expect(res.status).toBe(401);
    expect(errorCode(res.body)).toBe('session_expired');
  });

  it('answers 401 for a staff access token presented as the staff cookie', async () => {
    const staffAccess = await loginStaffAccess();

    const res = await getWith(ME, [`${STAFF_ACCESS_COOKIE}=${staffAccess}`]);

    expect(res.status).toBe(401);
  });
});

describe('GET /api/v1/me/sessions', () => {
  it('lists only the caller sessions, marks the current one and exposes four fields', async () => {
    const mine = await seedCustomer();
    const other = await seedCustomer();
    const first = await loginCustomer(mine.email);
    await loginCustomer(mine.email);
    await loginCustomer(other.email);

    const res = await getWith(SESSIONS, [accessCookie(first)]);

    expect(res.status).toBe(200);
    const { sessions } = res.body as SessionListBody;
    expect(sessions).toHaveLength(2);
    expect(sessions.filter((item) => item.current)).toHaveLength(1);
    expect(sessions.map((item) => item.id).sort()).toEqual(await customerSessionIds(mine.id));
    for (const item of sessions) {
      expect(Object.keys(item).sort()).toEqual(SESSION_KEYS);
      expect(Number.isNaN(Date.parse(item.created_at))).toBe(false);
      expect(Number.isNaN(Date.parse(item.last_seen_at))).toBe(false);
    }
  });

  it('answers 401 session_expired without a customer access cookie', async () => {
    const res = await request(makeApp()).get(SESSIONS);

    expect(res.status).toBe(401);
    expect(errorCode(res.body)).toBe('session_expired');
  });
});

describe('DELETE /api/v1/me/sessions/{id}', () => {
  it('answers 204 for another session of the caller, which then stops working', async () => {
    const customer = await seedCustomer();
    const first = await loginCustomer(customer.email);
    const second = await loginCustomer(customer.email);
    const listed = await getWith(SESSIONS, [accessCookie(first)]);
    const other = (listed.body as SessionListBody).sessions.find((item) => !item.current);

    const res = await deleteWith(`${SESSIONS}/${other?.id ?? ''}`, [accessCookie(first)]);

    expect(res.status).toBe(204);
    expect((await getWith(ME, [accessCookie(second)])).status).toBe(401);
    expect((await getWith(ME, [accessCookie(first)])).status).toBe(200);
    const afterDelete = await getWith(SESSIONS, [accessCookie(first)]);
    expect((afterDelete.body as SessionListBody).sessions).toHaveLength(1);
  });

  it('answers 404 session_not_found for another customer session, which keeps working', async () => {
    const mine = await seedCustomer();
    const other = await seedCustomer();
    const mineSession = await loginCustomer(mine.email);
    const otherSession = await loginCustomer(other.email);
    const otherListed = await getWith(SESSIONS, [accessCookie(otherSession)]);
    const otherCurrent = (otherListed.body as SessionListBody).sessions.find(
      (item) => item.current,
    );

    const res = await deleteWith(`${SESSIONS}/${otherCurrent?.id ?? ''}`, [
      accessCookie(mineSession),
    ]);

    expect(res.status).toBe(404);
    expect(errorCode(res.body)).toBe('session_not_found');
    expect((await getWith(ME, [accessCookie(otherSession)])).status).toBe(200);
  });

  it('answers 404 session_not_found for a staff session id, which keeps working', async () => {
    const customer = await seedCustomer();
    const session = await loginCustomer(customer.email);
    const staffAccess = await loginStaffAccess();
    const staffSession = await rowsOf<IdRow>(
      `SELECT s.id FROM sessions s JOIN users u ON u.id = s.user_id
        WHERE u.email = ? AND s.revoked_at IS NULL`,
      [STAFF_EMAIL],
    );

    const res = await deleteWith(`${SESSIONS}/${staffSession[0]?.id ?? ''}`, [
      accessCookie(session),
    ]);

    expect(res.status).toBe(404);
    expect(errorCode(res.body)).toBe('session_not_found');
    expect((await getWith(STAFF_ME, [`${STAFF_ACCESS_COOKIE}=${staffAccess}`])).status).toBe(200);
  });

  it('answers 404 session_not_found for an unknown uuid', async () => {
    const customer = await seedCustomer();
    const session = await loginCustomer(customer.email);

    const res = await deleteWith(`${SESSIONS}/${randomUUID()}`, [accessCookie(session)]);

    expect(res.status).toBe(404);
    expect(errorCode(res.body)).toBe('session_not_found');
  });

  it('answers 400 for an id that is not a uuid', async () => {
    const customer = await seedCustomer();
    const session = await loginCustomer(customer.email);

    const res = await deleteWith(`${SESSIONS}/not-a-uuid`, [accessCookie(session)]);

    expect(res.status).toBe(400);
  });

  it('answers 401 session_expired without a customer access cookie', async () => {
    const res = await deleteWith(`${SESSIONS}/${randomUUID()}`, []);

    expect(res.status).toBe(401);
    expect(errorCode(res.body)).toBe('session_expired');
  });

  it('answers 403 without the CSRF header [SEC]', async () => {
    const customer = await seedCustomer();
    const session = await loginCustomer(customer.email);
    const listed = await getWith(SESSIONS, [accessCookie(session)]);
    const current = (listed.body as SessionListBody).sessions.find((item) => item.current);

    const res = await request(makeApp())
      .delete(`${SESSIONS}/${current?.id ?? ''}`)
      .set('Origin', ORIGIN)
      .set('Cookie', accessCookie(session));

    expect(res.status).toBe(403);
  });
});

describe('audience separation', () => {
  it('answers 401 on GET /me for a staff access token in the staff cookie', async () => {
    const staffAccess = await loginStaffAccess();

    const res = await getWith(ME, [`${STAFF_ACCESS_COOKIE}=${staffAccess}`]);

    expect(res.status).toBe(401);
  });

  it('answers 401 or 403 on GET /api/v1/staff for a customer access token in the staff cookie', async () => {
    const customer = await seedCustomer();
    const session = await loginCustomer(customer.email);

    const res = await getWith(STAFF_LIST, [`${STAFF_ACCESS_COOKIE}=${session.access}`]);

    expect([401, 403]).toContain(res.status);
  });

  it('answers 401 on /staff/auth/me for a customer access token in the staff cookie', async () => {
    const customer = await seedCustomer();
    const session = await loginCustomer(customer.email);

    const res = await getWith(STAFF_ME, [`${STAFF_ACCESS_COOKIE}=${session.access}`]);

    expect(res.status).toBe(401);
  });

  it('does not let a customer access token create staff members [SEC]', async () => {
    const customer = await seedCustomer();
    const session = await loginCustomer(customer.email);
    const before = await countOf('SELECT COUNT(*) AS total FROM staff_members');

    const res = await postWith(
      STAFF_LIST,
      {
        display_name: 'Intruso',
        email: `customer-test-${randomUUID()}@example.com`,
        role_id: randomUUID(),
      },
      [`${STAFF_ACCESS_COOKIE}=${session.access}`],
    );

    expect([401, 403]).toContain(res.status);
    expect(await countOf('SELECT COUNT(*) AS total FROM staff_members')).toBe(before);
  });

  it('does not let a customer refresh cookie open a staff session', async () => {
    const customer = await seedCustomer();
    const session = await loginCustomer(customer.email);

    const res = await postWith(STAFF_REFRESH, {}, [`${REFRESH_COOKIE}=${session.refresh}`]);

    expect(res.status).toBe(401);
    const issued = [res.headers['set-cookie'] ?? []].flat();
    expect(issued.some((line) => /^[^=]*bp_s_at=[^;]+/.test(line))).toBe(false);
  });
});
