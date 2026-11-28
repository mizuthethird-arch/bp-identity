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

interface IdRow extends RowDataPacket {
  id: string;
}

const env = parseEnv(process.env);
const logger = createLogger(
  'silent',
  new Writable({
    write: (_chunk, _encoding, callback) => {
      callback();
    },
  }),
);
const mailer: Mailer = { send: () => Promise.resolve() };
const PASSWORD = 'Str0ng!Pass#1';
const ORIGIN = 'http://127.0.0.1:5283';
const LOGIN = '/api/v1/auth/login';
const REFRESH = '/api/v1/auth/refresh';
const ME = '/api/v1/me';
const SESSIONS = '/api/v1/me/sessions';
const ACCESS_COOKIE = `${env.COOKIE_NAME_PREFIX}bp_c_at`;
const REFRESH_COOKIE = 'bp_c_rt';

/** Each way an operator can take a customer's account away while its session is still live. */
const ACCOUNT_CLOSURES = [
  { label: 'locked', sql: 'UPDATE users SET is_locked = 1 WHERE id = ?' },
  { label: 'deleted', sql: 'UPDATE users SET deleted_at = NOW(3) WHERE id = ?' },
];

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

function getWith(url: string, cookies: string[]): request.Test {
  return request(makeApp()).get(url).set('Cookie', cookies.join('; '));
}

function deleteWith(url: string, cookies: string[]): request.Test {
  return request(makeApp())
    .delete(url)
    .use(loginCsrf(...cookies));
}

async function removeFixtures(): Promise<void> {
  const users = `SELECT id FROM users WHERE email LIKE 'customer-test-%'`;
  await pool.query(
    `DELETE FROM refresh_tokens WHERE session_id IN (SELECT id FROM sessions WHERE user_id IN (${users}))`,
  );
  await pool.query(`DELETE FROM sessions WHERE user_id IN (${users})`);
  await pool.query(`DELETE FROM users WHERE email LIKE 'customer-test-%'`);
}

async function seedCustomer(): Promise<Customer> {
  const customer = { id: randomUUID(), email: `customer-test-${randomUUID()}@example.com` };
  await pool.query(
    `INSERT INTO users (id, email, password_hash, display_name, kind) VALUES (?, ?, ?, ?, 'customer')`,
    [customer.id, customer.email, await argon2.hash(PASSWORD), 'Cliente Prueba'],
  );
  return customer;
}

async function loginCustomer(email: string): Promise<Session> {
  const res = await request(makeApp())
    .post(LOGIN)
    .use(loginCsrf())
    .send({ email, password: PASSWORD });
  expect(res.status).toBe(200);
  const lines = setCookies(res);
  return { access: cookieValue(lines, ACCESS_COOKIE), refresh: cookieValue(lines, REFRESH_COOKIE) };
}

async function onlySessionId(userId: string): Promise<string> {
  const [rows] = await pool.query<IdRow[]>('SELECT id FROM sessions WHERE user_id = ?', [userId]);
  expect(rows).toHaveLength(1);
  return rows[0]?.id ?? '';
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

describe('a customer whose account is locked or deleted after sign-in', () => {
  it.each(ACCOUNT_CLOSURES)(
    'answers 401 session_expired on GET /me when the account is $label',
    async ({ sql }) => {
      const customer = await seedCustomer();
      const session = await loginCustomer(customer.email);
      await pool.query(sql, [customer.id]);

      const res = await getWith(ME, [accessCookie(session)]);

      expect(res.status).toBe(401);
      expect(errorCode(res.body)).toBe('session_expired');
    },
  );

  it.each(ACCOUNT_CLOSURES)(
    'answers 401 session_expired on GET /me/sessions when the account is $label',
    async ({ sql }) => {
      const customer = await seedCustomer();
      const session = await loginCustomer(customer.email);
      await pool.query(sql, [customer.id]);

      const res = await getWith(SESSIONS, [accessCookie(session)]);

      expect(res.status).toBe(401);
      expect(errorCode(res.body)).toBe('session_expired');
    },
  );

  it.each(ACCOUNT_CLOSURES)(
    'answers 401 session_expired on DELETE /me/sessions/:id when the account is $label',
    async ({ sql }) => {
      const customer = await seedCustomer();
      const session = await loginCustomer(customer.email);
      const sessionId = await onlySessionId(customer.id);
      await pool.query(sql, [customer.id]);

      const res = await deleteWith(`${SESSIONS}/${sessionId}`, [accessCookie(session)]);

      expect(res.status).toBe(401);
      expect(errorCode(res.body)).toBe('session_expired');
    },
  );

  it.each(ACCOUNT_CLOSURES)(
    'answers 401 session_expired on POST /auth/refresh when the account is $label',
    async ({ sql }) => {
      const customer = await seedCustomer();
      const session = await loginCustomer(customer.email);
      await pool.query(sql, [customer.id]);

      const res = await request(makeApp())
        .post(REFRESH)
        .use(loginCsrf(`${REFRESH_COOKIE}=${session.refresh}`));

      expect(res.status).toBe(401);
      expect(errorCode(res.body)).toBe('session_expired');
    },
  );
});
