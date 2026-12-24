import { randomUUID } from 'node:crypto';
import { Writable } from 'node:stream';
import argon2 from 'argon2';
import request from 'supertest';
import type { RowDataPacket } from 'mysql2';
import { createApp } from '../../src/app.js';
import { parseEnv, type Env } from '../../src/config/env.js';
import type { DbPool } from '../../src/db/pool.js';
import { createLogger } from '../../src/logger.js';
import type { Mailer } from '../../src/mail/mailer.js';
import { createMemoryStore } from '../../src/middleware/rate-limit.js';
import { LOGIN_ORIGIN, loginCsrf } from './login-csrf.js';
import { VENUE_ID } from './login-fixtures.js';

export const PASSWORD = 'Str0ng!Pass#1';
export const env = { ...parseEnv(process.env), CORS_ORIGINS: [LOGIN_ORIGIN] };

const silentMailer: Mailer = { send: () => Promise.resolve() };

export function makeApp(
  pool: DbPool,
  overrides: Partial<Env> = {},
  mailer: Mailer = silentMailer,
): ReturnType<typeof createApp> {
  const sink = new Writable({
    write: (_chunk, _encoding, done) => {
      done();
    },
  });
  return createApp({
    env: { ...env, ...overrides },
    logger: createLogger('silent', sink),
    pool,
    rateLimitStore: createMemoryStore(),
    mailer,
  });
}

export interface TestPerson {
  userId: string;
  staffId: string;
  email: string;
}

/** Adds an active staff member with the test password. */
export async function addPerson(pool: DbPool, roleId: string): Promise<TestPerson> {
  const person = {
    userId: randomUUID(),
    staffId: randomUUID(),
    email: `mfa-${randomUUID()}@example.com`,
  };
  await pool.query(
    `INSERT INTO users (id, email, password_hash, display_name, kind)
     VALUES (?, ?, ?, 'Mfa person', 'staff')`,
    [person.userId, person.email, await argon2.hash(PASSWORD)],
  );
  await pool.query(
    `INSERT INTO staff_members (id, venue_id, user_id, role_id, display_name, is_active)
     VALUES (?, ?, ?, ?, 'Mfa person', 1)`,
    [person.staffId, VENUE_ID, person.userId, roleId],
  );
  return person;
}

export async function clearFactors(pool: DbPool): Promise<void> {
  for (const table of ['webauthn_challenges', 'passkeys', 'recovery_codes', 'mfa_factors']) {
    await pool.query(`DELETE FROM ${table}`);
  }
}

/** The whole Set-Cookie line of a cookie, or an empty text. */
export function cookieLineOf(res: request.Response, name: string): string {
  const lines = res.headers['set-cookie'] as unknown as string[] | undefined;
  return (lines ?? []).find((line) => line.startsWith(`${name}=`)) ?? '';
}

/** The "name=value" of a cookie, ready to send back, or an empty text. */
export function cookieOf(res: request.Response, name: string): string {
  return cookieLineOf(res, name).split(';')[0] ?? '';
}

export function accessCookieOf(res: request.Response): string {
  return cookieOf(res, 'bp_s_at');
}

export function errorCodeOf(res: request.Response): string {
  return (res.body as { error: { code: string } }).error.code;
}

export async function auditActions(pool: DbPool, userId: string): Promise<string[]> {
  const [rows] = await pool.query<RowDataPacket[]>(
    `SELECT JSON_UNQUOTE(JSON_EXTRACT(payload, '$.data.action')) AS action
       FROM outbox WHERE JSON_SEARCH(payload, 'one', ?) IS NOT NULL ORDER BY id`,
    [userId],
  );
  return rows.map((row) => String(row['action']));
}

type Method = 'get' | 'post' | 'delete';

export interface TestClient {
  send(method: Method, path: string, body?: object): request.Test;
  useCookie(value: string): void;
  login(email: string, extra?: object): Promise<request.Response>;
}

/** Calls the API as one browser: it signs in once and keeps its cookie. */
export function createClient(app: ReturnType<typeof createApp>): TestClient {
  let cookie = '';
  const send = (method: Method, path: string, body: object = {}): request.Test => {
    const call = request(app)[method](`/api/v1${path}`).use(loginCsrf(cookie));
    return method === 'get' ? call : call.send(body);
  };
  return {
    send,
    useCookie(value: string) {
      cookie = value;
    },
    async login(email: string, extra: object = {}): Promise<request.Response> {
      const res = await send('post', '/staff/auth/login', { email, password: PASSWORD, ...extra });
      if (res.status === 200) cookie = accessCookieOf(res);
      return res;
    },
  };
}
