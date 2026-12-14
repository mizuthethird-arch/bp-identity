import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import argon2 from 'argon2';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { randomUUID } from 'node:crypto';
import { Writable } from 'node:stream';
import { decodeJwt } from 'jose';
import type { RowDataPacket } from 'mysql2';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import type { Mailer } from '../../src/mail/mailer.js';
import type { ServiceClient } from '../../src/auth/service-token.service.js';
import { runMigrations } from '../helpers/migrate.js';
import { seedLoginFixtures, clearLoginFixtures } from '../helpers/login-fixtures.js';
import { loginCsrf } from '../helpers/login-csrf.js';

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
const LOGIN = '/api/v1/auth/login';
const ME = '/api/v1/me';
const READ_SECRET = 'reader-secret';
const IDENTITY_SECRET = 'identity-secret';
const clients: ServiceClient[] = [
  { id: 'identity', scopes: ['customers.erase'], secret: IDENTITY_SECRET },
  { id: 'customers', scopes: ['customers.read'], secret: READ_SECRET },
];

let pool: DbPool;
let customers: Server;
let customersUrl: string;
let answer: { status: number; body: unknown } = { status: 200, body: {} };
const received: { authorization: string | undefined; body: unknown }[] = [];

const baseEnv = parseEnv(process.env);
const app = (
  list: ServiceClient[] = clients,
  url: string = customersUrl,
): ReturnType<typeof createApp> =>
  createApp({
    env: { ...baseEnv, CORS_ORIGINS: [ORIGIN], CUSTOMERS_URL: url },
    logger,
    pool,
    mailer,
    serviceClients: list,
  });

function cookieValue(res: { headers: Record<string, unknown> }, name: string): string {
  const raw = res.headers['set-cookie'];
  const line = (Array.isArray(raw) ? (raw as string[]) : []).find((l) => l.startsWith(`${name}=`));
  return line === undefined ? '' : (line.slice(name.length + 1).split(';')[0] ?? '');
}

const ACCESS = `${baseEnv.COOKIE_NAME_PREFIX}bp_c_at`;

async function seedCustomer(): Promise<{ id: string; email: string }> {
  const customer = { id: randomUUID(), email: `customer-test-${randomUUID()}@example.com` };
  await pool.query(
    `INSERT INTO users (id, email, password_hash, display_name, phone_e164, kind) VALUES (?, ?, ?, 'Ana Pérez', '+34986123456', 'customer')`,
    [customer.id, customer.email, await argon2.hash(PASSWORD)],
  );
  return customer;
}

async function signIn(email: string): Promise<string> {
  const res = await request(app()).post(LOGIN).use(loginCsrf()).send({ email, password: PASSWORD });
  expect(res.status).toBe(200);
  return `${ACCESS}=${cookieValue(res, ACCESS)}`;
}

interface Body {
  error: { code: string };
  access_token: string;
}

const bodyOf = (res: { body: unknown }): Body => res.body as Body;

const erase = (cookie: string, list?: ServiceClient[], url?: string): request.Test =>
  request(app(list, url)).delete(ME).use(loginCsrf(cookie));

async function userRow(id: string): Promise<RowDataPacket> {
  const [rows] = await pool.query<RowDataPacket[]>(
    'SELECT email, display_name, phone_e164, password_hash, deleted_at FROM users WHERE id = ?',
    [id],
  );
  return rows[0] as RowDataPacket;
}

async function removeFixtures(): Promise<void> {
  const users = `SELECT id FROM users WHERE email LIKE 'customer-test-%' OR display_name = 'Cliente eliminado'`;
  await pool.query(`DELETE FROM customer_email_changes WHERE user_id IN (${users})`);
  await pool.query(`DELETE FROM oauth_identities WHERE user_id IN (${users})`);
  await pool.query(
    `DELETE FROM refresh_tokens WHERE session_id IN (SELECT id FROM sessions WHERE user_id IN (${users}))`,
  );
  await pool.query(`DELETE FROM sessions WHERE user_id IN (${users})`);
  await pool.query(
    `DELETE FROM users WHERE email LIKE 'customer-test-%' OR display_name = 'Cliente eliminado'`,
  );
}

beforeAll(async () => {
  pool = createPool(baseEnv);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
  await removeFixtures();
  customers = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      received.push({
        authorization: req.headers.authorization,
        body: JSON.parse(Buffer.concat(chunks).toString() || '{}'),
      });
      res
        .writeHead(answer.status, { 'content-type': 'application/json' })
        .end(JSON.stringify(answer.body));
    });
  });
  await new Promise<void>((resolve) => customers.listen(0, '127.0.0.1', resolve));
  customersUrl = `http://127.0.0.1:${String((customers.address() as AddressInfo).port)}`;
});

beforeEach(async () => {
  received.length = 0;
  answer = {
    status: 200,
    body: {
      id: 'req-1',
      kind: 'erasure',
      status: 'processing',
      customer_name: null,
      requested_at: '2026-12-14T12:00:00.000Z',
      due_at: '2027-01-13T12:00:00.000Z',
      resolved_at: null,
      note: null,
    },
  };
  await pool.query('DELETE FROM auth_attempts');
});

afterAll(async () => {
  await removeFixtures();
  await clearLoginFixtures(pool);
  await pool.end();
  await new Promise((resolve) => customers.close(resolve));
});

describe('DELETE /api/v1/me', () => {
  it('opens the erasure in customers, ends every session and removes the name, email and phone', async () => {
    const customer = await seedCustomer();
    const cookie = await signIn(customer.email);
    const other = await signIn(customer.email);
    const res = await erase(cookie);
    expect(res.status).toBe(202);
    expect(res.body).toEqual({
      request_id: 'req-1',
      due_at: '2027-01-13T12:00:00.000Z',
      status: 'processing',
    });
    expect(res.headers['cache-control']).toBe('no-store');
    expect(received).toHaveLength(1);
    expect(received[0]?.body).toEqual({ user_id: customer.id });
    const token = decodeJwt(String(received[0]?.authorization).replace('Bearer ', ''));
    expect(token).toMatchObject({ sub: 'identity', scope: 'customers.erase', aud: 'service' });
    const row = await userRow(customer.id);
    expect(row['email']).toBe(`erased-${customer.id}@erased.invalid`);
    expect(row).toMatchObject({
      display_name: 'Cliente eliminado',
      phone_e164: null,
      password_hash: null,
    });
    expect(row['deleted_at']).not.toBeNull();
    expect((await request(app()).get(ME).set('Cookie', cookie)).status).toBe(401);
    expect((await request(app()).get(ME).set('Cookie', other)).status).toBe(401);
    const again = await request(app())
      .post(LOGIN)
      .use(loginCsrf())
      .send({ email: customer.email, password: PASSWORD });
    expect(again.status).toBe(401);
  });

  it('refuses a sign-in older than 10 minutes and changes nothing', async () => {
    const customer = await seedCustomer();
    const cookie = await signIn(customer.email);
    await pool.query('UPDATE sessions SET created_at = ? WHERE user_id = ?', [
      new Date(Date.now() - 11 * 60 * 1000),
      customer.id,
    ]);
    const res = await erase(cookie);
    expect(res.status).toBe(403);
    expect(bodyOf(res).error.code).toBe('recent_signin_required');
    expect(received).toHaveLength(0);
    expect((await userRow(customer.id))['email']).toBe(customer.email);
    expect((await request(app()).get(ME).set('Cookie', cookie)).status).toBe(200);
  });

  it.each([
    ['customers answers an error', () => (answer = { status: 500, body: {} })],
    [
      'customers answers something that is not a request',
      () => (answer = { status: 200, body: { nope: true } }),
    ],
  ])('answers 502 erasure_unavailable and changes nothing when %s', async (_name, setup) => {
    const customer = await seedCustomer();
    const cookie = await signIn(customer.email);
    setup();
    const res = await erase(cookie);
    expect(res.status).toBe(502);
    expect(bodyOf(res).error.code).toBe('erasure_unavailable');
    expect((await userRow(customer.id))['email']).toBe(customer.email);
    expect((await request(app()).get(ME).set('Cookie', cookie)).status).toBe(200);
  });

  it('answers 502 when customers cannot be reached or identity has no client for it', async () => {
    const customer = await seedCustomer();
    const cookie = await signIn(customer.email);
    expect((await erase(cookie, clients, 'http://127.0.0.1:9')).status).toBe(502);
    expect((await erase(cookie, [])).status).toBe(502);
    expect((await userRow(customer.id))['email']).toBe(customer.email);
  });

  it('refuses a call without the CSRF pair, without a session and with a staff session', async () => {
    const cookie = await signIn((await seedCustomer()).email);
    expect((await request(app()).delete(ME).set('Cookie', cookie)).status).toBe(403);
    expect((await erase('')).status).toBe(401);
    const staff = await request(app())
      .post('/api/v1/staff/auth/login')
      .use(loginCsrf())
      .send({ email: 'encargado@example.com', password: PASSWORD });
    expect(
      (
        await erase(
          `${baseEnv.COOKIE_NAME_PREFIX}bp_s_at=${cookieValue(staff, `${baseEnv.COOKIE_NAME_PREFIX}bp_s_at`)}`,
        )
      ).status,
    ).toBe(401);
    expect(received).toHaveLength(0);
  });
});

describe('GET /internal/customers/{id}', () => {
  const asService = async (scope: string, id: string): Promise<request.Test> => {
    const issued = await request(app())
      .post('/internal/oauth/token')
      .type('form')
      .send({
        grant_type: 'client_credentials',
        client_id: 'customers',
        client_secret: READ_SECRET,
        scope,
      });
    return request(app())
      .get(`/internal/customers/${id}`)
      .set('Authorization', `Bearer ${bodyOf(issued).access_token}`);
  };

  it('answers the profile to a service token with customers.read', async () => {
    const customer = await seedCustomer();
    const res = await asService('customers.read', customer.id);
    expect(res.status).toBe(200);
    expect(res.body).toEqual({
      id: customer.id,
      email: customer.email,
      display_name: 'Ana Pérez',
      phone: '+34986123456',
      locale: 'es',
    });
    expect(res.headers['cache-control']).toBe('no-store');
  });

  it('answers 404 for an unknown account and for an erased one', async () => {
    expect((await await asService('customers.read', randomUUID())).status).toBe(404);
    const customer = await seedCustomer();
    await erase(await signIn(customer.email));
    expect((await asService('customers.read', customer.id)).status).toBe(404);
  });

  it('refuses a token without the scope, a staff cookie and a call without a token', async () => {
    const customer = await seedCustomer();
    const wrong = await request(app())
      .post('/internal/oauth/token')
      .type('form')
      .send({
        grant_type: 'client_credentials',
        client_id: 'identity',
        client_secret: IDENTITY_SECRET,
        scope: 'customers.erase',
      });
    const other = await request(app())
      .get(`/internal/customers/${customer.id}`)
      .set('Authorization', `Bearer ${bodyOf(wrong).access_token}`);
    expect(other.status).toBe(403);
    expect((await request(app()).get(`/internal/customers/${customer.id}`)).status).toBe(401);
    expect(
      (
        await request(app())
          .get(`/internal/customers/${customer.id}`)
          .set('Authorization', 'Bearer nope')
      ).status,
    ).toBe(401);
    const staff = await request(app())
      .post('/api/v1/staff/auth/login')
      .use(loginCsrf())
      .send({ email: 'encargado@example.com', password: PASSWORD });
    const staffToken = cookieValue(staff, `${baseEnv.COOKIE_NAME_PREFIX}bp_s_at`);
    expect(
      (
        await request(app())
          .get(`/internal/customers/${customer.id}`)
          .set('Authorization', `Bearer ${staffToken}`)
      ).status,
    ).toBe(401);
  });
});
