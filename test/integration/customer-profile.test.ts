import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import argon2 from 'argon2';
import { createHash, randomUUID } from 'node:crypto';
import { Writable } from 'node:stream';
import type { RowDataPacket } from 'mysql2';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import type { MailMessage, Mailer } from '../../src/mail/mailer.js';
import { runMigrations } from '../helpers/migrate.js';
import { seedLoginFixtures, clearLoginFixtures } from '../helpers/login-fixtures.js';
import { loginCsrf } from '../helpers/login-csrf.js';

const env = parseEnv(process.env);
const logger = createLogger(
  'silent',
  new Writable({
    write: (_c, _e, cb) => {
      cb();
    },
  }),
);
const sent: MailMessage[] = [];
const mailer: Mailer = {
  send: (message): Promise<void> => {
    sent.push(message);
    return Promise.resolve();
  },
};
const PASSWORD = 'Str0ng!Pass#1';
const ACCESS_COOKIE = `${env.COOKIE_NAME_PREFIX}bp_c_at`;
const STAFF_ACCESS_COOKIE = `${env.COOKIE_NAME_PREFIX}bp_s_at`;
const ME = '/api/v1/me';
const CONFIRM = '/api/v1/me/email/confirm';
const ORIGIN = 'http://127.0.0.1:5283';

let pool: DbPool;
const app = (): ReturnType<typeof createApp> =>
  createApp({ env: { ...env, CORS_ORIGINS: [ORIGIN] }, logger, pool, mailer });

function cookieValue(res: { headers: Record<string, unknown> }, name: string): string {
  const raw = res.headers['set-cookie'];
  const lines = Array.isArray(raw) ? (raw as string[]) : [];
  const line = lines.find((l) => l.startsWith(`${name}=`));
  return line === undefined ? '' : (line.slice(name.length + 1).split(';')[0] ?? '');
}

async function seedCustomer(): Promise<{ id: string; email: string }> {
  const customer = { id: randomUUID(), email: `customer-test-${randomUUID()}@example.com` };
  await pool.query(
    `INSERT INTO users (id, email, password_hash, display_name, kind) VALUES (?, ?, ?, 'Cliente Prueba', 'customer')`,
    [customer.id, customer.email, await argon2.hash(PASSWORD)],
  );
  return customer;
}

async function signIn(email: string): Promise<string> {
  const res = await request(app())
    .post('/api/v1/auth/login')
    .use(loginCsrf())
    .send({ email, password: PASSWORD });
  expect(res.status).toBe(200);
  return `${ACCESS_COOKIE}=${cookieValue(res, ACCESS_COOKIE)}`;
}

const patch = (cookie: string, body: object): request.Test =>
  request(app()).patch(ME).use(loginCsrf(cookie)).send(body);

interface Body {
  email: string;
  phone: string | null;
  display_name: string;
  error: { code: string };
}

const bodyOf = (res: { body: unknown }): Body => res.body as Body;

const tokenOf = (message: MailMessage | undefined): string =>
  /#token=([A-Za-z0-9_-]+)/.exec(message?.variables['link'] ?? '')?.[1] ?? '';

async function rows<T extends RowDataPacket>(sql: string, params: unknown[] = []): Promise<T[]> {
  const [result] = await pool.query<T[]>(sql, params);
  return result;
}

async function removeFixtures(): Promise<void> {
  const users = `SELECT id FROM users WHERE email LIKE 'customer-test-%' OR email LIKE 'nuevo-test-%'`;
  await pool.query(`DELETE FROM customer_email_changes WHERE user_id IN (${users})`);
  await pool.query(
    `DELETE FROM refresh_tokens WHERE session_id IN (SELECT id FROM sessions WHERE user_id IN (${users}))`,
  );
  await pool.query(`DELETE FROM sessions WHERE user_id IN (${users})`);
  await pool.query(
    `DELETE FROM users WHERE email LIKE 'customer-test-%' OR email LIKE 'nuevo-test-%'`,
  );
}

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
  await removeFixtures();
});

beforeEach(async () => {
  sent.length = 0;
  await pool.query('DELETE FROM auth_attempts');
});

afterAll(async () => {
  await removeFixtures();
  await clearLoginFixtures(pool);
  await pool.end();
});

describe('PATCH /api/v1/me', () => {
  it('saves the name and the phone at once and shows the phone on GET /me', async () => {
    const customer = await seedCustomer();
    const cookie = await signIn(customer.email);
    const res = await patch(cookie, { display_name: 'Ana Pérez', phone: '+34 986 123 456' });
    expect(res.status).toBe(200);
    expect(res.body).toEqual({
      id: customer.id,
      email: customer.email,
      display_name: 'Ana Pérez',
      phone: '+34986123456',
      locale: 'es',
    });
    const read = await request(app()).get(ME).set('Cookie', cookie);
    expect(bodyOf(read).phone).toBe('+34986123456');
    expect(sent).toHaveLength(0);
  });

  it('removes the phone with null and changes one field without touching the other', async () => {
    const cookie = await signIn((await seedCustomer()).email);
    await patch(cookie, { phone: '+34986123456' });
    const named = await patch(cookie, { display_name: 'Luis' });
    expect(named.body).toMatchObject({ display_name: 'Luis', phone: '+34986123456' });
    expect(bodyOf(await patch(cookie, { phone: null })).phone).toBeNull();
  });

  it.each([
    ['no field', {}],
    ['an unknown field', { role: 'owner' }],
    ['an empty name', { display_name: '   ' }],
    ['a phone that is not E.164', { phone: '986123456' }],
    ['an email that is not an email', { email: 'nope' }],
  ])('refuses %s with 400 validation_error', async (_name, body) => {
    const cookie = await signIn((await seedCustomer()).email);
    const res = await patch(cookie, body);
    expect(res.status).toBe(400);
    expect(bodyOf(res).error.code).toBe('validation_error');
  });

  it('refuses a write without the CSRF pair, a staff token and no session', async () => {
    const cookie = await signIn((await seedCustomer()).email);
    expect(
      (await request(app()).patch(ME).set('Cookie', cookie).send({ display_name: 'X' })).status,
    ).toBe(403);
    const staff = await request(app())
      .post('/api/v1/staff/auth/login')
      .use(loginCsrf())
      .send({ email: 'encargado@example.com', password: PASSWORD });
    const staffCookie = `${STAFF_ACCESS_COOKIE}=${cookieValue(staff, STAFF_ACCESS_COOKIE)}`;
    expect((await patch(staffCookie, { display_name: 'X' })).status).toBe(401);
    expect((await patch('', { display_name: 'X' })).status).toBe(401);
  });
});

describe('changing the email', () => {
  it('answers 202, keeps the old email and mails a single-use link to the new one', async () => {
    const customer = await seedCustomer();
    const cookie = await signIn(customer.email);
    const newEmail = `nuevo-test-${randomUUID()}@example.com`;
    const res = await patch(cookie, { display_name: 'Ana', email: newEmail.toUpperCase() });
    expect(res.status).toBe(202);
    expect(res.body).toEqual({ status: 'pending_confirmation', pending_email: newEmail });
    expect(sent).toHaveLength(1);
    expect(sent[0]?.to).toBe(newEmail);
    const token = tokenOf(sent[0]);
    expect(token).toHaveLength(43);
    const user = await rows<RowDataPacket>('SELECT email, display_name FROM users WHERE id = ?', [
      customer.id,
    ]);
    expect(user[0]).toMatchObject({ email: customer.email, display_name: 'Ana' });
    const stored = await rows<RowDataPacket>(
      'SELECT token_hash FROM customer_email_changes WHERE user_id = ?',
      [customer.id],
    );
    expect(
      Buffer.from(stored[0]?.['token_hash'] as Buffer).equals(
        createHash('sha256').update(token).digest(),
      ),
    ).toBe(true);

    const confirmed = await request(app()).post(CONFIRM).send({ token });
    expect(confirmed.status).toBe(200);
    expect(bodyOf(confirmed).email).toBe(newEmail);
    expect(
      (await rows<RowDataPacket>('SELECT email FROM users WHERE id = ?', [customer.id]))[0]?.[
        'email'
      ],
    ).toBe(newEmail);
    expect((await request(app()).post(CONFIRM).send({ token })).status).toBe(400);
  });

  it('keeps only the newest link of an account', async () => {
    const cookie = await signIn((await seedCustomer()).email);
    await patch(cookie, { email: `nuevo-test-${randomUUID()}@example.com` });
    await patch(cookie, { email: `nuevo-test-${randomUUID()}@example.com` });
    expect(
      (
        await request(app())
          .post(CONFIRM)
          .send({ token: tokenOf(sent[0]) })
      ).status,
    ).toBe(400);
    expect(
      (
        await request(app())
          .post(CONFIRM)
          .send({ token: tokenOf(sent[1]) })
      ).status,
    ).toBe(200);
  });

  it('writes in Galician for a Galician account', async () => {
    const customer = await seedCustomer();
    await pool.query("UPDATE users SET locale = 'gl' WHERE id = ?", [customer.id]);
    await patch(await signIn(customer.email), { email: `nuevo-test-${randomUUID()}@example.com` });
    expect(sent[0]).toMatchObject({ template: 'customer_email_change', locale: 'gl' });
  });

  it('does nothing for the email the account already has', async () => {
    const customer = await seedCustomer();
    const res = await patch(await signIn(customer.email), { email: customer.email.toUpperCase() });
    expect(res.status).toBe(200);
    expect(sent).toHaveLength(0);
  });

  it('answers 409 email_taken when another account uses it, before any mail', async () => {
    const other = await seedCustomer();
    const res = await patch(await signIn((await seedCustomer()).email), { email: other.email });
    expect(res.status).toBe(409);
    expect(bodyOf(res).error.code).toBe('email_taken');
    expect(sent).toHaveLength(0);
  });

  it('answers 409 email_taken at the link when another account took the address meanwhile', async () => {
    const cookie = await signIn((await seedCustomer()).email);
    const newEmail = `nuevo-test-${randomUUID()}@example.com`;
    await patch(cookie, { email: newEmail });
    await pool.query(
      `INSERT INTO users (id, email, display_name, kind) VALUES (?, ?, 'Otro', 'customer')`,
      [randomUUID(), newEmail],
    );
    const res = await request(app())
      .post(CONFIRM)
      .send({ token: tokenOf(sent[0]) });
    expect(res.status).toBe(409);
    expect(bodyOf(res).error.code).toBe('email_taken');
  });

  it.each([
    ['a token that is not the right shape', { token: 'abc' }],
    ['a token nobody was given', { token: 'a'.repeat(43) }],
    ['no token', {}],
  ])('refuses %s with 400 invalid_token', async (_name, body) => {
    const res = await request(app()).post(CONFIRM).send(body);
    expect(res.status).toBe(400);
    expect(bodyOf(res).error.code).toBe('invalid_token');
  });

  it('refuses an expired link', async () => {
    const customer = await seedCustomer();
    await patch(await signIn(customer.email), { email: `nuevo-test-${randomUUID()}@example.com` });
    await pool.query('UPDATE customer_email_changes SET expires_at = ? WHERE user_id = ?', [
      new Date(Date.now() - 1000),
      customer.id,
    ]);
    expect(
      (
        await request(app())
          .post(CONFIRM)
          .send({ token: tokenOf(sent[0]) })
      ).status,
    ).toBe(400);
  });
});
