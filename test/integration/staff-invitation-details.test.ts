import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import request from 'supertest';
import { randomUUID } from 'node:crypto';
import { Writable } from 'node:stream';
import type { RowDataPacket } from 'mysql2';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { ROLE_IDS } from '../../src/db/seed/reference-data.js';
import type { Mailer, MailMessage } from '../../src/mail/mailer.js';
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
  send: (message) => {
    sent.push(message);
    return Promise.resolve();
  },
};
const PASSWORD = 'Str0ng!Pass#1';
const NEW_PASSWORD = 'Another!Str0ng#7';
const OWNER_EMAIL = 'encargado@example.com';
const INVITEE_EMAIL = 'invite-details@example.com';
const ORIGIN = 'http://127.0.0.1:5283';
const DETAILS = '/api/v1/staff/auth/invite/details';
const ACCEPT = '/api/v1/staff/auth/invite/accept';

let pool: DbPool;

const makeApp = (): ReturnType<typeof createApp> =>
  createApp({ env: { ...env, CORS_ORIGINS: [ORIGIN] }, logger, pool, mailer });

function lines(res: { headers: Record<string, unknown> }): string[] {
  const raw: unknown = res.headers['set-cookie'];
  return Array.isArray(raw) ? raw.filter((v): v is string => typeof v === 'string') : [];
}

function value(all: string[], name: string): string {
  const line = all.find((l) => l.startsWith(`${name}=`)) ?? '';
  return line.slice(name.length + 1).split(';')[0] ?? '';
}

async function rows(sql: string, params: unknown[] = []): Promise<RowDataPacket[]> {
  const [result] = await pool.query<RowDataPacket[]>(sql, params);
  return result;
}

async function clean(): Promise<void> {
  const users = `SELECT id FROM users WHERE email = ?`;
  const staff = `SELECT id FROM staff_members WHERE user_id IN (${users})`;
  await pool.query(`DELETE FROM staff_invitations WHERE staff_id IN (${staff})`, [INVITEE_EMAIL]);
  await pool.query(
    `DELETE FROM refresh_tokens WHERE session_id IN (SELECT id FROM sessions WHERE user_id IN (${users}))`,
    [INVITEE_EMAIL],
  );
  await pool.query(`DELETE FROM sessions WHERE user_id IN (${users})`, [INVITEE_EMAIL]);
  await pool.query(`DELETE FROM staff_pins WHERE staff_id IN (${staff})`, [INVITEE_EMAIL]);
  await pool.query(`DELETE FROM staff_members WHERE user_id IN (${users})`, [INVITEE_EMAIL]);
  await pool.query(`DELETE FROM users WHERE email = ?`, [INVITEE_EMAIL]);
}

async function inviteAsOwner(): Promise<string> {
  await clean();
  const res = await request(makeApp())
    .post('/api/v1/staff/auth/login')
    .use(loginCsrf())
    .send({ email: OWNER_EMAIL, password: PASSWORD });
  const all = lines(res);
  const access = value(all, 'bp_s_at');
  const csrf = value(all, 'bp_csrf');
  const invited = await request(makeApp())
    .post('/api/v1/staff')
    .set('Origin', ORIGIN)
    .set('X-CSRF-Token', csrf)
    .set('Cookie', `bp_s_at=${access}; bp_csrf=${csrf}`)
    .send({ display_name: 'Nueva Persona', email: INVITEE_EMAIL, role_id: ROLE_IDS.floor });
  expect(invited.status).toBe(201);
  const match = /#token=([A-Za-z0-9_-]{43})/.exec(sent[sent.length - 1]?.variables['link'] ?? '');
  return match?.[1] ?? '';
}

function post(path: string, body: object): request.Test {
  return request(makeApp())
    .post(path)
    .set('Origin', ORIGIN)
    .set('X-CSRF-Token', 'details-csrf')
    .set('Cookie', 'bp_csrf=details-csrf')
    .send(body);
}

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
});

afterAll(async () => {
  await clean();
  await clearLoginFixtures(pool);
  await pool.end();
});

describe('POST /api/v1/staff/auth/invite/details', () => {
  it('shows who was invited, to which role, by whom and until when', async () => {
    const token = await inviteAsOwner();
    const ownerName = String(
      (
        await rows(
          `SELECT display_name FROM staff_members WHERE user_id = (SELECT id FROM users WHERE email = ?)`,
          [OWNER_EMAIL],
        )
      )[0]?.display_name,
    );
    const res = await post(DETAILS, { token });
    expect(res.status).toBe(200);
    expect(res.headers['cache-control']).toBe('no-store');
    expect(res.body).toEqual({
      state: 'open',
      display_name: 'Nueva Persona',
      email: INVITEE_EMAIL,
      role_name: expect.any(String) as string,
      invited_by_name: ownerName,
      sent_at: expect.any(String) as string,
      expires_at: expect.any(String) as string,
    });
  });

  it('reports an expired invitation with the same details', async () => {
    const token = await inviteAsOwner();
    await pool.query(`UPDATE staff_invitations SET expires_at = DATE_SUB(NOW(3), INTERVAL 1 HOUR)`);
    const res = await post(DETAILS, { token });
    expect(res.status).toBe(200);
    expect((res.body as { state: string }).state).toBe('expired');
    expect((res.body as { email: string }).email).toBe(INVITEE_EMAIL);
  });

  it('reports a used invitation', async () => {
    const token = await inviteAsOwner();
    await pool.query(`UPDATE staff_invitations SET used_at = NOW(3)`);
    const res = await post(DETAILS, { token });
    expect((res.body as { state: string }).state).toBe('used');
  });

  it('answers 400 invalid_link for an unknown or malformed token without details', async () => {
    for (const token of ['a'.repeat(43), 'short', '']) {
      const res = await post(DETAILS, { token });
      expect(res.status).toBe(400);
      expect(res.body).toEqual({ error: { code: 'invalid_link', message: 'Link is not valid' } });
    }
  });

  it('answers 400 validation_error when the token is missing', async () => {
    const res = await post(DETAILS, {});
    expect(res.status).toBe(400);
    expect(res.body).toEqual({
      error: { code: 'validation_error', message: 'send the invitation token as a string' },
    });
  });

  it('requires the CSRF header like every state-changing route', async () => {
    const res = await request(makeApp()).post(DETAILS).set('Origin', ORIGIN).send({ token: 'a' });
    expect(res.status).toBe(403);
  });
});

describe('POST /api/v1/staff/auth/invite/accept with a name', () => {
  it('stores the chosen display name on the person', async () => {
    const token = await inviteAsOwner();
    const res = await post(ACCEPT, {
      token,
      password: NEW_PASSWORD,
      pin: '7391',
      display_name: 'Marta R.',
    });
    expect(res.status).toBe(200);
    const [staff] = await rows(
      `SELECT sm.display_name AS staff_name, u.display_name AS user_name FROM staff_members sm JOIN users u ON u.id = sm.user_id WHERE u.email = ?`,
      [INVITEE_EMAIL],
    );
    expect(staff?.staff_name).toBe('Marta R.');
    expect(staff?.user_name).toBe('Marta R.');
  });

  it('keeps the invited name when none is sent', async () => {
    const token = await inviteAsOwner();
    const res = await post(ACCEPT, { token, password: NEW_PASSWORD, pin: '7391' });
    expect(res.status).toBe(200);
    const [staff] = await rows(
      `SELECT sm.display_name AS staff_name FROM staff_members sm JOIN users u ON u.id = sm.user_id WHERE u.email = ?`,
      [INVITEE_EMAIL],
    );
    expect(staff?.staff_name).toBe('Nueva Persona');
  });

  it('refuses an empty or oversized name', async () => {
    const token = await inviteAsOwner();
    for (const display_name of ['', 'x'.repeat(81)]) {
      const res = await post(ACCEPT, { token, password: NEW_PASSWORD, pin: '7391', display_name });
      expect(res.status).toBe(400);
    }
    expect(randomUUID()).toBeTruthy();
  });
});
