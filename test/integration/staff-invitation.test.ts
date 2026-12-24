import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import request from 'supertest';
import argon2 from 'argon2';
import { createHash, randomUUID } from 'node:crypto';
import { Writable } from 'node:stream';
import type { RowDataPacket } from 'mysql2';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import type { Mailer, MailMessage } from '../../src/mail/mailer.js';
import { runMigrations } from '../helpers/migrate.js';
import { seedLoginFixtures, clearLoginFixtures, VENUE_ID } from '../helpers/login-fixtures.js';
import { loginCsrf } from '../helpers/login-csrf.js';

class CapturingMailer implements Mailer {
  readonly sent: MailMessage[] = [];

  async send(message: MailMessage): Promise<void> {
    await Promise.resolve();
    this.sent.push(message);
  }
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
const OWNER_EMAIL = 'encargado@example.com';
const FLOOR_EMAIL = 'sala-invite@example.com';
const INVITEE_EMAIL = 'nueva-persona@example.com';
const ORIGIN = 'http://127.0.0.1:5283';
const LOGIN = '/api/v1/staff/auth/login';
const INVITE = '/api/v1/staff';
const ACCEPT = '/api/v1/staff/auth/invite/accept';

let pool: DbPool;
let floorRoleId: string;

const makeApp = (): ReturnType<typeof createApp> =>
  createApp({ env: { ...env, CORS_ORIGINS: [ORIGIN] }, logger, pool, mailer });

function sha256(value: string): Buffer {
  return createHash('sha256').update(value, 'utf8').digest();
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

async function clearInvitees(emails = [INVITEE_EMAIL, FLOOR_EMAIL]): Promise<void> {
  const users = `SELECT id FROM users WHERE email IN (${emails.map(() => '?').join(', ')})`;
  const staff = `SELECT id FROM staff_members WHERE user_id IN (${users})`;
  await pool.query(`DELETE FROM staff_invitations WHERE staff_id IN (${staff})`, emails);
  await pool.query(
    `DELETE FROM refresh_tokens WHERE session_id IN (SELECT id FROM sessions WHERE user_id IN (${users}))`,
    emails,
  );
  await pool.query(`DELETE FROM sessions WHERE user_id IN (${users})`, emails);
  await pool.query(`DELETE FROM staff_pins WHERE staff_id IN (${staff})`, emails);
  await pool.query(`DELETE FROM staff_members WHERE user_id IN (${users})`, emails);
  await pool.query(
    `DELETE FROM users WHERE email IN (${emails.map(() => '?').join(', ')})`,
    emails,
  );
}

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
  await clearInvitees();

  const [roles] = await pool.query<RowDataPacket[]>(`SELECT id FROM roles WHERE \`key\` = 'floor'`);
  floorRoleId = String(roles[0]?.id);
  const userId = randomUUID();
  await pool.query(
    `INSERT INTO users (id, email, password_hash, display_name, kind) VALUES (?, ?, ?, 'Sala', 'staff')`,
    [userId, FLOOR_EMAIL, await argon2.hash(PASSWORD)],
  );
  await pool.query(
    `INSERT INTO staff_members (id, venue_id, user_id, role_id, display_name, is_active)
     VALUES (?, ?, ?, ?, 'Sala', 1)`,
    [randomUUID(), VENUE_ID, userId, floorRoleId],
  );
});

afterAll(async () => {
  await clearInvitees();
  await clearLoginFixtures(pool);
  await pool.end();
});

interface Session {
  access: string;
  csrf: string;
}

async function login(email: string): Promise<Session> {
  const res = await request(makeApp())
    .post(LOGIN)
    .use(loginCsrf())
    .send({ email, password: PASSWORD });
  const lines = setCookies(res);
  return { access: cookieValue(lines, 'bp_s_at'), csrf: cookieValue(lines, 'bp_csrf') };
}

function invite(session: Session | null, body: unknown, withCsrf = true): request.Test {
  const req = request(makeApp()).post(INVITE).set('Origin', ORIGIN);
  const cookies: string[] = [];
  if (session !== null) cookies.push(`bp_s_at=${session.access}`);
  if (session !== null && withCsrf) {
    cookies.push(`bp_csrf=${session.csrf}`);
    req.set('X-CSRF-Token', session.csrf);
  }
  return req.set('Cookie', cookies.join('; ')).send(body as object);
}

function accept(body: unknown): request.Test {
  return request(makeApp())
    .post(ACCEPT)
    .set('Origin', ORIGIN)
    .set('X-CSRF-Token', 'accept-csrf')
    .set('Cookie', 'bp_csrf=accept-csrf')
    .send(body as object);
}

function lastToken(): string {
  const message = mailer.sent[mailer.sent.length - 1];
  const match = /#token=([A-Za-z0-9_-]{43})/.exec(message?.variables['link'] ?? '');
  if (!match?.[1]) throw new Error('no invitation link was sent');
  return match[1];
}

async function inviteNewPerson(email = INVITEE_EMAIL, reset = true): Promise<string> {
  if (reset) await clearInvitees([email]);
  const owner = await login(OWNER_EMAIL);
  const res = await invite(owner, { display_name: 'Nueva', email, role_id: floorRoleId });
  expect(res.status).toBe(201);
  return lastToken();
}

async function count(sql: string, params: unknown[]): Promise<number> {
  const [rows] = await pool.query<RowDataPacket[]>(sql, params);
  return Number(rows[0]?.n);
}

describe('POST /api/v1/staff', () => {
  it('creates an inactive person, stores only the token hash and emails the link', async () => {
    await clearInvitees();
    await pool.query(
      `INSERT INTO users (id, email, password_hash, display_name, kind) VALUES (?, ?, ?, 'Sala', 'staff')`,
      [randomUUID(), FLOOR_EMAIL, await argon2.hash(PASSWORD)],
    );
    const [floorUser] = await pool.query<RowDataPacket[]>(`SELECT id FROM users WHERE email = ?`, [
      FLOOR_EMAIL,
    ]);
    await pool.query(
      `INSERT INTO staff_members (id, venue_id, user_id, role_id, display_name, is_active)
       VALUES (?, ?, ?, ?, 'Sala', 1)`,
      [randomUUID(), VENUE_ID, String(floorUser[0]?.id), floorRoleId],
    );
    mailer.sent.length = 0;
    const owner = await login(OWNER_EMAIL);
    const before = await count(`SELECT COUNT(*) AS n FROM outbox WHERE type = 'staff.invited'`, []);

    const res = await invite(owner, {
      display_name: 'Nueva',
      email: 'Nueva-Persona@Example.com',
      role_id: floorRoleId,
    });

    expect(res.status).toBe(201);
    const body = res.body as { staff_id: string; expires_at: string };
    const hours = (new Date(body.expires_at).getTime() - Date.now()) / 3_600_000;
    expect(hours).toBeGreaterThan(47.9);
    expect(hours).toBeLessThanOrEqual(48);
    const [members] = await pool.query<RowDataPacket[]>(
      `SELECT is_active FROM staff_members WHERE id = ?`,
      [body.staff_id],
    );
    expect(members[0]?.is_active).toBe(0);
    expect(mailer.sent).toHaveLength(1);
    expect(mailer.sent[0]?.to).toBe(INVITEE_EMAIL);
    expect(
      await count(`SELECT COUNT(*) AS n FROM staff_invitations WHERE token_hash = ?`, [
        sha256(lastToken()),
      ]),
    ).toBe(1);
    expect(await count(`SELECT COUNT(*) AS n FROM outbox WHERE type = 'staff.invited'`, [])).toBe(
      before + 1,
    );
  });

  it('answers 403 for a floor person and 401 without a session [SEC]', async () => {
    const floor = await login(FLOOR_EMAIL);
    const body = { display_name: 'X', email: 'x@example.com', role_id: floorRoleId };

    expect((await invite(floor, body)).status).toBe(403);
    const noSession = await request(makeApp())
      .post(INVITE)
      .set('Origin', ORIGIN)
      .set('Cookie', 'bp_csrf=no-session')
      .set('X-CSRF-Token', 'no-session')
      .send(body);
    expect(noSession.status).toBe(401);
  });

  it('answers 403 without the CSRF header [SEC]', async () => {
    const owner = await login(OWNER_EMAIL);
    const res = await invite(
      owner,
      { display_name: 'X', email: 'x@example.com', role_id: floorRoleId },
      false,
    );
    expect(res.status).toBe(403);
  });

  it('answers 400 for a malformed body, 422 for an unknown role and 409 for someone with access', async () => {
    const owner = await login(OWNER_EMAIL);

    expect((await invite(owner, { display_name: '', email: 'x' })).status).toBe(400);
    const unknownRole = await invite(owner, {
      display_name: 'X',
      email: 'x@example.com',
      role_id: randomUUID(),
    });
    expect(unknownRole.status).toBe(422);
    expect((unknownRole.body as { error: { code: string } }).error.code).toBe('role_not_found');
    const existing = await invite(owner, {
      display_name: 'Encargado',
      email: OWNER_EMAIL,
      role_id: floorRoleId,
    });
    expect(existing.status).toBe(409);
    expect((existing.body as { error: { code: string } }).error.code).toBe('already_staff');
  });

  it('re-inviting a pending person keeps one membership and kills the old link', async () => {
    const first = await inviteNewPerson();
    const second = await inviteNewPerson(INVITEE_EMAIL, false);

    expect(second).not.toBe(first);
    expect(
      await count(
        `SELECT COUNT(*) AS n FROM staff_members sm JOIN users u ON u.id = sm.user_id WHERE u.email = ?`,
        [INVITEE_EMAIL],
      ),
    ).toBe(1);
    const old = await accept({ token: first, password: NEW_PASSWORD, pin: '4826' });
    expect(old.status).toBe(410);
  });
});

describe('POST /api/v1/staff/auth/invite/accept', () => {
  it('activates the person, sets password and PIN, and signs them in once', async () => {
    const token = await inviteNewPerson();

    const res = await accept({ token, password: NEW_PASSWORD, pin: '4826' });

    expect(res.status).toBe(200);
    expect(res.headers['cache-control']).toBe('no-store');
    expect(cookieValue(setCookies(res), 'bp_s_at')).not.toBe('');
    expect(res.body).toMatchObject({ user: { email: INVITEE_EMAIL } });
    expect(
      await count(
        `SELECT COUNT(*) AS n FROM staff_members sm JOIN users u ON u.id = sm.user_id
          WHERE u.email = ? AND sm.is_active = 1`,
        [INVITEE_EMAIL],
      ),
    ).toBe(1);
    expect(
      await count(
        `SELECT COUNT(*) AS n FROM staff_pins WHERE staff_id IN
          (SELECT sm.id FROM staff_members sm JOIN users u ON u.id = sm.user_id WHERE u.email = ?)`,
        [INVITEE_EMAIL],
      ),
    ).toBe(1);
    expect(
      await count(
        `SELECT COUNT(*) AS n FROM outbox WHERE type = 'staff.signed_in'
          AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.data.method')) = 'invite'`,
        [],
      ),
    ).toBeGreaterThan(0);

    const again = await accept({ token, password: NEW_PASSWORD, pin: '4826' });
    expect(again.status).toBe(410);
    const relogin = await request(makeApp())
      .post(LOGIN)
      .use(loginCsrf())
      .send({ email: INVITEE_EMAIL, password: NEW_PASSWORD });
    expect(relogin.status).toBe(200);
  });

  it('lets only one of two simultaneous accepts win', async () => {
    const token = await inviteNewPerson();

    const results = await Promise.all([
      accept({ token, password: NEW_PASSWORD, pin: '4826' }),
      accept({ token, password: NEW_PASSWORD, pin: '4826' }),
    ]);

    expect(results.map((r) => r.status).sort()).toEqual([200, 410]);
  });

  it('answers 410 for an expired link', async () => {
    const token = await inviteNewPerson();
    await pool.query(`UPDATE staff_invitations SET expires_at = ? WHERE token_hash = ?`, [
      new Date(Date.now() - 1000),
      sha256(token),
    ]);

    const res = await accept({ token, password: NEW_PASSWORD, pin: '4826' });

    expect(res.status).toBe(410);
    expect((res.body as { error: { code: string } }).error.code).toBe('link_expired');
  });

  it('answers 400 for a malformed or unknown token', async () => {
    const malformed = await accept({ token: 'short', password: NEW_PASSWORD, pin: '4826' });
    const unknown = await accept({ token: 'A'.repeat(43), password: NEW_PASSWORD, pin: '4826' });

    expect(malformed.status).toBe(400);
    expect((malformed.body as { error: { code: string } }).error.code).toBe('invalid_link');
    expect(unknown.status).toBe(400);
  });

  it('answers 422 for a weak password or a weak PIN and keeps the link usable', async () => {
    const token = await inviteNewPerson();

    const weakPassword = await accept({ token, password: 'short', pin: '4826' });
    const weakPin = await accept({ token, password: NEW_PASSWORD, pin: '1111' });

    expect(weakPassword.status).toBe(422);
    expect((weakPassword.body as { error: { code: string } }).error.code).toBe('weak_password');
    expect(weakPin.status).toBe(422);
    expect((weakPin.body as { error: { code: string } }).error.code).toBe('weak_pin');
    expect((await accept({ token, password: NEW_PASSWORD, pin: '4826' })).status).toBe(200);
  });

  it('answers 400 for a malformed body', async () => {
    const res = await accept({ token: 'x' });
    expect(res.status).toBe(400);
    expect((res.body as { error: { code: string } }).error.code).toBe('validation_error');
  });

  it('answers 403 without the CSRF header [SEC]', async () => {
    const res = await request(makeApp())
      .post(ACCEPT)
      .set('Origin', ORIGIN)
      .send({ token: 'A'.repeat(43), password: NEW_PASSWORD, pin: '4826' });
    expect(res.status).toBe(403);
  });
});
