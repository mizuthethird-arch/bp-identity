import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import request from 'supertest';
import argon2 from 'argon2';
import { randomUUID } from 'node:crypto';
import { Writable } from 'node:stream';
import type { RowDataPacket } from 'mysql2';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { ROLE_IDS } from '../../src/db/seed/reference-data.js';
import type { Mailer } from '../../src/mail/mailer.js';
import { runMigrations } from '../helpers/migrate.js';
import { seedLoginFixtures, clearLoginFixtures, VENUE_ID } from '../helpers/login-fixtures.js';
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
const mailer: Mailer = { send: () => Promise.resolve() };
const PASSWORD = 'Str0ng!Pass#1';
const OWNER_EMAIL = 'encargado@example.com';
const ORIGIN = 'http://127.0.0.1:5283';
const FLOOR_EMAIL = 'invite-escalation-floor@example.com';
const INVITEE_EMAIL = 'invite-escalation-new@example.com';
const OTHER_VENUE = randomUUID();
const OTHER_ROLE = randomUUID();

let pool: DbPool;
let grantedStaffManage = false;

const makeApp = (): ReturnType<typeof createApp> =>
  createApp({ env: { ...env, CORS_ORIGINS: [ORIGIN] }, logger, pool, mailer });

function cookiesOf(res: { headers: Record<string, unknown> }): string[] {
  const raw = res.headers['set-cookie'];
  return Array.isArray(raw) ? raw.filter((v): v is string => typeof v === 'string') : [];
}

function valueOf(lines: string[], name: string): string {
  const line = lines.find((l) => l.startsWith(`${name}=`));
  return line === undefined ? '' : (line.slice(name.length + 1).split(';')[0] ?? '');
}

async function login(email: string): Promise<{ access: string; csrf: string }> {
  const res = await request(makeApp())
    .post('/api/v1/staff/auth/login')
    .use(loginCsrf())
    .send({ email, password: PASSWORD });
  const lines = cookiesOf(res);
  return { access: valueOf(lines, 'bp_s_at'), csrf: valueOf(lines, 'bp_csrf') };
}

function invite(session: { access: string; csrf: string }, roleId: string): request.Test {
  return request(makeApp())
    .post('/api/v1/staff')
    .set('Origin', ORIGIN)
    .set('X-CSRF-Token', session.csrf)
    .set('Cookie', `bp_s_at=${session.access}; bp_csrf=${session.csrf}`)
    .send({ display_name: 'Nueva', email: INVITEE_EMAIL, role_id: roleId });
}

async function inviteeCount(): Promise<number> {
  const [rows] = await pool.query<RowDataPacket[]>(
    `SELECT COUNT(*) AS total FROM users WHERE email = ?`,
    [INVITEE_EMAIL],
  );
  return Number(rows[0]?.total);
}

async function clean(emails = [FLOOR_EMAIL, INVITEE_EMAIL]): Promise<void> {
  const users = `SELECT id FROM users WHERE email IN (${emails.map(() => '?').join(', ')})`;
  const params = emails;
  const staff = `SELECT id FROM staff_members WHERE user_id IN (${users})`;
  await pool.query(`DELETE FROM staff_invitations WHERE staff_id IN (${staff})`, params);
  await pool.query(
    `DELETE FROM refresh_tokens WHERE session_id IN (SELECT id FROM sessions WHERE user_id IN (${users}))`,
    params,
  );
  await pool.query(`DELETE FROM sessions WHERE user_id IN (${users})`, params);
  await pool.query(`DELETE FROM staff_members WHERE user_id IN (${users})`, params);
  await pool.query(
    `DELETE FROM users WHERE email IN (${emails.map(() => '?').join(', ')})`,
    params,
  );
}

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
  await clean();
  const [existing] = await pool.query<RowDataPacket[]>(
    `SELECT COUNT(*) AS total FROM role_permissions WHERE role_id = ? AND permission_key = 'staff.manage'`,
    [ROLE_IDS.floor],
  );
  if (Number(existing[0]?.total) === 0) {
    await pool.query(`INSERT INTO role_permissions (role_id, permission_key) VALUES (?, ?)`, [
      ROLE_IDS.floor,
      'staff.manage',
    ]);
    grantedStaffManage = true;
  }
  const userId = randomUUID();
  await pool.query(
    `INSERT INTO users (id, email, password_hash, display_name, kind) VALUES (?, ?, ?, 'Sala', 'staff')`,
    [userId, FLOOR_EMAIL, await argon2.hash(PASSWORD)],
  );
  await pool.query(
    `INSERT INTO staff_members (id, venue_id, user_id, role_id, display_name, is_active)
     VALUES (?, ?, ?, ?, 'Sala', 1)`,
    [randomUUID(), VENUE_ID, userId, ROLE_IDS.floor],
  );
  await pool.query(`INSERT INTO venues (id, name) VALUES (?, 'Otro')`, [OTHER_VENUE]);
  await pool.query(
    `INSERT INTO roles (id, venue_id, \`key\`, name, is_system) VALUES (?, ?, 'floor', 'Sala', 1)`,
    [OTHER_ROLE, OTHER_VENUE],
  );
});

afterAll(async () => {
  await clean();
  await pool.query(`DELETE FROM roles WHERE id = ?`, [OTHER_ROLE]);
  await pool.query(`DELETE FROM venues WHERE id = ?`, [OTHER_VENUE]);
  if (grantedStaffManage) {
    await pool.query(
      `DELETE FROM role_permissions WHERE role_id = ? AND permission_key = 'staff.manage'`,
      [ROLE_IDS.floor],
    );
  }
  await clearLoginFixtures(pool);
  await pool.end();
});

describe('POST /api/v1/staff role limits', () => {
  it('refuses an invitation to the owner role from a non-owner manager', async () => {
    const floor = await login(FLOOR_EMAIL);
    const res = await invite(floor, ROLE_IDS.owner);
    expect(res.status).toBe(403);
    expect(res.body).toEqual({ error: { code: 'forbidden', message: 'Insufficient permissions' } });
    expect(await inviteeCount()).toBe(0);
  });

  it('refuses a role that belongs to another venue', async () => {
    const owner = await login(OWNER_EMAIL);
    const res = await invite(owner, OTHER_ROLE);
    expect(res.status).toBe(422);
    expect(res.body).toEqual({ error: { code: 'role_not_found', message: 'Unknown role' } });
    expect(await inviteeCount()).toBe(0);
  });

  it('refuses an invitation to the owner role even from the owner', async () => {
    const owner = await login(OWNER_EMAIL);
    const res = await invite(owner, ROLE_IDS.owner);
    expect(res.status).toBe(403);
    expect(res.body).toEqual({ error: { code: 'forbidden', message: 'Insufficient permissions' } });
    expect(await inviteeCount()).toBe(0);
  });

  it('lets a non-owner manager invite to a non-owner role', async () => {
    await clean([INVITEE_EMAIL]);
    const floor = await login(FLOOR_EMAIL);
    const res = await invite(floor, ROLE_IDS.floor);
    expect(res.status).toBe(201);
  });
});
