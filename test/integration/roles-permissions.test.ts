import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import request from 'supertest';
import { loginCsrf } from '../helpers/login-csrf.js';
import { randomUUID } from 'node:crypto';
import { Writable } from 'node:stream';
import argon2 from 'argon2';
import type { RowDataPacket } from 'mysql2';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { runMigrations } from '../../src/db/migrate.js';
import { PERMISSION_CATALOG, ROLE_IDS } from '../../src/db/seed/reference-data.js';
import {
  seedLoginFixtures,
  clearLoginFixtures,
  VENUE_ID,
  ROLE_ID,
} from '../helpers/login-fixtures.js';

// Roles carry a key (owner | floor | kitchen) and a display name; permissions come from
// the catalog and the default grants per role.

const env = parseEnv(process.env);
const ORIGIN = 'http://127.0.0.1:5283';
const LOGIN = '/api/v1/staff/auth/login';
const ME = '/api/v1/staff/auth/me';
const LOGOUT = '/api/v1/staff/auth/logout';
const PASSWORD = 'Str0ng!Pass#1';
const OWNER_EMAIL = 'encargado@example.com';
const FLOOR_EMAIL = 'roles-floor@example.com';
const FLOOR_ROLE_ID = ROLE_IDS.floor;
const KITCHEN_ROLE_ID = ROLE_IDS.kitchen;

const FLOOR_PERMISSIONS = [
  'console.status',
  'orders.take',
  'orders.view',
  'payments.collect',
  'products.soldout',
  'reservations.manage',
  'shifts.manage',
  'timeclock.self',
];
const KITCHEN_PERMISSIONS = ['console.status', 'orders.view', 'products.soldout', 'timeclock.self'];

const logSink = new Writable({
  write: (_c, _e, cb) => {
    cb();
  },
});
const logger = createLogger('info', logSink);

let pool: DbPool;
let floorUserId = '';

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);

  floorUserId = randomUUID();
  await pool.query(
    `INSERT INTO identity_users (id, email, password_hash, display_name, kind)
     VALUES (?, ?, ?, 'Floor Test', 'staff')`,
    [floorUserId, FLOOR_EMAIL, await argon2.hash(PASSWORD)],
  );
  await pool.query(
    `INSERT INTO identity_staff_members (id, venue_id, user_id, role_id, display_name, is_active)
     VALUES (?, ?, ?, ?, 'Floor Test', 1)`,
    [randomUUID(), VENUE_ID, floorUserId, FLOOR_ROLE_ID],
  );
});

afterAll(async () => {
  await pool.query(
    'DELETE FROM identity_refresh_tokens WHERE session_id IN (SELECT id FROM identity_sessions WHERE user_id IN (SELECT id FROM identity_users WHERE email = ?))',
    [FLOOR_EMAIL],
  );
  await pool.query(
    'DELETE FROM identity_sessions WHERE user_id IN (SELECT id FROM identity_users WHERE email = ?)',
    [FLOOR_EMAIL],
  );
  await pool.query(
    'DELETE FROM identity_staff_members WHERE user_id IN (SELECT id FROM identity_users WHERE email = ?)',
    [FLOOR_EMAIL],
  );
  await pool.query('DELETE FROM identity_users WHERE email = ?', [FLOOR_EMAIL]);
  await clearLoginFixtures(pool);
  await pool.end();
});

const makeApp = (): ReturnType<typeof createApp> =>
  createApp({
    env: { ...env, CORS_ORIGINS: [ORIGIN] },
    logger,
    pool,
    mailer: { send: () => Promise.resolve() },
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

async function accessFor(email: string): Promise<string> {
  const res = await request(makeApp())
    .post(LOGIN)
    .use(loginCsrf())
    .set('Origin', ORIGIN)
    .send({ email, password: PASSWORD });
  expect(res.status).toBe(200);
  return cookieValue(setCookies(res), 'bp_s_at') ?? '';
}

describe('permission catalog and default grants', () => {
  it('seeds every blueprint permission key once', async () => {
    const [rows] = await pool.query<RowDataPacket[]>('SELECT `key` FROM identity_permissions');
    expect(rows.map((r) => String(r['key'])).sort()).toEqual(
      PERMISSION_CATALOG.map((p) => p.key).sort(),
    );
    expect(PERMISSION_CATALOG).toHaveLength(30);
  });

  it('grants the owner role every permission', async () => {
    const [rows] = await pool.query<RowDataPacket[]>(
      'SELECT permission FROM identity_role_permissions WHERE role_id = ?',
      [ROLE_ID],
    );
    expect(rows.map((r) => String(r['permission'])).sort()).toEqual(
      PERMISSION_CATALOG.map((p) => p.key).sort(),
    );
  });

  it('gives the floor and kitchen roles their default permissions only', async () => {
    const grants = async (roleId: string): Promise<string[]> => {
      const [rows] = await pool.query<RowDataPacket[]>(
        'SELECT permission FROM identity_role_permissions WHERE role_id = ? ORDER BY permission',
        [roleId],
      );
      return rows.map((r) => String(r['permission']));
    };
    expect(await grants(FLOOR_ROLE_ID)).toEqual(FLOOR_PERMISSIONS);
    expect(await grants(KITCHEN_ROLE_ID)).toEqual(KITCHEN_PERMISSIONS);
  });

  it('keeps role keys unique per venue', async () => {
    await expect(
      pool.query(
        "INSERT INTO identity_roles (id, venue_id, `key`, name, is_system) VALUES (?, ?, 'owner', 'Otro', 0)",
        [randomUUID(), VENUE_ID],
      ),
    ).rejects.toThrow(/Duplicate entry/);
  });
});

describe('GET /api/v1/staff/auth/me role fields', () => {
  it('returns the owner key, the display name, the display name of the person and every permission', async () => {
    const access = await accessFor(OWNER_EMAIL);
    const res = await request(makeApp()).get(ME).set('Cookie', `bp_s_at=${access}`);
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({
      role: 'owner',
      role_name: 'Encargado',
      display_name: OWNER_EMAIL,
    });
    expect([...(res.body as { permissions: string[] }).permissions].sort()).toEqual(
      PERMISSION_CATALOG.map((p) => p.key).sort(),
    );
  });

  it('returns the floor key with only the floor permissions', async () => {
    const access = await accessFor(FLOOR_EMAIL);
    const res = await request(makeApp()).get(ME).set('Cookie', `bp_s_at=${access}`);
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ role: 'floor', role_name: 'Sala y barra' });
    expect([...(res.body as { permissions: string[] }).permissions].sort()).toEqual(
      FLOOR_PERMISSIONS,
    );
  });
});

describe('POST /api/v1/staff/auth/logout', () => {
  it('answers 204, clears the session cookies and leaves the device cookie alone', async () => {
    const access = await accessFor(OWNER_EMAIL);
    const csrf = 'logout-csrf';
    const res = await request(makeApp())
      .post(LOGOUT)
      .set('Origin', ORIGIN)
      .set('X-CSRF-Token', csrf)
      .set('Cookie', `bp_s_at=${access}; bp_csrf=${csrf}`);
    expect(res.status).toBe(204);

    const lines = setCookies(res);
    expect(lines.some((l) => l.startsWith('bp_s_at=;') || l.startsWith('bp_s_at=; '))).toBe(true);
    expect(lines.some((l) => l.includes('bp_s_rt=;'))).toBe(true);
    expect(lines.some((l) => l.includes('bp_dev'))).toBe(false);
  });
});
