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
import {
  PERMISSION_CATALOG,
  ROLE_IDS,
  seedReferenceData,
} from '../../src/db/seed/reference-data.js';
import { OWNER_LOCKED_PERMISSIONS } from '../../src/auth/permissions.js';
import { runMigrations } from '../helpers/migrate.js';
import { seedLoginFixtures, clearLoginFixtures, VENUE_ID } from '../helpers/login-fixtures.js';
import { loginCsrf } from '../helpers/login-csrf.js';
import { pinProof } from '../helpers/pin-confirmation.js';

type App = ReturnType<typeof createApp>;
type Method = 'get' | 'put';

interface Session {
  access: string;
  csrf: string;
  proof: string;
}

interface RoleView {
  id: string;
  key: string;
  name: string;
  is_system: boolean;
  permissions: string[];
}

interface PermissionView {
  key: string;
  label: string;
  group: string;
  owner_locked: boolean;
}

interface RolesBody {
  roles: RoleView[];
  permissions: PermissionView[];
}

interface MeBody {
  permissions: string[];
}

interface IdRow extends RowDataPacket {
  id: string;
}

interface CountRow extends RowDataPacket {
  total: number | string;
}

interface GrantRow extends RowDataPacket {
  permission_key: string;
  granted_by: string | null;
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
const PASSWORD = 'Str0ng!Pass#1';
const OWNER_EMAIL = 'encargado@example.com';
const FLOOR_EMAIL = 'roles-admin-floor@example.com';
const KITCHEN_EMAIL = 'roles-admin-kitchen@example.com';
const ORIGIN = 'http://127.0.0.1:5283';
const LOGIN = '/api/v1/staff/auth/login';
const ME = '/api/v1/staff/auth/me';
const ROLES = '/api/v1/roles';
const OTHER_VENUE_ID = '99999999-9999-4999-8999-999999999999';
const FLOOR_ROLE_ID = ROLE_IDS.floor;
const KITCHEN_ROLE_ID = ROLE_IDS.kitchen;
const OWNER_ROLE_ID = ROLE_IDS.owner;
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
const ANONYMOUS: Session = { access: '', csrf: 'anonymous-csrf', proof: '' };
const CATALOG_KEYS = PERMISSION_CATALOG.map((p) => p.key).sort();

let pool: DbPool;
let ownerStaffId: string;
let otherRoleId: string;

const makeApp = (): App =>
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

function cookieValue(lines: string[], name: string): string {
  const line = lines.find((l) => l.startsWith(`${name}=`));
  return line === undefined ? '' : (line.slice(name.length + 1).split(';')[0] ?? '');
}

async function rowsOf<T extends RowDataPacket>(sql: string, params: unknown[] = []): Promise<T[]> {
  const [rows] = await pool.query<T[]>(sql, params);
  return rows;
}

async function countOf(sql: string, params: unknown[] = []): Promise<number> {
  const rows = await rowsOf<CountRow>(sql, params);
  return Number(rows[0]?.total);
}

async function login(email: string): Promise<Session> {
  const res = await request(makeApp())
    .post(LOGIN)
    .use(loginCsrf())
    .send({ email, password: PASSWORD });
  expect(res.status).toBe(200);
  const lines = setCookies(res);
  const access = cookieValue(lines, 'bp_s_at');
  return { access, csrf: cookieValue(lines, 'bp_csrf'), proof: await pinProof(env, access) };
}

function send(
  app: App,
  method: Method,
  url: string,
  session: Session,
  body?: object,
  withCsrf = true,
): request.Test {
  const req = request(app)[method](url).set('Origin', ORIGIN);
  req.set('X-Pin-Confirmation', session.proof);
  const cookies: string[] = [];
  if (session.access !== '') cookies.push(`bp_s_at=${session.access}`);
  if (withCsrf) {
    cookies.push(`bp_csrf=${session.csrf}`);
    req.set('X-CSRF-Token', session.csrf);
  }
  req.set('Cookie', cookies.join('; '));
  return body === undefined ? req : req.send(body);
}

function errorBody(body: unknown): { code: string; reasons?: string[] } {
  return (body as { error: { code: string; reasons?: string[] } }).error;
}

function mePermissions(body: unknown): string[] {
  return [...(body as MeBody).permissions].sort();
}

async function createStaffPerson(email: string, roleId: string): Promise<void> {
  const userId = randomUUID();
  await pool.query(
    `INSERT INTO users (id, email, password_hash, display_name, kind) VALUES (?, ?, ?, 'Equipo', 'staff')`,
    [userId, email, await argon2.hash(PASSWORD)],
  );
  await pool.query(
    `INSERT INTO staff_members (id, venue_id, user_id, role_id, display_name, is_active)
     VALUES (?, ?, ?, ?, 'Equipo', 1)`,
    [randomUUID(), VENUE_ID, userId, roleId],
  );
}

async function removeFixtures(): Promise<void> {
  const users = `SELECT id FROM users WHERE email LIKE 'roles-admin-%@example.com'`;
  const staff = `SELECT id FROM staff_members WHERE user_id IN (${users})`;
  await pool.query(
    `DELETE FROM refresh_tokens WHERE session_id IN (SELECT id FROM sessions WHERE user_id IN (${users}))`,
  );
  await pool.query(`DELETE FROM sessions WHERE user_id IN (${users})`);
  await pool.query(`DELETE FROM staff_pins WHERE staff_id IN (${staff})`);
  await pool.query(`DELETE FROM staff_members WHERE user_id IN (${users})`);
  await pool.query(`DELETE FROM users WHERE email LIKE 'roles-admin-%@example.com'`);
}

async function removeOtherVenueRole(): Promise<void> {
  await pool.query(
    'DELETE FROM role_permissions WHERE role_id IN (SELECT id FROM roles WHERE venue_id = ?)',
    [OTHER_VENUE_ID],
  );
  await pool.query('DELETE FROM roles WHERE venue_id = ?', [OTHER_VENUE_ID]);
}

async function setGrants(roleId: string, keys: string[]): Promise<void> {
  await pool.query('DELETE FROM role_permissions WHERE role_id = ?', [roleId]);
  for (const key of keys) {
    await pool.query('INSERT INTO role_permissions (role_id, permission_key) VALUES (?, ?)', [
      roleId,
      key,
    ]);
  }
}

async function grantKeys(roleId: string): Promise<string[]> {
  const rows = await rowsOf<GrantRow>(
    'SELECT permission_key, granted_by FROM role_permissions WHERE role_id = ? ORDER BY permission_key',
    [roleId],
  );
  return rows.map((row) => row.permission_key);
}

async function latestPermissionKeys(roleId: string): Promise<string | undefined> {
  const rows = await rowsOf<PayloadRow>(
    `SELECT CAST(payload AS CHAR) AS payload FROM outbox
      WHERE type = 'permissions.changed'
        AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.data.role_id')) = ?
      ORDER BY occurred_at DESC
      LIMIT 1`,
    [roleId],
  );
  const payload = rows[0]?.payload;
  if (payload === undefined) return undefined;
  const parsed = JSON.parse(payload) as { data: { permission_keys: string } };
  return parsed.data.permission_keys;
}

async function permissionsChangedCount(roleId: string): Promise<number> {
  return countOf(
    `SELECT COUNT(*) AS total FROM outbox
      WHERE type = 'permissions.changed'
        AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.data.role_id')) = ?`,
    [roleId],
  );
}

async function roleAuditCount(): Promise<number> {
  return countOf(
    `SELECT COUNT(*) AS total FROM outbox
      WHERE type = 'audit.entry'
        AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.data.action')) = 'role.permissions_changed'`,
  );
}

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
  await removeFixtures();
  await removeOtherVenueRole();
  await createStaffPerson(FLOOR_EMAIL, FLOOR_ROLE_ID);
  await createStaffPerson(KITCHEN_EMAIL, KITCHEN_ROLE_ID);
  await pool.query(
    `INSERT INTO roles (id, venue_id, \`key\`, name, is_system) VALUES (?, ?, 'floor', 'Roles admin otra sede', 0)`,
    [randomUUID(), OTHER_VENUE_ID],
  );
  otherRoleId = String(
    (await rowsOf<IdRow>('SELECT id FROM roles WHERE venue_id = ?', [OTHER_VENUE_ID]))[0]?.id,
  );
  const owners = await rowsOf<IdRow>(
    `SELECT sm.id FROM staff_members sm JOIN users u ON u.id = sm.user_id WHERE u.email = ?`,
    [OWNER_EMAIL],
  );
  ownerStaffId = String(owners[0]?.id);
});

beforeEach(async () => {
  await setGrants(FLOOR_ROLE_ID, FLOOR_PERMISSIONS);
});

afterAll(async () => {
  await setGrants(FLOOR_ROLE_ID, FLOOR_PERMISSIONS);
  await removeFixtures();
  await removeOtherVenueRole();
  await clearLoginFixtures(pool);
  await pool.end();
});

describe('GET /api/v1/roles', () => {
  it('lists the venue roles with sorted permission keys and the permission catalog', async () => {
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'get', ROLES, owner);

    expect(res.status).toBe(200);
    const body = res.body as RolesBody;
    expect(body.roles.map((role) => role.key).sort()).toEqual(['floor', 'kitchen', 'owner']);
    expect(body.roles.some((role) => role.id === otherRoleId)).toBe(false);
    expect(body.roles.find((role) => role.id === FLOOR_ROLE_ID)).toEqual({
      id: FLOOR_ROLE_ID,
      key: 'floor',
      name: 'Sala y barra',
      is_system: true,
      permissions: FLOOR_PERMISSIONS,
    });
    expect(body.roles.find((role) => role.id === OWNER_ROLE_ID)?.permissions).toEqual(CATALOG_KEYS);
    expect(body.permissions.map((p) => p.key).sort()).toEqual(CATALOG_KEYS);
    expect(body.permissions.find((p) => p.key === 'staff.manage')).toEqual({
      key: 'staff.manage',
      label: 'Staff, roles, PINs',
      group: 'Admin',
      owner_locked: true,
    });
  });

  it('flags exactly the owner-locked permissions, also in a database seeded before the fix', async () => {
    await pool.query('UPDATE permissions SET owner_locked = 1');
    await seedReferenceData(pool, VENUE_ID);
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'get', ROLES, owner);

    expect(res.status).toBe(200);
    const body = res.body as RolesBody;
    expect(
      body.permissions
        .filter((p) => p.owner_locked)
        .map((p) => p.key)
        .sort(),
    ).toEqual([...OWNER_LOCKED_PERMISSIONS].sort());
    expect(body.permissions.find((p) => p.key === 'orders.view')?.owner_locked).toBe(false);
  });

  it('answers no-store on success', async () => {
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'get', ROLES, owner);

    expect(res.headers['cache-control']).toBe('no-store');
  });

  it('answers 403 forbidden to floor and kitchen people', async () => {
    const app = makeApp();

    for (const email of [FLOOR_EMAIL, KITCHEN_EMAIL]) {
      const res = await send(app, 'get', ROLES, await login(email));
      expect(res.status).toBe(403);
      expect(errorBody(res.body).code).toBe('forbidden');
    }
  });

  it('answers 401 session_expired without a session', async () => {
    const res = await send(makeApp(), 'get', ROLES, ANONYMOUS);

    expect(res.status).toBe(401);
    expect(errorBody(res.body).code).toBe('session_expired');
  });
});

describe('PUT /api/v1/roles/:id/permissions', () => {
  it('answers 400 validation_error for a malformed body', async () => {
    const owner = await login(OWNER_EMAIL);
    const url = `${ROLES}/${FLOOR_ROLE_ID}/permissions`;
    const app = makeApp();

    const empty = await send(app, 'put', url, owner, {});
    const notArray = await send(app, 'put', url, owner, { permissions: 'orders.view' });
    const extra = await send(app, 'put', url, owner, {
      permissions: ['orders.view'],
      role_key: 'owner',
    });
    const nonString = await send(app, 'put', url, owner, { permissions: [1] });
    const tooMany = await send(app, 'put', url, owner, {
      permissions: Array.from({ length: 101 }, () => 'orders.view'),
    });

    for (const res of [empty, notArray, extra, nonString, tooMany]) {
      expect(res.status).toBe(400);
      expect(errorBody(res.body).code).toBe('validation_error');
    }
    expect(await grantKeys(FLOOR_ROLE_ID)).toEqual(FLOOR_PERMISSIONS);
  });

  it('answers 400 for a path id that is not a uuid', async () => {
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'put', `${ROLES}/not-a-uuid/permissions`, owner, {
      permissions: [],
    });

    expect(res.status).toBe(400);
    expect(errorBody(res.body).code).toBe('validation_error');
  });

  it('answers 404 role_not_found for an unknown role and for a role of another venue', async () => {
    const owner = await login(OWNER_EMAIL);
    const app = makeApp();

    const unknown = await send(app, 'put', `${ROLES}/${randomUUID()}/permissions`, owner, {
      permissions: ['orders.view'],
    });
    const foreign = await send(app, 'put', `${ROLES}/${otherRoleId}/permissions`, owner, {
      permissions: ['orders.view'],
    });

    expect(unknown.status).toBe(404);
    expect(errorBody(unknown.body).code).toBe('role_not_found');
    expect(foreign.status).toBe(404);
    expect(errorBody(foreign.body).code).toBe('role_not_found');
    expect(await grantKeys(otherRoleId)).toEqual([]);
  });

  it('answers 422 unknown_permission with the offending keys and changes nothing', async () => {
    const owner = await login(OWNER_EMAIL);
    const before = await permissionsChangedCount(FLOOR_ROLE_ID);
    const hostile = "orders.view'); DROP TABLE role_permissions; --";

    const res = await send(makeApp(), 'put', `${ROLES}/${FLOOR_ROLE_ID}/permissions`, owner, {
      permissions: ['orders.view', 'orders.nope', hostile],
    });

    expect(res.status).toBe(422);
    const error = errorBody(res.body);
    expect(error.code).toBe('unknown_permission');
    expect(error.reasons).toEqual(expect.arrayContaining(['orders.nope', hostile]));
    expect(await grantKeys(FLOOR_ROLE_ID)).toEqual(FLOOR_PERMISSIONS);
    expect(await permissionsChangedCount(FLOOR_ROLE_ID)).toBe(before);
  });

  it('answers 422 owner_locked_permission when the owner would lose a locked permission', async () => {
    const owner = await login(OWNER_EMAIL);
    const grantsBefore = await grantKeys(OWNER_ROLE_ID);

    const res = await send(makeApp(), 'put', `${ROLES}/${OWNER_ROLE_ID}/permissions`, owner, {
      permissions: CATALOG_KEYS.filter((key) => key !== 'staff.manage'),
    });

    expect(res.status).toBe(422);
    expect(errorBody(res.body).code).toBe('owner_locked_permission');
    expect(await grantKeys(OWNER_ROLE_ID)).toEqual(grantsBefore);
  });

  it('answers 422 owner_locked_permission when a floor or kitchen role would hold a locked permission', async () => {
    const owner = await login(OWNER_EMAIL);
    const app = makeApp();
    const attempts = [
      { roleId: FLOOR_ROLE_ID, locked: 'staff.manage' },
      { roleId: KITCHEN_ROLE_ID, locked: 'payments.refund' },
    ];

    for (const { roleId, locked } of attempts) {
      const grantsBefore = await grantKeys(roleId);
      const changesBefore = await permissionsChangedCount(roleId);

      const res = await send(app, 'put', `${ROLES}/${roleId}/permissions`, owner, {
        permissions: [...grantsBefore, locked],
      });

      expect(res.status).toBe(422);
      expect(errorBody(res.body).code).toBe('owner_locked_permission');
      expect(await grantKeys(roleId)).toEqual(grantsBefore);
      expect(await permissionsChangedCount(roleId)).toBe(changesBefore);
    }
  });

  it('grants an unlocked permission to a floor role', async () => {
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'put', `${ROLES}/${FLOOR_ROLE_ID}/permissions`, owner, {
      permissions: [...FLOOR_PERMISSIONS, 'customers.view'],
    });

    expect(res.status).toBe(200);
    expect(await grantKeys(FLOOR_ROLE_ID)).toEqual([...FLOOR_PERMISSIONS, 'customers.view'].sort());
  });

  it('accepts an owner role that keeps every owner-locked permission', async () => {
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'put', `${ROLES}/${OWNER_ROLE_ID}/permissions`, owner, {
      permissions: CATALOG_KEYS,
    });

    expect(res.status).toBe(200);
    expect((res.body as RoleView).permissions).toEqual(CATALOG_KEYS);
    expect(await grantKeys(OWNER_ROLE_ID)).toEqual(CATALOG_KEYS);
  });

  it('replaces the grants, collapses duplicates and answers the role view', async () => {
    const owner = await login(OWNER_EMAIL);
    const audits = await roleAuditCount();

    const res = await send(makeApp(), 'put', `${ROLES}/${FLOOR_ROLE_ID}/permissions`, owner, {
      permissions: ['orders.view', 'orders.take', 'orders.view'],
    });

    expect(res.status).toBe(200);
    expect(res.body).toEqual({
      id: FLOOR_ROLE_ID,
      key: 'floor',
      name: 'Sala y barra',
      is_system: true,
      permissions: ['orders.take', 'orders.view'],
    });
    expect(await grantKeys(FLOOR_ROLE_ID)).toEqual(['orders.take', 'orders.view']);
    expect(
      await countOf(
        'SELECT COUNT(*) AS total FROM role_permissions WHERE role_id = ? AND granted_by = ?',
        [FLOOR_ROLE_ID, ownerStaffId],
      ),
    ).toBe(2);
    expect(await latestPermissionKeys(FLOOR_ROLE_ID)).toBe('orders.take,orders.view');
    expect(await roleAuditCount()).toBe(audits + 1);
  });

  it('removes every grant when the list is empty', async () => {
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'put', `${ROLES}/${FLOOR_ROLE_ID}/permissions`, owner, {
      permissions: [],
    });

    expect(res.status).toBe(200);
    expect((res.body as RoleView).permissions).toEqual([]);
    expect(await grantKeys(FLOOR_ROLE_ID)).toEqual([]);
    expect(await latestPermissionKeys(FLOOR_ROLE_ID)).toBe('');
  });

  it('answers 403 to floor and kitchen people, 401 without a session and 403 without CSRF', async () => {
    const owner = await login(OWNER_EMAIL);
    const url = `${ROLES}/${FLOOR_ROLE_ID}/permissions`;
    const body = { permissions: [] };
    const app = makeApp();

    for (const email of [FLOOR_EMAIL, KITCHEN_EMAIL]) {
      const forbidden = await send(app, 'put', url, await login(email), body);
      expect(forbidden.status).toBe(403);
      expect(errorBody(forbidden.body).code).toBe('forbidden');
    }
    const anonymous = await send(app, 'put', url, ANONYMOUS, body);
    const noCsrf = await send(app, 'put', url, owner, body, false);

    expect(anonymous.status).toBe(401);
    expect(errorBody(anonymous.body).code).toBe('session_expired');
    expect(noCsrf.status).toBe(403);
    expect(errorBody(noCsrf.body).code).toBe('csrf');
    expect(await grantKeys(FLOOR_ROLE_ID)).toEqual(FLOOR_PERMISSIONS);
  });
});

describe('role edits apply on the next request', () => {
  it('shows a floor session an unlocked permission as soon as the owner grants it', async () => {
    const app = makeApp();
    const floor = await login(FLOOR_EMAIL);
    const owner = await login(OWNER_EMAIL);

    const before = await send(app, 'get', ME, floor);
    const granted = await send(app, 'put', `${ROLES}/${FLOOR_ROLE_ID}/permissions`, owner, {
      permissions: [...FLOOR_PERMISSIONS, 'customers.view'],
    });
    const after = await send(app, 'get', ME, floor);

    expect(before.status).toBe(200);
    expect(mePermissions(before.body)).toEqual(FLOOR_PERMISSIONS);
    expect(granted.status).toBe(200);
    expect(after.status).toBe(200);
    expect(mePermissions(after.body)).toEqual([...FLOOR_PERMISSIONS, 'customers.view'].sort());
  });

  it('stops a floor session from using an unlocked permission as soon as the owner revokes it', async () => {
    await setGrants(FLOOR_ROLE_ID, [...FLOOR_PERMISSIONS, 'customers.view']);
    const app = makeApp();
    const floor = await login(FLOOR_EMAIL);
    const owner = await login(OWNER_EMAIL);

    const before = await send(app, 'get', ME, floor);
    const revoked = await send(app, 'put', `${ROLES}/${FLOOR_ROLE_ID}/permissions`, owner, {
      permissions: FLOOR_PERMISSIONS,
    });
    const after = await send(app, 'get', ME, floor);

    expect(before.status).toBe(200);
    expect(mePermissions(before.body)).toContain('customers.view');
    expect(revoked.status).toBe(200);
    expect(after.status).toBe(200);
    expect(mePermissions(after.body)).toEqual(FLOOR_PERMISSIONS);
  });
});
