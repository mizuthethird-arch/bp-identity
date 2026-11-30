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

type App = ReturnType<typeof createApp>;
type Method = 'get' | 'put' | 'patch' | 'delete';

interface Session {
  access: string;
  csrf: string;
}

interface Person {
  userId: string;
  staffId: string;
  email: string;
}

interface IdRow extends RowDataPacket {
  id: string;
}

interface CountRow extends RowDataPacket {
  total: number | string;
}

interface MemberRow extends RowDataPacket {
  role_id: string;
  is_active: number;
  deleted_at: Date | null;
}

interface PinRow extends RowDataPacket {
  pin_hash: Buffer;
  set_by: string | null;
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
const OWNER_EMAIL = 'encargado@example.com';
const OWNER_PIN = '6042';
const ORIGIN = 'http://127.0.0.1:5283';
const LOGIN = '/api/v1/staff/auth/login';
const STAFF = '/api/v1/staff';
const FORBIDDEN = { error: { code: 'forbidden', message: 'Insufficient permissions' } };
const FIXTURE_USERS = `SELECT id FROM users WHERE email LIKE 'staff-escalation-%@example.com'`;
const FIXTURE_STAFF = `SELECT id FROM staff_members WHERE user_id IN (${FIXTURE_USERS})`;

let pool: DbPool;
let ownerStaffId: string;
let grantedStaffManage = false;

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

async function rowsOf<T extends RowDataPacket>(sql: string, params: unknown[] = []): Promise<T[]> {
  const [rows] = await pool.query<T[]>(sql, params);
  return rows;
}

async function countOf(sql: string, params: unknown[] = []): Promise<number> {
  const rows = await rowsOf<CountRow>(sql, params);
  return Number(rows[0]?.total);
}

async function removeFixtures(): Promise<void> {
  await pool.query(
    `DELETE FROM refresh_tokens WHERE session_id IN
       (SELECT id FROM sessions WHERE user_id IN (${FIXTURE_USERS}))`,
  );
  await pool.query(`DELETE FROM sessions WHERE user_id IN (${FIXTURE_USERS})`);
  await pool.query(`DELETE FROM staff_pins WHERE staff_id IN (${FIXTURE_STAFF})`);
  await pool.query(`DELETE FROM staff_members WHERE user_id IN (${FIXTURE_USERS})`);
  await pool.query(`DELETE FROM users WHERE email LIKE 'staff-escalation-%@example.com'`);
}

async function grantStaffManageToFloor(): Promise<boolean> {
  const existing = await countOf(
    `SELECT COUNT(*) AS total FROM role_permissions
      WHERE role_id = ? AND permission_key = 'staff.manage'`,
    [ROLE_IDS.floor],
  );
  if (existing > 0) return false;
  await pool.query(`INSERT INTO role_permissions (role_id, permission_key) VALUES (?, ?)`, [
    ROLE_IDS.floor,
    'staff.manage',
  ]);
  return true;
}

async function revokeStaffManageFromFloor(): Promise<void> {
  await pool.query(
    `DELETE FROM role_permissions WHERE role_id = ? AND permission_key = 'staff.manage'`,
    [ROLE_IDS.floor],
  );
}

async function createPerson(options: { displayName: string; roleId: string }): Promise<Person> {
  const person = {
    userId: randomUUID(),
    staffId: randomUUID(),
    email: `staff-escalation-${randomUUID()}@example.com`,
  };
  await pool.query(
    `INSERT INTO users (id, email, password_hash, display_name, kind) VALUES (?, ?, ?, ?, 'staff')`,
    [person.userId, person.email, await argon2.hash(PASSWORD), options.displayName],
  );
  await pool.query(
    `INSERT INTO staff_members (id, venue_id, user_id, role_id, display_name, is_active)
     VALUES (?, ?, ?, ?, ?, 1)`,
    [person.staffId, VENUE_ID, person.userId, options.roleId, options.displayName],
  );
  return person;
}

async function login(email: string): Promise<Session> {
  const res = await request(makeApp())
    .post(LOGIN)
    .use(loginCsrf())
    .send({ email, password: PASSWORD });
  expect(res.status).toBe(200);
  const lines = setCookies(res);
  return { access: cookieValue(lines, 'bp_s_at'), csrf: cookieValue(lines, 'bp_csrf') };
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
  const cookies: string[] = [];
  if (session.access !== '') cookies.push(`bp_s_at=${session.access}`);
  if (withCsrf) {
    cookies.push(`bp_csrf=${session.csrf}`);
    req.set('X-CSRF-Token', session.csrf);
  }
  req.set('Cookie', cookies.join('; '));
  return body === undefined ? req : req.send(body);
}

async function memberOf(staffId: string): Promise<MemberRow | undefined> {
  const rows = await rowsOf<MemberRow>(
    'SELECT role_id, is_active, deleted_at FROM staff_members WHERE id = ?',
    [staffId],
  );
  return rows[0];
}

async function pinOf(staffId: string): Promise<PinRow | undefined> {
  const rows = await rowsOf<PinRow>('SELECT pin_hash, set_by FROM staff_pins WHERE staff_id = ?', [
    staffId,
  ]);
  return rows[0];
}

async function auditCountOf(action: string, entityId: string): Promise<number> {
  return countOf(
    `SELECT COUNT(*) AS total FROM outbox
      WHERE type = 'audit.entry'
        AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.data.action')) = ?
        AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.data.entity_id')) = ?`,
    [action, entityId],
  );
}

async function userIdOf(email: string): Promise<string> {
  const rows = await rowsOf<IdRow>('SELECT id FROM users WHERE email = ?', [email]);
  return String(rows[0]?.id);
}

async function activeSessionCount(userId: string): Promise<number> {
  return countOf(
    'SELECT COUNT(*) AS total FROM sessions WHERE user_id = ? AND revoked_at IS NULL',
    [userId],
  );
}

async function activeRefreshCount(userId: string): Promise<number> {
  return countOf(
    `SELECT COUNT(*) AS total FROM refresh_tokens
      WHERE revoked_at IS NULL
        AND session_id IN (SELECT id FROM sessions WHERE user_id = ?)`,
    [userId],
  );
}

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
  await removeFixtures();
  const owners = await rowsOf<IdRow>(
    `SELECT sm.id FROM staff_members sm JOIN users u ON u.id = sm.user_id WHERE u.email = ?`,
    [OWNER_EMAIL],
  );
  ownerStaffId = String(owners[0]?.id);
  await pool.query('DELETE FROM staff_pins WHERE staff_id = ?', [ownerStaffId]);
  grantedStaffManage = await grantStaffManageToFloor();
});

afterAll(async () => {
  if (grantedStaffManage) await revokeStaffManageFromFloor();
  await pool.query('DELETE FROM staff_pins WHERE staff_id = ?', [ownerStaffId]);
  await removeFixtures();
  await clearLoginFixtures(pool);
  await pool.end();
});

describe('owner role assignment', () => {
  it('answers 403 when a floor person promotes themselves to owner and changes nothing', async () => {
    const floor = await createPerson({ displayName: 'Escalacion Auto', roleId: ROLE_IDS.floor });
    const session = await login(floor.email);
    const before = await memberOf(floor.staffId);

    const res = await send(makeApp(), 'patch', `${STAFF}/${floor.staffId}`, session, {
      role_id: ROLE_IDS.owner,
    });

    expect(res.status).toBe(403);
    expect(res.body).toEqual(FORBIDDEN);
    expect(await memberOf(floor.staffId)).toEqual(before);
  });

  it('answers 403 when a floor person promotes another person to owner and changes nothing', async () => {
    const floor = await createPerson({ displayName: 'Escalacion Sala', roleId: ROLE_IDS.floor });
    const kitchen = await createPerson({
      displayName: 'Escalacion Cocina',
      roleId: ROLE_IDS.kitchen,
    });
    const session = await login(floor.email);
    const before = await memberOf(kitchen.staffId);

    const res = await send(makeApp(), 'patch', `${STAFF}/${kitchen.staffId}`, session, {
      role_id: ROLE_IDS.owner,
    });

    expect(res.status).toBe(403);
    expect(res.body).toEqual(FORBIDDEN);
    expect(await memberOf(kitchen.staffId)).toEqual(before);
    expect(await auditCountOf('staff.updated', kitchen.staffId)).toBe(0);
  });

  it('does not let even an owner promote a person to owner', async () => {
    const person = await createPerson({
      displayName: 'Escalacion Ascenso',
      roleId: ROLE_IDS.floor,
    });
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'patch', `${STAFF}/${person.staffId}`, owner, {
      role_id: ROLE_IDS.owner,
    });

    expect(res.status).toBe(403);
    expect(await memberOf(person.staffId)).toMatchObject({ role_id: ROLE_IDS.floor });
  });
});

describe('owner members are protected from non-owner callers', () => {
  it('answers 403 when a floor person resets the PIN of the owner and the PIN stays unchanged', async () => {
    const floor = await createPerson({ displayName: 'Escalacion Pin', roleId: ROLE_IDS.floor });
    const session = await login(floor.email);
    await pool.query(
      `INSERT INTO staff_pins (staff_id, pin_hash, failed_count, locked_until) VALUES (?, ?, 0, NULL)`,
      [ownerStaffId, Buffer.from(await argon2.hash(OWNER_PIN), 'utf8')],
    );
    const before = await pinOf(ownerStaffId);

    const res = await send(makeApp(), 'put', `${STAFF}/${ownerStaffId}/pin`, session, {
      pin: '4826',
    });

    expect(res.status).toBe(403);
    expect(res.body).toEqual(FORBIDDEN);
    const after = await pinOf(ownerStaffId);
    expect(after?.pin_hash.toString('utf8')).toBe(before?.pin_hash.toString('utf8'));
    expect(after?.set_by).toBeNull();
    expect(await argon2.verify(after?.pin_hash.toString('utf8') ?? '', OWNER_PIN)).toBe(true);
  });

  it('answers 403 when a floor person deactivates the owner and the owner stays active', async () => {
    const floor = await createPerson({ displayName: 'Escalacion Baja', roleId: ROLE_IDS.floor });
    const session = await login(floor.email);
    const owner = await login(OWNER_EMAIL);
    const before = await memberOf(ownerStaffId);

    const res = await send(makeApp(), 'patch', `${STAFF}/${ownerStaffId}`, session, {
      is_active: false,
    });

    expect(res.status).toBe(403);
    expect(res.body).toEqual(FORBIDDEN);
    expect(await memberOf(ownerStaffId)).toEqual(before);
    expect(await activeSessionCount(await userIdOf(OWNER_EMAIL))).toBeGreaterThan(0);
    const ownerNext = await send(makeApp(), 'get', STAFF, owner);
    expect(ownerNext.status).toBe(200);
  });

  it('answers 403 when a floor person changes the role of the owner and the role stays owner', async () => {
    const floor = await createPerson({
      displayName: 'Escalacion Rol Owner',
      roleId: ROLE_IDS.floor,
    });
    const session = await login(floor.email);
    const before = await memberOf(ownerStaffId);

    const res = await send(makeApp(), 'patch', `${STAFF}/${ownerStaffId}`, session, {
      role_id: ROLE_IDS.floor,
    });

    expect(res.status).toBe(403);
    expect(res.body).toEqual(FORBIDDEN);
    expect(await memberOf(ownerStaffId)).toEqual(before);
  });

  it('answers 403 when a floor person deletes the owner and the owner stays', async () => {
    const floor = await createPerson({ displayName: 'Escalacion Borra', roleId: ROLE_IDS.floor });
    const session = await login(floor.email);
    const before = await memberOf(ownerStaffId);

    const res = await send(makeApp(), 'delete', `${STAFF}/${ownerStaffId}`, session);

    expect(res.status).toBe(403);
    expect(res.body).toEqual(FORBIDDEN);
    expect(await memberOf(ownerStaffId)).toEqual(before);
    expect((await memberOf(ownerStaffId))?.deleted_at).toBeNull();
  });
});

describe('no one changes their own role, activity or existence', () => {
  it('answers 403 when a floor person changes their own role', async () => {
    const floor = await createPerson({
      displayName: 'Escalacion Propio Rol',
      roleId: ROLE_IDS.floor,
    });
    const session = await login(floor.email);
    const before = await memberOf(floor.staffId);

    const res = await send(makeApp(), 'patch', `${STAFF}/${floor.staffId}`, session, {
      role_id: ROLE_IDS.kitchen,
    });

    expect(res.status).toBe(403);
    expect(res.body).toEqual(FORBIDDEN);
    expect(await memberOf(floor.staffId)).toEqual(before);
    expect(await activeSessionCount(floor.userId)).toBeGreaterThan(0);
  });

  it('answers 403 when a person sends their own current role unchanged', async () => {
    const floor = await createPerson({
      displayName: 'Escalacion Mismo Rol',
      roleId: ROLE_IDS.floor,
    });
    const session = await login(floor.email);

    const res = await send(makeApp(), 'patch', `${STAFF}/${floor.staffId}`, session, {
      role_id: ROLE_IDS.floor,
    });

    expect(res.status).toBe(403);
    expect(res.body).toEqual(FORBIDDEN);
  });

  it('answers 403 when a floor person deactivates themselves', async () => {
    const floor = await createPerson({
      displayName: 'Escalacion Propia Baja',
      roleId: ROLE_IDS.floor,
    });
    const session = await login(floor.email);
    const before = await memberOf(floor.staffId);

    const res = await send(makeApp(), 'patch', `${STAFF}/${floor.staffId}`, session, {
      is_active: false,
    });

    expect(res.status).toBe(403);
    expect(res.body).toEqual(FORBIDDEN);
    expect(await memberOf(floor.staffId)).toEqual(before);
  });

  it('answers 403 when a floor person deletes themselves', async () => {
    const floor = await createPerson({
      displayName: 'Escalacion Propio Borrado',
      roleId: ROLE_IDS.floor,
    });
    const session = await login(floor.email);
    const before = await memberOf(floor.staffId);

    const res = await send(makeApp(), 'delete', `${STAFF}/${floor.staffId}`, session);

    expect(res.status).toBe(403);
    expect(res.body).toEqual(FORBIDDEN);
    expect(await memberOf(floor.staffId)).toEqual(before);
  });

  it('answers 403 when an owner changes their own role or activity while another owner is active', async () => {
    const second = await createPerson({ displayName: 'Escalacion Socio', roleId: ROLE_IDS.owner });
    const owner = await login(OWNER_EMAIL);
    const app = makeApp();
    const before = await memberOf(ownerStaffId);

    const demoted = await send(app, 'patch', `${STAFF}/${ownerStaffId}`, owner, {
      role_id: ROLE_IDS.floor,
    });
    const deactivated = await send(app, 'patch', `${STAFF}/${ownerStaffId}`, owner, {
      is_active: false,
    });
    const deleted = await send(app, 'delete', `${STAFF}/${ownerStaffId}`, owner);

    expect(demoted.status).toBe(403);
    expect(deactivated.status).toBe(403);
    expect(deleted.status).toBe(403);
    expect(demoted.body).toEqual(FORBIDDEN);
    expect(await memberOf(ownerStaffId)).toEqual(before);
    expect(await memberOf(second.staffId)).toMatchObject({ is_active: 1 });
  });
});

describe('a role change ends the access of the person it changes', () => {
  it('revokes sessions and refresh tokens in the same change, so the next request answers 401 session_expired', async () => {
    const person = await createPerson({
      displayName: 'Escalacion Cambio Rol',
      roleId: ROLE_IDS.floor,
    });
    const personSession = await login(person.email);
    expect(await activeSessionCount(person.userId)).toBeGreaterThan(0);
    expect(await activeRefreshCount(person.userId)).toBeGreaterThan(0);
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'patch', `${STAFF}/${person.staffId}`, owner, {
      role_id: ROLE_IDS.kitchen,
    });

    expect(res.status).toBe(200);
    expect(await memberOf(person.staffId)).toMatchObject({ role_id: ROLE_IDS.kitchen });
    expect(await activeSessionCount(person.userId)).toBe(0);
    expect(await activeRefreshCount(person.userId)).toBe(0);
    const next = await send(makeApp(), 'get', STAFF, personSession);
    expect(next.status).toBe(401);
    expect(next.body).toEqual({ error: { code: 'session_expired', message: 'Session expired' } });
  });

  it('keeps sessions when the change names the role the person already has', async () => {
    const person = await createPerson({
      displayName: 'Escalacion Mismo Cambio',
      roleId: ROLE_IDS.floor,
    });
    const personSession = await login(person.email);
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'patch', `${STAFF}/${person.staffId}`, owner, {
      role_id: ROLE_IDS.floor,
    });

    expect(res.status).toBe(200);
    expect(await activeSessionCount(person.userId)).toBeGreaterThan(0);
    const next = await send(makeApp(), 'get', STAFF, personSession);
    expect(next.status).toBe(200);
  });

  it('lets a floor person with staff.manage change a non-owner role', async () => {
    const manager = await createPerson({
      displayName: 'Escalacion Gestor',
      roleId: ROLE_IDS.floor,
    });
    const kitchen = await createPerson({
      displayName: 'Escalacion Equipo',
      roleId: ROLE_IDS.kitchen,
    });
    const session = await login(manager.email);

    const res = await send(makeApp(), 'patch', `${STAFF}/${kitchen.staffId}`, session, {
      role_id: ROLE_IDS.floor,
    });

    expect(res.status).toBe(200);
    expect(await memberOf(kitchen.staffId)).toMatchObject({ role_id: ROLE_IDS.floor });
  });
});
