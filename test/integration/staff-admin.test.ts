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

type App = ReturnType<typeof createApp>;
type Method = 'get' | 'post' | 'put' | 'patch' | 'delete';

interface Session {
  access: string;
  csrf: string;
}

interface Person {
  userId: string;
  staffId: string;
  email: string;
}

interface StaffRow {
  id: string;
  display_name: string;
  email: string;
  role: { id: string; key: string; name: string };
  is_active: boolean;
  has_pin: boolean;
  pin_locked: boolean;
  last_access_at: string | null;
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
}

interface DeletedMemberRow extends RowDataPacket {
  is_active: number;
  deleted_at: Date | null;
}

interface PinRow extends RowDataPacket {
  pin_hash: Buffer;
  set_by: string | null;
  set_at: Date | null;
  failed_count: number;
  locked_until: Date | null;
}

interface PayloadRow extends RowDataPacket {
  payload: string;
}

interface DeviceRow extends RowDataPacket {
  remembered_staff_id: string | null;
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
const OWNER_EMAIL = 'encargado@example.com';
const ORIGIN = 'http://127.0.0.1:5283';
const LOGIN = '/api/v1/staff/auth/login';
const STAFF = '/api/v1/staff';
const ACCEPT = '/api/v1/staff/auth/invite/accept';
const OTHER_VENUE_ID = '99999999-9999-4999-8999-999999999999';
const DEVICE_NAME = 'staff-admin-device';
const FIXTURE_USERS = `SELECT id FROM users WHERE email LIKE 'staff-admin-%@example.com'`;
const FIXTURE_STAFF = `SELECT id FROM staff_members WHERE user_id IN (${FIXTURE_USERS})`;
const ANONYMOUS: Session = { access: '', csrf: 'anonymous-csrf' };

let pool: DbPool;
let ownerStaffId: string;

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
  await pool.query('DELETE FROM devices WHERE name = ?', [DEVICE_NAME]);
  await pool.query(
    `DELETE FROM refresh_tokens WHERE session_id IN
       (SELECT id FROM sessions WHERE user_id IN (${FIXTURE_USERS}))`,
  );
  await pool.query(`DELETE FROM sessions WHERE user_id IN (${FIXTURE_USERS})`);
  await pool.query(`DELETE FROM staff_invitations WHERE staff_id IN (${FIXTURE_STAFF})`);
  await pool.query(`DELETE FROM staff_pins WHERE staff_id IN (${FIXTURE_STAFF})`);
  await pool.query(`DELETE FROM staff_members WHERE user_id IN (${FIXTURE_USERS})`);
  await pool.query(`DELETE FROM users WHERE email LIKE 'staff-admin-%@example.com'`);
}

async function createPerson(options: {
  displayName: string;
  roleId: string;
  venueId?: string;
}): Promise<Person> {
  const person = {
    userId: randomUUID(),
    staffId: randomUUID(),
    email: `staff-admin-${randomUUID()}@example.com`,
  };
  await pool.query(
    `INSERT INTO users (id, email, password_hash, display_name, kind) VALUES (?, ?, ?, ?, 'staff')`,
    [person.userId, person.email, await argon2.hash(PASSWORD), options.displayName],
  );
  await pool.query(
    `INSERT INTO staff_members (id, venue_id, user_id, role_id, display_name, is_active)
     VALUES (?, ?, ?, ?, ?, 1)`,
    [
      person.staffId,
      options.venueId ?? VENUE_ID,
      person.userId,
      options.roleId,
      options.displayName,
    ],
  );
  return person;
}

async function addPin(staffId: string, lockedUntil: Date | null, failedCount = 0): Promise<void> {
  const hash = Buffer.from(await argon2.hash('6042'), 'utf8');
  await pool.query(
    `INSERT INTO staff_pins (staff_id, pin_hash, failed_count, locked_until) VALUES (?, ?, ?, ?)`,
    [staffId, hash, failedCount, lockedUntil],
  );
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

function errorCode(body: unknown): string {
  return (body as { error: { code: string } }).error.code;
}

async function memberOf(staffId: string): Promise<MemberRow | undefined> {
  const rows = await rowsOf<MemberRow>(
    'SELECT role_id, is_active FROM staff_members WHERE id = ?',
    [staffId],
  );
  return rows[0];
}

async function auditPayloads(action: string, entityId: string): Promise<string[]> {
  const rows = await rowsOf<PayloadRow>(
    `SELECT CAST(payload AS CHAR) AS payload FROM outbox
      WHERE type = 'audit.entry'
        AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.data.action')) = ?
        AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.data.entity_id')) = ?`,
    [action, entityId],
  );
  return rows.map((row) => row.payload);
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

async function activeOwnerCount(): Promise<number> {
  return countOf(
    `SELECT COUNT(*) AS total FROM staff_members sm
       JOIN roles r ON r.id = sm.role_id
      WHERE r.\`key\` = 'owner' AND sm.is_active = 1 AND sm.venue_id = ?`,
    [VENUE_ID],
  );
}

function lastToken(): string {
  const message = mailer.sent[mailer.sent.length - 1];
  const match = /#token=([A-Za-z0-9_-]{43})/.exec(message?.variables['link'] ?? '');
  if (!match?.[1]) throw new Error('no invitation link was sent');
  return match[1];
}

function accept(app: App, body: object): request.Test {
  return request(app)
    .post(ACCEPT)
    .set('Origin', ORIGIN)
    .set('X-CSRF-Token', 'accept-csrf')
    .set('Cookie', 'bp_csrf=accept-csrf')
    .send(body);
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
});

afterAll(async () => {
  await removeFixtures();
  await clearLoginFixtures(pool);
  await pool.end();
});

describe('GET /api/v1/staff', () => {
  it('lists the people of the caller venue with role, PIN state and last access', async () => {
    const floor = await createPerson({ displayName: 'Staff Admin Ana', roleId: ROLE_IDS.floor });
    const elsewhere = await createPerson({
      displayName: 'Staff Admin Fuera',
      roleId: ROLE_IDS.floor,
      venueId: OTHER_VENUE_ID,
    });
    const app = makeApp();
    const owner = await login(OWNER_EMAIL);

    const res = await send(app, 'get', STAFF, owner);

    expect(res.status).toBe(200);
    const staff = (res.body as { staff: StaffRow[] }).staff;
    expect(staff.find((s) => s.id === floor.staffId)).toEqual({
      id: floor.staffId,
      display_name: 'Staff Admin Ana',
      email: floor.email,
      role: { id: ROLE_IDS.floor, key: 'floor', name: 'Sala y barra' },
      is_active: true,
      has_pin: false,
      pin_locked: false,
      last_access_at: null,
    });
    expect(staff.some((s) => s.id === elsewhere.staffId)).toBe(false);
  });

  it('answers at most 100 people, the first by name, however many the venue has', async () => {
    const bulk = Array.from({ length: 101 }, (_, index) => ({
      userId: randomUUID(),
      staffId: randomUUID(),
      email: `staff-admin-bulk-${String(index)}@example.com`,
      name: `zzz Bulk ${String(index).padStart(3, '0')}`,
    }));
    await pool.query(`INSERT INTO users (id, email, password_hash, display_name, kind) VALUES ?`, [
      bulk.map((b) => [b.userId, b.email, 'x', b.name, 'staff']),
    ]);
    await pool.query(
      `INSERT INTO staff_members (id, venue_id, user_id, role_id, display_name, is_active) VALUES ?`,
      [bulk.map((b) => [b.staffId, VENUE_ID, b.userId, ROLE_IDS.floor, b.name, 1])],
    );
    try {
      const owner = await login(OWNER_EMAIL);

      const res = await send(makeApp(), 'get', STAFF, owner);

      const staff = (res.body as { staff: StaffRow[] }).staff;
      expect(res.status).toBe(200);
      expect(staff).toHaveLength(100);
      expect(staff.some((s) => s.email === OWNER_EMAIL)).toBe(true);
    } finally {
      await pool.query(`DELETE FROM staff_members WHERE user_id IN (?)`, [
        bulk.map((b) => b.userId),
      ]);
      await pool.query(`DELETE FROM users WHERE id IN (?)`, [bulk.map((b) => b.userId)]);
    }
  });

  it('returns only the public fields, never a PIN hash, password hash or token', async () => {
    const person = await createPerson({
      displayName: 'Staff Admin Sin Secretos',
      roleId: ROLE_IDS.floor,
    });
    await addPin(person.staffId, null);
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'get', STAFF, owner);

    expect(res.status).toBe(200);
    const row = (res.body as { staff: StaffRow[] }).staff.find((s) => s.id === person.staffId);
    expect(Object.keys(row ?? {}).sort()).toEqual([
      'display_name',
      'email',
      'has_pin',
      'id',
      'is_active',
      'last_access_at',
      'pin_locked',
      'role',
    ]);
    expect(row?.has_pin).toBe(true);
    expect(Object.keys(row?.role ?? {}).sort()).toEqual(['id', 'key', 'name']);
    expect(res.text).not.toContain('$argon2');
    expect(res.text).not.toContain('password');
  });

  it('reports pin_locked only while the lock lies in the future', async () => {
    const locked = await createPerson({
      displayName: 'Staff Admin Bloqueada',
      roleId: ROLE_IDS.floor,
    });
    const expired = await createPerson({
      displayName: 'Staff Admin Expirada',
      roleId: ROLE_IDS.floor,
    });
    await addPin(locked.staffId, new Date(Date.now() + 60 * 60 * 1000), 5);
    await addPin(expired.staffId, new Date(Date.now() - 60 * 60 * 1000), 5);
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'get', STAFF, owner);

    const staff = (res.body as { staff: StaffRow[] }).staff;
    expect(staff.find((s) => s.id === locked.staffId)).toMatchObject({
      has_pin: true,
      pin_locked: true,
    });
    expect(staff.find((s) => s.id === expired.staffId)).toMatchObject({
      has_pin: true,
      pin_locked: false,
    });
  });

  it('returns the stored last access time as a string', async () => {
    const person = await createPerson({
      displayName: 'Staff Admin Acceso',
      roleId: ROLE_IDS.floor,
    });
    const lastAccess = new Date('2026-11-01T10:00:00.000Z');
    await pool.query('UPDATE staff_members SET last_access_at = ? WHERE id = ?', [
      lastAccess,
      person.staffId,
    ]);
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'get', STAFF, owner);

    const row = (res.body as { staff: StaffRow[] }).staff.find((s) => s.id === person.staffId);
    expect(typeof row?.last_access_at).toBe('string');
    expect(Date.parse(row?.last_access_at ?? '')).toBe(lastAccess.getTime());
  });

  it('orders the list by display name, then by id', async () => {
    const bravo = await createPerson({ displayName: 'Staff Admin Bravo', roleId: ROLE_IDS.floor });
    const alfa = await createPerson({ displayName: 'Staff Admin Alfa', roleId: ROLE_IDS.floor });
    const twinA = await createPerson({ displayName: 'Staff Admin Igual', roleId: ROLE_IDS.floor });
    const twinB = await createPerson({ displayName: 'Staff Admin Igual', roleId: ROLE_IDS.floor });
    const twinIds = [twinA.staffId, twinB.staffId].sort();
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'get', STAFF, owner);

    const ours = new Set([alfa.staffId, bravo.staffId, twinA.staffId, twinB.staffId]);
    const listed = (res.body as { staff: StaffRow[] }).staff
      .map((s) => s.id)
      .filter((id) => ours.has(id));
    expect(listed).toEqual([alfa.staffId, bravo.staffId, ...twinIds]);
  });

  it('returns hostile display names as plain data', async () => {
    const hostile = `<img src=x onerror="alert(1)">'); DROP TABLE staff_members; --`;
    const person = await createPerson({ displayName: hostile, roleId: ROLE_IDS.floor });
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'get', STAFF, owner);

    const row = (res.body as { staff: StaffRow[] }).staff.find((s) => s.id === person.staffId);
    expect(row?.display_name).toBe(hostile);
    expect(res.headers['content-type']).toMatch(/application\/json/);
  });

  it('answers no-store on success', async () => {
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'get', STAFF, owner);

    expect(res.status).toBe(200);
    expect(res.headers['cache-control']).toBe('no-store');
  });

  it('answers 403 forbidden to floor and kitchen people', async () => {
    const floor = await createPerson({ displayName: 'Staff Admin Sala', roleId: ROLE_IDS.floor });
    const kitchen = await createPerson({
      displayName: 'Staff Admin Cocina',
      roleId: ROLE_IDS.kitchen,
    });

    for (const person of [floor, kitchen]) {
      const session = await login(person.email);
      const res = await send(makeApp(), 'get', STAFF, session);
      expect(res.status).toBe(403);
      expect(errorCode(res.body)).toBe('forbidden');
    }
  });

  it('answers 401 session_expired without a session', async () => {
    const res = await send(makeApp(), 'get', STAFF, ANONYMOUS);

    expect(res.status).toBe(401);
    expect(errorCode(res.body)).toBe('session_expired');
  });
});

describe('PATCH /api/v1/staff/:id', () => {
  it('answers 400 validation_error for an empty body, unknown fields or a malformed value', async () => {
    const person = await createPerson({
      displayName: 'Staff Admin Cuerpo',
      roleId: ROLE_IDS.floor,
    });
    const owner = await login(OWNER_EMAIL);
    const url = `${STAFF}/${person.staffId}`;
    const app = makeApp();

    const empty = await send(app, 'patch', url, owner, {});
    const extra = await send(app, 'patch', url, owner, { is_active: false, is_admin: true });
    const badRole = await send(app, 'patch', url, owner, { role_id: 'not-a-uuid' });
    const badActive = await send(app, 'patch', url, owner, { is_active: 'no' });

    for (const res of [empty, extra, badRole, badActive]) {
      expect(res.status).toBe(400);
      expect(errorCode(res.body)).toBe('validation_error');
    }
    expect((await memberOf(person.staffId))?.is_active).toBe(1);
  });

  it('answers 400 for a path id that is not a uuid, hostile text included', async () => {
    const owner = await login(OWNER_EMAIL);
    const app = makeApp();

    const plain = await send(app, 'patch', `${STAFF}/not-a-uuid`, owner, { is_active: false });
    const hostile = await send(
      app,
      'patch',
      `${STAFF}/${encodeURIComponent("1' OR '1'='1")}`,
      owner,
      { is_active: false },
    );

    expect(plain.status).toBe(400);
    expect(hostile.status).toBe(400);
    expect(errorCode(hostile.body)).toBe('validation_error');
  });

  it('answers 404 staff_not_found for an unknown id and for a person of another venue', async () => {
    const elsewhere = await createPerson({
      displayName: 'Staff Admin Otra Sede',
      roleId: ROLE_IDS.floor,
      venueId: OTHER_VENUE_ID,
    });
    const owner = await login(OWNER_EMAIL);
    const app = makeApp();

    const unknown = await send(app, 'patch', `${STAFF}/${randomUUID()}`, owner, {
      is_active: false,
    });
    const foreign = await send(app, 'patch', `${STAFF}/${elsewhere.staffId}`, owner, {
      is_active: false,
    });

    expect(unknown.status).toBe(404);
    expect(errorCode(unknown.body)).toBe('staff_not_found');
    expect(foreign.status).toBe(404);
    expect(errorCode(foreign.body)).toBe('staff_not_found');
    expect((await memberOf(elsewhere.staffId))?.is_active).toBe(1);
  });

  it('answers 422 role_not_found for an unknown role and changes nothing', async () => {
    const person = await createPerson({
      displayName: 'Staff Admin Rol Falso',
      roleId: ROLE_IDS.floor,
    });
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'patch', `${STAFF}/${person.staffId}`, owner, {
      role_id: randomUUID(),
    });

    expect(res.status).toBe(422);
    expect(errorCode(res.body)).toBe('role_not_found');
    expect((await memberOf(person.staffId))?.role_id).toBe(ROLE_IDS.floor);
  });

  it('changes the role, returns the staff row and writes one staff.updated audit entry', async () => {
    const person = await createPerson({
      displayName: 'Staff Admin Cambio',
      roleId: ROLE_IDS.floor,
    });
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'patch', `${STAFF}/${person.staffId}`, owner, {
      role_id: ROLE_IDS.kitchen,
    });

    expect(res.status).toBe(200);
    expect(res.body).toEqual({
      id: person.staffId,
      display_name: 'Staff Admin Cambio',
      email: person.email,
      role: { id: ROLE_IDS.kitchen, key: 'kitchen', name: 'Cocina' },
      is_active: true,
      has_pin: false,
      pin_locked: false,
      last_access_at: null,
    });
    expect((await memberOf(person.staffId))?.role_id).toBe(ROLE_IDS.kitchen);
    expect(await auditPayloads('staff.updated', person.staffId)).toHaveLength(1);
  });

  it('deactivates a person, revokes their sessions and refresh tokens and signs them out', async () => {
    const person = await createPerson({ displayName: 'Staff Admin Baja', roleId: ROLE_IDS.floor });
    const personSession = await login(person.email);
    expect(await activeSessionCount(person.userId)).toBeGreaterThan(0);
    expect(await activeRefreshCount(person.userId)).toBeGreaterThan(0);
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'patch', `${STAFF}/${person.staffId}`, owner, {
      is_active: false,
    });

    expect(res.status).toBe(200);
    expect((res.body as StaffRow).is_active).toBe(false);
    expect((await memberOf(person.staffId))?.is_active).toBe(0);
    expect(await activeSessionCount(person.userId)).toBe(0);
    expect(await activeRefreshCount(person.userId)).toBe(0);

    const next = await send(makeApp(), 'get', STAFF, personSession);
    expect(next.status).toBe(401);
    expect(errorCode(next.body)).toBe('session_expired');
  });

  it('answers 403 to floor and kitchen people, 401 without a session and 403 without CSRF', async () => {
    const person = await createPerson({
      displayName: 'Staff Admin Parche Objetivo',
      roleId: ROLE_IDS.floor,
    });
    const url = `${STAFF}/${person.staffId}`;
    const app = makeApp();

    for (const roleId of [ROLE_IDS.floor, ROLE_IDS.kitchen]) {
      const staff = await createPerson({ displayName: 'Staff Admin Parche Equipo', roleId });
      const forbidden = await send(app, 'patch', url, await login(staff.email), {
        is_active: false,
      });
      expect(forbidden.status).toBe(403);
      expect(errorCode(forbidden.body)).toBe('forbidden');
    }
    const owner = await login(OWNER_EMAIL);
    const anonymous = await send(app, 'patch', url, ANONYMOUS, { is_active: false });
    const noCsrf = await send(app, 'patch', url, owner, { is_active: false }, false);

    expect(anonymous.status).toBe(401);
    expect(errorCode(anonymous.body)).toBe('session_expired');
    expect(noCsrf.status).toBe(403);
    expect(errorCode(noCsrf.body)).toBe('csrf');
    expect((await memberOf(person.staffId))?.is_active).toBe(1);
  });
});

describe('PATCH /api/v1/staff/:id on the last active owner', () => {
  it('answers 409 last_owner when demoting or deactivating the only active owner', async () => {
    expect(await activeOwnerCount()).toBe(1);
    const owner = await login(OWNER_EMAIL);
    const app = makeApp();
    const url = `${STAFF}/${ownerStaffId}`;

    const demoted = await send(app, 'patch', url, owner, { role_id: ROLE_IDS.floor });
    const deactivated = await send(app, 'patch', url, owner, { is_active: false });

    expect(demoted.status).toBe(409);
    expect(errorCode(demoted.body)).toBe('last_owner');
    expect(deactivated.status).toBe(409);
    expect(errorCode(deactivated.body)).toBe('last_owner');
    expect(await memberOf(ownerStaffId)).toEqual({ role_id: ROLE_IDS.owner, is_active: 1 });
  });

  describe('when two owners demote each other at the same moment', () => {
    afterAll(async () => {
      await pool.query('UPDATE staff_members SET role_id = ?, is_active = 1 WHERE id = ?', [
        ROLE_IDS.owner,
        ownerStaffId,
      ]);
    });

    it('lets exactly one of the two requests succeed', async () => {
      expect(await activeOwnerCount()).toBe(1);
      const second = await createPerson({
        displayName: 'Staff Admin Socio',
        roleId: ROLE_IDS.owner,
      });
      const firstSession = await login(OWNER_EMAIL);
      const secondSession = await login(second.email);
      const app = makeApp();

      try {
        const results = await Promise.all([
          send(app, 'patch', `${STAFF}/${second.staffId}`, firstSession, {
            role_id: ROLE_IDS.floor,
          }),
          send(app, 'patch', `${STAFF}/${ownerStaffId}`, secondSession, {
            role_id: ROLE_IDS.floor,
          }),
        ]);

        expect(results.map((r) => r.status).sort()).toEqual([200, 409]);
        expect(await activeOwnerCount()).toBe(1);
      } finally {
        await pool.query('UPDATE staff_members SET is_active = 0 WHERE id = ?', [second.staffId]);
      }
    });
  });
});

describe('PUT /api/v1/staff/:id/pin', () => {
  it('answers 400 validation_error for an empty body, unknown fields or a non-string PIN', async () => {
    const person = await createPerson({
      displayName: 'Staff Admin Pin Cuerpo',
      roleId: ROLE_IDS.floor,
    });
    const owner = await login(OWNER_EMAIL);
    const url = `${STAFF}/${person.staffId}/pin`;
    const app = makeApp();

    const empty = await send(app, 'put', url, owner, {});
    const extra = await send(app, 'put', url, owner, { pin: '4826', confirm: '4826' });
    const numeric = await send(app, 'put', url, owner, { pin: 4826 });

    for (const res of [empty, extra, numeric]) {
      expect(res.status).toBe(400);
      expect(errorCode(res.body)).toBe('validation_error');
    }
    expect(
      await countOf('SELECT COUNT(*) AS total FROM staff_pins WHERE staff_id = ?', [
        person.staffId,
      ]),
    ).toBe(0);
  });

  it('answers 400 for a path id that is not a uuid', async () => {
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'put', `${STAFF}/not-a-uuid/pin`, owner, { pin: '4826' });

    expect(res.status).toBe(400);
    expect(errorCode(res.body)).toBe('validation_error');
  });

  it('answers 404 staff_not_found for an unknown id and for a person of another venue', async () => {
    const elsewhere = await createPerson({
      displayName: 'Staff Admin Pin Fuera',
      roleId: ROLE_IDS.floor,
      venueId: OTHER_VENUE_ID,
    });
    const owner = await login(OWNER_EMAIL);
    const app = makeApp();

    const unknown = await send(app, 'put', `${STAFF}/${randomUUID()}/pin`, owner, { pin: '4826' });
    const foreign = await send(app, 'put', `${STAFF}/${elsewhere.staffId}/pin`, owner, {
      pin: '4826',
    });

    expect(unknown.status).toBe(404);
    expect(errorCode(unknown.body)).toBe('staff_not_found');
    expect(foreign.status).toBe(404);
    expect(errorCode(foreign.body)).toBe('staff_not_found');
    expect(
      await countOf('SELECT COUNT(*) AS total FROM staff_pins WHERE staff_id = ?', [
        elsewhere.staffId,
      ]),
    ).toBe(0);
  });

  it('answers 422 weak_pin with the reasons for each weak or malformed PIN', async () => {
    const person = await createPerson({
      displayName: 'Staff Admin Pin Debil',
      roleId: ROLE_IDS.floor,
    });
    const owner = await login(OWNER_EMAIL);
    const url = `${STAFF}/${person.staffId}/pin`;
    const app = makeApp();

    const repeated = await send(app, 'put', url, owner, { pin: '1111' });
    const sequential = await send(app, 'put', url, owner, { pin: '1234' });
    const tooShort = await send(app, 'put', url, owner, { pin: '12' });
    const hostile = await send(app, 'put', url, owner, { pin: "1'; DROP TABLE staff_pins; --" });

    expect(repeated.status).toBe(422);
    expect(errorCode(repeated.body)).toBe('weak_pin');
    expect((repeated.body as { error: { reasons: string[] } }).error.reasons).toContain('repeated');
    expect((sequential.body as { error: { reasons: string[] } }).error.reasons).toContain(
      'sequential',
    );
    expect((tooShort.body as { error: { reasons: string[] } }).error.reasons).toContain(
      'not_four_digits',
    );
    expect(hostile.status).toBe(422);
    expect((hostile.body as { error: { reasons: string[] } }).error.reasons).toContain(
      'not_four_digits',
    );
    expect(
      await countOf('SELECT COUNT(*) AS total FROM staff_pins WHERE staff_id = ?', [
        person.staffId,
      ]),
    ).toBe(0);
  });

  it('sets a valid PIN, clears the lock and records who set it when', async () => {
    const person = await createPerson({
      displayName: 'Staff Admin Pin Bloqueado',
      roleId: ROLE_IDS.floor,
    });
    await addPin(person.staffId, new Date(Date.now() + 60 * 60 * 1000), 5);
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'put', `${STAFF}/${person.staffId}/pin`, owner, {
      pin: '4826',
    });

    expect(res.status).toBe(204);
    const [pin] = await rowsOf<PinRow>(
      `SELECT pin_hash, set_by, set_at, failed_count, locked_until
         FROM staff_pins WHERE staff_id = ?`,
      [person.staffId],
    );
    expect(pin?.set_by).toBe(ownerStaffId);
    expect(pin?.set_at).toBeInstanceOf(Date);
    expect(pin?.failed_count).toBe(0);
    expect(pin?.locked_until).toBeNull();
    expect(await argon2.verify((pin?.pin_hash ?? Buffer.alloc(0)).toString('utf8'), '4826')).toBe(
      true,
    );
  });

  it('writes a staff.pin_set audit entry that never contains the PIN', async () => {
    const person = await createPerson({
      displayName: 'Staff Admin Pin Auditoria',
      roleId: ROLE_IDS.floor,
    });
    const owner = await login(OWNER_EMAIL);

    await send(makeApp(), 'put', `${STAFF}/${person.staffId}/pin`, owner, { pin: '4826' });

    const entries = await auditPayloads('staff.pin_set', person.staffId);
    expect(entries).toHaveLength(1);
    expect(entries[0]).not.toContain('"4826"');
  });

  it('answers 403 forbidden to floor and kitchen people, 401 without a session and 403 without CSRF', async () => {
    const person = await createPerson({
      displayName: 'Staff Admin Pin Objetivo',
      roleId: ROLE_IDS.floor,
    });
    const url = `${STAFF}/${person.staffId}/pin`;
    const app = makeApp();

    for (const roleId of [ROLE_IDS.floor, ROLE_IDS.kitchen]) {
      const staff = await createPerson({ displayName: 'Staff Admin Pin Equipo', roleId });
      const forbidden = await send(app, 'put', url, await login(staff.email), { pin: '4826' });
      expect(forbidden.status).toBe(403);
      expect(errorCode(forbidden.body)).toBe('forbidden');
    }
    const owner = await login(OWNER_EMAIL);
    const anonymous = await send(app, 'put', url, ANONYMOUS, { pin: '4826' });
    const noCsrf = await send(app, 'put', url, owner, { pin: '4826' }, false);

    expect(anonymous.status).toBe(401);
    expect(errorCode(anonymous.body)).toBe('session_expired');
    expect(noCsrf.status).toBe(403);
    expect(errorCode(noCsrf.body)).toBe('csrf');
    expect(
      await countOf('SELECT COUNT(*) AS total FROM staff_pins WHERE staff_id = ?', [
        person.staffId,
      ]),
    ).toBe(0);
  });
});

describe('DELETE /api/v1/staff/:id', () => {
  it('soft deletes a person, revokes their access, unlinks their devices and hides them', async () => {
    const person = await createPerson({
      displayName: 'Staff Admin Baja Definitiva',
      roleId: ROLE_IDS.floor,
    });
    const personSession = await login(person.email);
    await pool.query(
      `INSERT INTO devices (id, venue_id, name, kind, remembered_staff_id) VALUES (?, ?, ?, 'staff_phone', ?)`,
      [randomUUID(), VENUE_ID, DEVICE_NAME, person.staffId],
    );
    expect(await activeSessionCount(person.userId)).toBeGreaterThan(0);
    const owner = await login(OWNER_EMAIL);
    const app = makeApp();

    const res = await send(app, 'delete', `${STAFF}/${person.staffId}`, owner);

    expect(res.status).toBe(204);
    const [member] = await rowsOf<DeletedMemberRow>(
      'SELECT is_active, deleted_at FROM staff_members WHERE id = ?',
      [person.staffId],
    );
    expect(member?.is_active).toBe(0);
    expect(member?.deleted_at).toBeInstanceOf(Date);
    expect(await activeSessionCount(person.userId)).toBe(0);
    expect(await activeRefreshCount(person.userId)).toBe(0);
    const [device] = await rowsOf<DeviceRow>(
      'SELECT remembered_staff_id FROM devices WHERE name = ?',
      [DEVICE_NAME],
    );
    expect(device?.remembered_staff_id).toBeNull();
    const list = await send(app, 'get', STAFF, owner);
    expect((list.body as { staff: StaffRow[] }).staff.some((s) => s.id === person.staffId)).toBe(
      false,
    );
    expect(await auditPayloads('staff.removed', person.staffId)).toHaveLength(1);
    const signedOut = await send(makeApp(), 'get', STAFF, personSession);
    expect(signedOut.status).toBe(401);
  });

  it('answers 404 for a person already deleted, and PATCH on them too', async () => {
    const person = await createPerson({
      displayName: 'Staff Admin Ya Borrada',
      roleId: ROLE_IDS.floor,
    });
    const owner = await login(OWNER_EMAIL);
    const app = makeApp();
    await send(app, 'delete', `${STAFF}/${person.staffId}`, owner);

    const again = await send(app, 'delete', `${STAFF}/${person.staffId}`, owner);
    const patched = await send(app, 'patch', `${STAFF}/${person.staffId}`, owner, {
      is_active: true,
    });

    expect(again.status).toBe(404);
    expect(errorCode(again.body)).toBe('staff_not_found');
    expect(patched.status).toBe(404);
    expect(errorCode(patched.body)).toBe('staff_not_found');
  });

  it('answers 409 last_owner for the only active owner and keeps them active', async () => {
    expect(await activeOwnerCount()).toBe(1);
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'delete', `${STAFF}/${ownerStaffId}`, owner);

    expect(res.status).toBe(409);
    expect(errorCode(res.body)).toBe('last_owner');
    expect(await memberOf(ownerStaffId)).toEqual({ role_id: ROLE_IDS.owner, is_active: 1 });
  });

  it('answers 404 for an unknown id and 400 for a path id that is not a uuid', async () => {
    const elsewhere = await createPerson({
      displayName: 'Staff Admin Borrar Fuera',
      roleId: ROLE_IDS.floor,
      venueId: OTHER_VENUE_ID,
    });
    const owner = await login(OWNER_EMAIL);
    const app = makeApp();

    const unknown = await send(app, 'delete', `${STAFF}/${randomUUID()}`, owner);
    const foreign = await send(app, 'delete', `${STAFF}/${elsewhere.staffId}`, owner);
    const malformed = await send(app, 'delete', `${STAFF}/not-a-uuid`, owner);

    expect(unknown.status).toBe(404);
    expect(foreign.status).toBe(404);
    expect(errorCode(foreign.body)).toBe('staff_not_found');
    expect(malformed.status).toBe(400);
    expect((await memberOf(elsewhere.staffId))?.is_active).toBe(1);
  });

  it('answers 403 to floor and kitchen people, 401 without a session and 403 without CSRF', async () => {
    const person = await createPerson({
      displayName: 'Staff Admin Borrar Objetivo',
      roleId: ROLE_IDS.floor,
    });
    const url = `${STAFF}/${person.staffId}`;
    const app = makeApp();

    for (const roleId of [ROLE_IDS.floor, ROLE_IDS.kitchen]) {
      const staff = await createPerson({ displayName: 'Staff Admin Borrar Equipo', roleId });
      const forbidden = await send(app, 'delete', url, await login(staff.email));
      expect(forbidden.status).toBe(403);
      expect(errorCode(forbidden.body)).toBe('forbidden');
    }
    const owner = await login(OWNER_EMAIL);
    const anonymous = await send(app, 'delete', url, ANONYMOUS);
    const noCsrf = await send(app, 'delete', url, owner, undefined, false);

    expect(anonymous.status).toBe(401);
    expect(errorCode(anonymous.body)).toBe('session_expired');
    expect(noCsrf.status).toBe(403);
    expect(errorCode(noCsrf.body)).toBe('csrf');
    expect((await memberOf(person.staffId))?.is_active).toBe(1);
  });

  it('lets a removed person be invited again and listed again once they accept', async () => {
    const person = await createPerson({
      displayName: 'Staff Admin Vuelve',
      roleId: ROLE_IDS.floor,
    });
    const owner = await login(OWNER_EMAIL);
    const app = makeApp();
    await send(app, 'delete', `${STAFF}/${person.staffId}`, owner);
    mailer.sent.length = 0;

    const invited = await send(app, 'post', STAFF, owner, {
      display_name: 'Staff Admin Vuelve',
      email: person.email,
      role_id: ROLE_IDS.floor,
    });
    expect(invited.status).toBe(201);
    expect((invited.body as { staff_id: string }).staff_id).toBe(person.staffId);

    const accepted = await accept(makeApp(), {
      token: lastToken(),
      password: PASSWORD,
      pin: '4826',
    });
    expect(accepted.status).toBe(200);

    const list = await send(makeApp(), 'get', STAFF, owner);
    const row = (list.body as { staff: StaffRow[] }).staff.find((s) => s.id === person.staffId);
    expect(row).toMatchObject({ is_active: true, role: { key: 'floor' } });
  });
});
