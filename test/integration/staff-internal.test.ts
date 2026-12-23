import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { randomUUID } from 'node:crypto';
import { Writable } from 'node:stream';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { ROLE_IDS } from '../../src/db/seed/reference-data.js';
import { createPinService } from '../../src/auth/pin.service.js';
import type { Mailer } from '../../src/mail/mailer.js';
import type { ServiceClient } from '../../src/auth/service-token.service.js';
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
const PIN = '6042';
const WRONG_PIN = '9173';
const OTHER_VENUE_ID = '99999999-9999-4999-8999-999999999999';
const STAFFING_SECRET = 'staffing-secret';
const clients: ServiceClient[] = [
  { id: 'staffing', scopes: ['staff.read', 'staff.pin'], secret: STAFFING_SECRET },
];
const USERS = `SELECT id FROM users WHERE email LIKE 'staff-internal-%@example.com'`;
const STAFF = `SELECT id FROM staff_members WHERE user_id IN (${USERS})`;

interface PersonOptions {
  name?: string;
  roleId?: string;
  active?: boolean;
  removed?: boolean;
  pin?: boolean;
  venueId?: string;
}

interface PinCheck {
  result: string;
  attempts_left: number | null;
  locked_until: string | null;
}

interface StaffPerson {
  id: string;
  name: string;
  is_active: boolean;
}

let pool: DbPool;

const app = (): ReturnType<typeof createApp> =>
  createApp({
    env: { ...env, CORS_ORIGINS: ['http://127.0.0.1:5283'] },
    logger,
    pool,
    mailer,
    serviceClients: clients,
  });

/** Adds a person, active and with the PIN unless the options say otherwise, and returns the staff id. */
async function addPerson(options: PersonOptions = {}): Promise<string> {
  const { name = 'Marta Ríos', active = true, removed = false, pin = true } = options;
  const userId = randomUUID();
  const staffId = randomUUID();
  await pool.query(
    `INSERT INTO users (id, email, password_hash, display_name, phone_e164, kind)
     VALUES (?, ?, 'unused', ?, '+34986123456', 'staff')`,
    [userId, `staff-internal-${userId}@example.com`, name],
  );
  await pool.query(
    `INSERT INTO staff_members (id, venue_id, user_id, role_id, display_name, is_active, deleted_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
    [
      staffId,
      options.venueId ?? VENUE_ID,
      userId,
      options.roleId ?? ROLE_IDS.floor,
      name,
      active ? 1 : 0,
      removed ? new Date() : null,
    ],
  );
  if (pin) await createPinService({ pool }).setPin(staffId, PIN);
  return staffId;
}

async function removePeople(): Promise<void> {
  await pool.query(`DELETE FROM staff_pins WHERE staff_id IN (${STAFF})`);
  await pool.query(`DELETE FROM staff_members WHERE user_id IN (${USERS})`);
  await pool.query(`DELETE FROM users WHERE email LIKE 'staff-internal-%@example.com'`);
}

async function serviceToken(scope: string): Promise<string> {
  const issued = await request(app()).post('/internal/oauth/token').type('form').send({
    grant_type: 'client_credentials',
    client_id: 'staffing',
    client_secret: STAFFING_SECRET,
    scope,
  });
  expect(issued.status).toBe(200);
  return (issued.body as { access_token: string }).access_token;
}

async function staffToken(): Promise<string> {
  const res = await request(app())
    .post('/api/v1/staff/auth/login')
    .use(loginCsrf())
    .send({ email: 'encargado@example.com', password: PASSWORD });
  expect(res.status).toBe(200);
  const cookies = res.headers['set-cookie'] as unknown as string[];
  const name = `${env.COOKIE_NAME_PREFIX}bp_s_at=`;
  const line = cookies.find((cookie) => cookie.startsWith(name)) ?? '';
  return line.slice(name.length).split(';')[0] ?? '';
}

async function getStaff(token?: string): Promise<request.Response> {
  const call = request(app()).get('/internal/staff');
  return token === undefined ? call : call.set('Authorization', `Bearer ${token}`);
}

async function postPin(staffId: string, body: object, token?: string): Promise<request.Response> {
  const call = request(app()).post(`/internal/staff/${staffId}/pin-check`);
  return token === undefined
    ? call.send(body)
    : call.set('Authorization', `Bearer ${token}`).send(body);
}

async function checkPin(staffId: string, body: object): Promise<request.Response> {
  return postPin(staffId, body, await serviceToken('staff.pin'));
}

const pinCheckOf = (res: request.Response): PinCheck => res.body as PinCheck;

function expectRefusal(res: request.Response, status: number, code: string): void {
  expect(res.status).toBe(status);
  expect((res.body as { error: { code: string } }).error.code).toBe(code);
}

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
  await pool.query(`INSERT IGNORE INTO venues (id, name) VALUES (?, 'Other Venue')`, [
    OTHER_VENUE_ID,
  ]);
});

beforeEach(async () => {
  await pool.query('DELETE FROM auth_attempts');
  await removePeople();
});

afterAll(async () => {
  await removePeople();
  await pool.query('DELETE FROM venues WHERE id = ?', [OTHER_VENUE_ID]);
  await clearLoginFixtures(pool);
  await pool.end();
});

describe('GET /internal/staff?permission=', () => {
  const withPermission = async (permission: string): Promise<request.Response> =>
    request(app())
      .get('/internal/staff')
      .query({ permission })
      .set('Authorization', `Bearer ${await serviceToken('staff.read')}`);

  it('lists only the active people whose role has the permission', async () => {
    const roleId = ROLE_IDS.owner;
    const boss = await addPerson({ name: 'Marta Ríos', roleId });
    const others = [
      await addPerson({ name: 'Ana Gil' }),
      await addPerson({ name: 'Pablo Soto', roleId, active: false }),
      await addPerson({ name: 'Lucía Vidal', roleId, removed: true }),
      await addPerson({ name: 'Iria Paz', roleId, venueId: OTHER_VENUE_ID }),
    ];
    const { staff } = (await withPermission('staff.manage')).body as { staff: StaffPerson[] };
    expect(staff).toContainEqual({ id: boss, name: 'Marta Ríos', is_active: true });
    expect(staff.filter(({ id }) => others.includes(id))).toEqual([]);
    expect((await withPermission('nobody.has')).body).toEqual({ staff: [] });
  });

  it('refuses something that is not a permission', async () => {
    expectRefusal(await withPermission('a b'), 400, 'validation_error');
  });
});

describe('GET /internal/staff', () => {
  it('lists everybody of the venue, with the inactive and the removed as not active', async () => {
    const active = await addPerson({ name: 'Marta Ríos' });
    const inactive = await addPerson({ name: 'Pablo Soto', active: false });
    const removed = await addPerson({ name: 'Lucía Vidal', removed: true });
    const res = await getStaff(await serviceToken('staff.read'));
    expect(res.status).toBe(200);
    expect(res.headers['cache-control']).toBe('no-store');
    const { staff } = res.body as { staff: StaffPerson[] };
    expect(staff).toContainEqual({ id: active, name: 'Marta Ríos', is_active: true });
    expect(staff).toContainEqual({ id: inactive, name: 'Pablo Soto', is_active: false });
    expect(staff).toContainEqual({ id: removed, name: 'Lucía Vidal', is_active: false });
  });

  it('gives only the id, the name and if the person is active', async () => {
    await addPerson();
    const res = await getStaff(await serviceToken('staff.read'));
    expect(Object.keys(res.body as object)).toEqual(['staff']);
    for (const person of (res.body as { staff: StaffPerson[] }).staff) {
      expect(Object.keys(person).sort()).toEqual(['id', 'is_active', 'name']);
    }
    expect(res.text).not.toContain('staff-internal-');
    expect(res.text).not.toContain('+34986123456');
  });

  it('leaves out the people of another venue', async () => {
    const other = await addPerson({ venueId: OTHER_VENUE_ID });
    const res = await getStaff(await serviceToken('staff.read'));
    expect(res.status).toBe(200);
    expect(res.text).not.toContain(other);
  });

  it('refuses a call without a token, with a bad one and with a staff session', async () => {
    for (const token of [undefined, 'nope', await staffToken()]) {
      const res = await getStaff(token);
      expect(res.status).toBe(401);
      expect(res.headers['cache-control']).toBe('no-store');
      expect(res.body).not.toHaveProperty('staff');
    }
  });

  it('refuses a token that can only check PINs', async () => {
    const res = await getStaff(await serviceToken('staff.pin'));
    expectRefusal(res, 403, 'forbidden');
    expect(res.headers['cache-control']).toBe('no-store');
  });
});

describe('POST /internal/staff/{id}/pin-check', () => {
  it('answers ok for the right PIN and never repeats it', async () => {
    const res = await checkPin(await addPerson(), { pin: PIN });
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ result: 'ok', attempts_left: null, locked_until: null });
    expect(res.headers['cache-control']).toBe('no-store');
    expect(res.text).not.toContain(PIN);
  });

  it('counts down the attempts left for a wrong PIN and never repeats it', async () => {
    const staffId = await addPerson();
    for (const left of [4, 3, 2, 1]) {
      const res = await checkPin(staffId, { pin: WRONG_PIN });
      expect(res.status).toBe(200);
      expect(res.body).toEqual({ result: 'wrong_pin', attempts_left: left, locked_until: null });
      expect(res.headers['cache-control']).toBe('no-store');
      expect(res.text).not.toContain(WRONG_PIN);
    }
  });

  it('starts the count again after the right PIN', async () => {
    const staffId = await addPerson();
    await checkPin(staffId, { pin: WRONG_PIN });
    await checkPin(staffId, { pin: WRONG_PIN });
    expect(pinCheckOf(await checkPin(staffId, { pin: PIN })).result).toBe('ok');
    expect(pinCheckOf(await checkPin(staffId, { pin: WRONG_PIN })).attempts_left).toBe(4);
  });

  it('locks at the fifth wrong PIN, and then refuses the right one too', async () => {
    const staffId = await addPerson();
    for (let i = 0; i < 4; i += 1) await checkPin(staffId, { pin: WRONG_PIN });
    const fifth = await checkPin(staffId, { pin: WRONG_PIN });
    expect(fifth.status).toBe(200);
    expect(pinCheckOf(fifth).result).toBe('locked');
    expect(Date.parse(pinCheckOf(fifth).locked_until ?? '')).toBeGreaterThan(Date.now());

    const right = await checkPin(staffId, { pin: PIN });
    expect(right.status).toBe(200);
    expect(pinCheckOf(right).result).toBe('locked');
    expect(Date.parse(pinCheckOf(right).locked_until ?? '')).toBeGreaterThan(Date.now());
  });

  it('locks only the person whose PIN was wrong', async () => {
    const locked = await addPerson();
    const other = await addPerson({ name: 'Pablo Soto' });
    for (let i = 0; i < 5; i += 1) await checkPin(locked, { pin: WRONG_PIN });
    expect(pinCheckOf(await checkPin(other, { pin: PIN })).result).toBe('ok');
  });

  it('answers no_pin for a person who has not set one', async () => {
    const res = await checkPin(await addPerson({ pin: false }), { pin: PIN });
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ result: 'no_pin', attempts_left: null, locked_until: null });
  });

  it('answers 404 for an unknown, inactive or removed person and for one of another venue', async () => {
    const ids = [
      randomUUID(),
      'nope',
      await addPerson({ active: false }),
      await addPerson({ removed: true }),
      await addPerson({ venueId: OTHER_VENUE_ID }),
    ];
    for (const id of ids) {
      const res = await checkPin(id, { pin: PIN });
      expectRefusal(res, 404, 'not_found');
      expect(res.headers['cache-control']).toBe('no-store');
    }
  });

  it('answers 400 for a body without a valid PIN and does not count it as an attempt', async () => {
    const staffId = await addPerson();
    const bodies = [
      {},
      { pin: '' },
      { pin: 'abcd' },
      { pin: '604' },
      { pin: '604260426' },
      { pin: 6042 },
      { pin: ` ${PIN}` },
      { pin: PIN, staff_id: staffId },
    ];
    for (const body of bodies) {
      const res = await checkPin(staffId, body);
      expectRefusal(res, 400, 'validation_error');
      expect(res.headers['cache-control']).toBe('no-store');
    }
    expect(pinCheckOf(await checkPin(staffId, { pin: WRONG_PIN })).attempts_left).toBe(4);
  });

  it('refuses a call without a token, with a bad one and with a staff session', async () => {
    const staffId = await addPerson();
    for (const token of [undefined, 'nope', await staffToken()]) {
      const res = await postPin(staffId, { pin: PIN }, token);
      expect(res.status).toBe(401);
      expect(res.headers['cache-control']).toBe('no-store');
      expect(res.body).not.toHaveProperty('result');
    }
  });

  it('refuses a token that can only read the staff, without counting an attempt', async () => {
    const staffId = await addPerson();
    const res = await postPin(staffId, { pin: WRONG_PIN }, await serviceToken('staff.read'));
    expectRefusal(res, 403, 'forbidden');
    expect(res.headers['cache-control']).toBe('no-store');
    expect(pinCheckOf(await checkPin(staffId, { pin: WRONG_PIN })).attempts_left).toBe(4);
  });
});
