import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import request from 'supertest';
import argon2 from 'argon2';
import { randomUUID } from 'node:crypto';
import { Writable } from 'node:stream';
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
const PEOPLE = '/api/v1/staff/auth/people';
const EMAILS = {
  floor: 'people-floor@example.com',
  withPin: 'people-with-pin@example.com',
  noPin: 'people-no-pin@example.com',
  inactive: 'people-inactive@example.com',
  removed: 'people-removed@example.com',
};
const LIKE = `SELECT id FROM users WHERE email LIKE 'people-%@example.com'`;
const STAFF = `SELECT id FROM staff_members WHERE user_id IN (${LIKE})`;

let pool: DbPool;

const makeApp = (): ReturnType<typeof createApp> =>
  createApp({ env: { ...env, CORS_ORIGINS: ['http://127.0.0.1:5283'] }, logger, pool, mailer });

async function addPerson(options: {
  email: string;
  name: string;
  roleId: string;
  active: boolean;
  pin: boolean;
  removed?: boolean;
}): Promise<void> {
  const userId = randomUUID();
  const staffId = randomUUID();
  await pool.query(
    `INSERT INTO users (id, email, password_hash, display_name, kind) VALUES (?, ?, ?, ?, 'staff')`,
    [userId, options.email, await argon2.hash(PASSWORD), options.name],
  );
  await pool.query(
    `INSERT INTO staff_members (id, venue_id, user_id, role_id, display_name, is_active, deleted_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
    [
      staffId,
      VENUE_ID,
      userId,
      options.roleId,
      options.name,
      options.active ? 1 : 0,
      options.removed === true ? new Date() : null,
    ],
  );
  if (options.pin) {
    await pool.query(`INSERT INTO staff_pins (staff_id, pin_hash) VALUES (?, ?)`, [
      staffId,
      Buffer.from(await argon2.hash('6042'), 'utf8'),
    ]);
  }
}

async function clean(): Promise<void> {
  await pool.query(
    `DELETE FROM refresh_tokens WHERE session_id IN (SELECT id FROM sessions WHERE user_id IN (${LIKE}))`,
  );
  await pool.query(`DELETE FROM sessions WHERE user_id IN (${LIKE})`);
  await pool.query(`DELETE FROM staff_pins WHERE staff_id IN (${STAFF})`);
  await pool.query(`DELETE FROM staff_members WHERE user_id IN (${LIKE})`);
  await pool.query(`DELETE FROM users WHERE email LIKE 'people-%@example.com'`);
}

async function loginFloor(): Promise<string> {
  const res = await request(makeApp())
    .post('/api/v1/staff/auth/login')
    .use(loginCsrf())
    .send({ email: EMAILS.floor, password: PASSWORD });
  const raw: unknown = res.headers['set-cookie'];
  const lines = Array.isArray(raw) ? raw.filter((v): v is string => typeof v === 'string') : [];
  const line = lines.find((l) => l.startsWith('bp_s_at=')) ?? '';
  return line.slice('bp_s_at='.length).split(';')[0] ?? '';
}

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
  await clean();
  await addPerson({
    email: EMAILS.floor,
    name: 'Zoe Sala',
    roleId: ROLE_IDS.floor,
    active: true,
    pin: true,
  });
  await addPerson({
    email: EMAILS.withPin,
    name: 'Ana Cocina',
    roleId: ROLE_IDS.kitchen,
    active: true,
    pin: true,
  });
  await addPerson({
    email: EMAILS.noPin,
    name: 'Sin Pin',
    roleId: ROLE_IDS.floor,
    active: true,
    pin: false,
  });
  await addPerson({
    email: EMAILS.inactive,
    name: 'Inactivo',
    roleId: ROLE_IDS.floor,
    active: false,
    pin: true,
  });
  await addPerson({
    email: EMAILS.removed,
    name: 'Quitada',
    roleId: ROLE_IDS.floor,
    active: true,
    pin: true,
    removed: true,
  });
});

afterAll(async () => {
  await clean();
  await clearLoginFixtures(pool);
  await pool.end();
});

describe('GET /api/v1/staff/auth/people', () => {
  it('needs a signed-in staff session', async () => {
    const res = await request(makeApp()).get(PEOPLE);
    expect(res.status).toBe(401);
  });

  it('lists active people with a PIN for any signed-in person, without email or ids of accounts', async () => {
    const access = await loginFloor();
    const res = await request(makeApp()).get(PEOPLE).set('Cookie', `bp_s_at=${access}`);
    expect(res.status).toBe(200);
    expect(res.headers['cache-control']).toBe('no-store');
    const names = (res.body as { people: { display_name: string }[] }).people.map(
      (p) => p.display_name,
    );
    expect(names).toContain('Ana Cocina');
    expect(names).toContain('Zoe Sala');
    expect(names).not.toContain('Sin Pin');
    expect(names).not.toContain('Inactivo');
    expect(names).not.toContain('Quitada');
    expect(names).toEqual([...names].sort((a, b) => a.localeCompare(b)));
    for (const person of (res.body as { people: object[] }).people) {
      expect(Object.keys(person).sort()).toEqual(['display_name', 'id', 'is_self', 'role_name']);
    }
  });

  it('marks the caller as is_self', async () => {
    const access = await loginFloor();
    const res = await request(makeApp()).get(PEOPLE).set('Cookie', `bp_s_at=${access}`);
    const people = (res.body as { people: { display_name: string; is_self: boolean }[] }).people;
    expect(people.find((p) => p.display_name === 'Zoe Sala')?.is_self).toBe(true);
    expect(people.find((p) => p.display_name === 'Ana Cocina')?.is_self).toBe(false);
  });
});
