import { randomUUID } from 'node:crypto';
import { Writable } from 'node:stream';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { createLogger } from '../../src/logger.js';
import { createMemoryStore } from '../../src/middleware/rate-limit.js';
import { runMigrations } from '../helpers/migrate.js';
import { clearLoginFixtures, seedLoginFixtures, VENUE_ID } from '../helpers/login-fixtures.js';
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
const ORIGIN = 'http://127.0.0.1:5283';
const PASSWORD = 'Str0ng!Pass#1';
const OWNER_EMAIL = 'encargado@example.com';
const DAY_MS = 24 * 60 * 60 * 1000;
const NAME_PREFIX = 'list-test-';
const LIST_CAP = 200;

let pool: DbPool;

interface DeviceFixture {
  name: string;
  createdAt: Date;
  revokedAt: Date | null;
}

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
});

afterAll(async () => {
  await pool.query(`DELETE FROM devices WHERE name LIKE 'list-test-%'`);
  await clearLoginFixtures(pool);
  await pool.end();
});

async function insertDevices(devices: DeviceFixture[]): Promise<void> {
  if (devices.length === 0) return;
  await pool.query(
    `INSERT INTO devices (id, venue_id, name, kind, created_at, revoked_at) VALUES ?`,
    [
      devices.map((device) => [
        randomUUID(),
        VENUE_ID,
        device.name,
        'bar_tablet',
        device.createdAt,
        device.revokedAt,
      ]),
    ],
  );
}

function daysAgo(days: number): Date {
  return new Date(Date.now() - days * DAY_MS);
}

async function listedNames(): Promise<Array<{ name: string; revoked: boolean }>> {
  const app = createApp({
    env: { ...env, CORS_ORIGINS: [ORIGIN] },
    logger,
    pool,
    rateLimitStore: createMemoryStore(),
    mailer: { send: () => Promise.resolve() },
  });
  const login = await request(app)
    .post('/api/v1/staff/auth/login')
    .use(loginCsrf())
    .send({ email: OWNER_EMAIL, password: PASSWORD });
  const raw = login.headers['set-cookie'];
  const lines = Array.isArray(raw) ? (raw as string[]) : [String(raw)];
  const access = (lines.find((l) => l.startsWith('bp_s_at=')) ?? '').split(';')[0] ?? '';
  const res = await request(app).get('/api/v1/devices').set('Cookie', access);
  expect(res.status).toBe(200);
  const devices = (res.body as { devices: Array<{ name: string; revoked: boolean }> }).devices;
  return devices.map((device) => ({ name: device.name, revoked: device.revoked }));
}

describe('T049 device list keeps active devices and recent revocations only', () => {
  it('lists active devices however old, and revoked ones from the last 30 days', async () => {
    await insertDevices([
      { name: `${NAME_PREFIX}active-old`, createdAt: daysAgo(400), revokedAt: null },
      { name: `${NAME_PREFIX}revoked-old`, createdAt: daysAgo(90), revokedAt: daysAgo(40) },
      { name: `${NAME_PREFIX}revoked-recent`, createdAt: daysAgo(10), revokedAt: daysAgo(5) },
    ]);
    const names = (await listedNames()).map((device) => device.name);
    expect(names).toContain(`${NAME_PREFIX}active-old`);
    expect(names).toContain(`${NAME_PREFIX}revoked-recent`);
    expect(names).not.toContain(`${NAME_PREFIX}revoked-old`);
  });

  it('marks revoked devices and lists active ones first, newest first', async () => {
    await pool.query(`DELETE FROM devices WHERE name LIKE 'list-test-%'`);
    await insertDevices([
      { name: `${NAME_PREFIX}oldest`, createdAt: daysAgo(10), revokedAt: null },
      { name: `${NAME_PREFIX}newest`, createdAt: daysAgo(1), revokedAt: null },
      { name: `${NAME_PREFIX}middle-revoked`, createdAt: daysAgo(3), revokedAt: daysAgo(2) },
    ]);
    const listed = (await listedNames()).filter((device) => device.name.startsWith(NAME_PREFIX));
    expect(listed).toEqual([
      { name: `${NAME_PREFIX}newest`, revoked: false },
      { name: `${NAME_PREFIX}oldest`, revoked: false },
      { name: `${NAME_PREFIX}middle-revoked`, revoked: true },
    ]);
  });

  it('keeps active devices in the list even when recent revocations fill the cap', async () => {
    await pool.query(`DELETE FROM devices WHERE name LIKE 'list-test-%'`);
    const active = Array.from({ length: 3 }, (_, i) => ({
      name: `${NAME_PREFIX}keep-${String(i)}`,
      createdAt: daysAgo(400 + i),
      revokedAt: null,
    }));
    const revoked = Array.from({ length: 205 }, (_, i) => ({
      name: `${NAME_PREFIX}flood-${String(i).padStart(3, '0')}`,
      createdAt: daysAgo(1),
      revokedAt: daysAgo(1),
    }));
    await insertDevices([...active, ...revoked]);
    const listed = (await listedNames()).filter((device) => device.name.startsWith(NAME_PREFIX));
    expect(listed.filter((device) => !device.revoked).map((device) => device.name)).toEqual([
      `${NAME_PREFIX}keep-0`,
      `${NAME_PREFIX}keep-1`,
      `${NAME_PREFIX}keep-2`,
    ]);
  });

  it('answers at most 200 rows, the newest ones', async () => {
    await pool.query(`DELETE FROM devices WHERE name LIKE 'list-test-%'`);
    const fixtures = Array.from({ length: LIST_CAP + 5 }, (_, i) => ({
      name: `${NAME_PREFIX}cap-${String(i).padStart(3, '0')}`,
      // Later than every other device, so these are the newest rows of the venue.
      createdAt: new Date(Date.now() + (LIST_CAP + 5 - i) * 1000),
      revokedAt: null,
    }));
    await insertDevices(fixtures);
    const listed = (await listedNames()).filter((device) => device.name.startsWith(NAME_PREFIX));
    expect(listed).toHaveLength(LIST_CAP);
    expect(listed[0]?.name).toBe(`${NAME_PREFIX}cap-000`);
    expect(listed[LIST_CAP - 1]?.name).toBe(`${NAME_PREFIX}cap-199`);
  });
});
