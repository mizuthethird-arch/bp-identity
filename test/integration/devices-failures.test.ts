import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import { randomBytes } from 'node:crypto';
import { Writable } from 'node:stream';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import {
  findPairedDeviceId,
  listDevicesOfVenue,
  lockActiveDeviceOfVenue,
} from '../../src/auth/repositories/device.repository.js';
import {
  consumePairingCode,
  insertPairingCode,
} from '../../src/auth/repositories/device-pairing.repository.js';
import { cookieSpec } from '../../src/auth/cookies.js';
import { runMigrations } from '../helpers/migrate.js';
import { seedLoginFixtures, clearLoginFixtures } from '../helpers/login-fixtures.js';
import { loginCsrf } from '../helpers/login-csrf.js';
import { pinProof } from '../helpers/pin-confirmation.js';

// A repository call that fails makes the route answer 500 with the generic body. Each test
// makes exactly one call fail, so nothing else in the database changes.

vi.mock('../../src/auth/repositories/device.repository.js', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('../../src/auth/repositories/device.repository.js')>();
  return {
    ...actual,
    listDevicesOfVenue: vi.fn(actual.listDevicesOfVenue),
    lockActiveDeviceOfVenue: vi.fn(actual.lockActiveDeviceOfVenue),
    findPairedDeviceId: vi.fn(actual.findPairedDeviceId),
  };
});

vi.mock('../../src/auth/repositories/device-pairing.repository.js', async (importOriginal) => {
  const actual =
    await importOriginal<
      typeof import('../../src/auth/repositories/device-pairing.repository.js')
    >();
  return {
    ...actual,
    insertPairingCode: vi.fn(actual.insertPairingCode),
    consumePairingCode: vi.fn(actual.consumePairingCode),
  };
});

const env = parseEnv(process.env);
const logger = createLogger(
  'silent',
  new Writable({
    write: (_c, _e, cb) => {
      cb();
    },
  }),
);
const mailer = { send: () => Promise.resolve() };
const deviceCookie = cookieSpec('device', {
  prefix: env.COOKIE_NAME_PREFIX,
  secure: env.COOKIE_SECURE,
});
const PASSWORD = 'Str0ng!Pass#1';
const OWNER_EMAIL = 'encargado@example.com';
const ORIGIN = 'http://127.0.0.1:5283';
const LOGIN = '/api/v1/staff/auth/login';
const INTERNAL_BODY = { error: { code: 'internal', message: 'Internal server error' } };
const DEVICE_ID = '99999999-9999-4999-8999-999999999999';
const HEARTBEAT_CSRF = 'failures-csrf-token';

let pool: DbPool;

const makeApp = (): ReturnType<typeof createApp> =>
  createApp({ env: { ...env, CORS_ORIGINS: [ORIGIN] }, logger, pool, mailer });

async function owner(): Promise<{ access: string; csrf: string }> {
  const res = await request(makeApp()).post(LOGIN).use(loginCsrf()).send({
    email: OWNER_EMAIL,
    password: PASSWORD,
  });
  expect(res.status).toBe(200);
  const lines = (res.headers['set-cookie'] ?? []) as string[];
  const read = (name: string): string =>
    lines
      .find((l) => l.startsWith(`${name}=`))
      ?.split(';')[0]
      ?.slice(name.length + 1) ?? '';
  return { access: read('bp_s_at'), csrf: read('bp_csrf') };
}

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
});

afterAll(async () => {
  try {
    await clearLoginFixtures(pool);
  } finally {
    await pool.end();
  }
});

describe('devices routes answer 500 when a repository call fails', () => {
  it('GET /api/v1/devices', async () => {
    const session = await owner();
    vi.mocked(listDevicesOfVenue).mockRejectedValueOnce(new Error('boom'));

    const res = await request(makeApp())
      .get('/api/v1/devices')
      .set('Cookie', `bp_s_at=${session.access}`);

    expect(res.status).toBe(500);
    expect(res.body).toEqual(INTERNAL_BODY);
  });

  it('POST /api/v1/devices/pairing-codes', async () => {
    const session = await owner();
    vi.mocked(insertPairingCode).mockRejectedValueOnce(new Error('boom'));

    const res = await request(makeApp())
      .post('/api/v1/devices/pairing-codes')
      .set('Origin', ORIGIN)
      .set('X-CSRF-Token', session.csrf)
      .set('Cookie', `bp_s_at=${session.access}; bp_csrf=${session.csrf}`)
      .send({ kind: 'console_tablet', name: 'Barra fallo' });

    expect(res.status).toBe(500);
    expect(res.body).toEqual(INTERNAL_BODY);
  });

  it('POST /api/v1/devices/pair', async () => {
    vi.mocked(consumePairingCode).mockRejectedValueOnce(new Error('boom'));

    const res = await request(makeApp())
      .post('/api/v1/devices/pair')
      .set('Origin', ORIGIN)
      .set('X-CSRF-Token', 'pair-failure')
      .set('Cookie', 'bp_csrf=pair-failure')
      .send({ code: '123456' });

    expect(res.status).toBe(500);
    expect(res.body).toEqual(INTERNAL_BODY);
  });

  it('POST /api/v1/devices/heartbeat', async () => {
    vi.mocked(findPairedDeviceId).mockRejectedValueOnce(new Error('boom'));

    const res = await request(makeApp())
      .post('/api/v1/devices/heartbeat')
      .set('Origin', ORIGIN)
      .set('X-CSRF-Token', HEARTBEAT_CSRF)
      .set(
        'Cookie',
        `bp_csrf=${HEARTBEAT_CSRF}; ${deviceCookie.name}=${randomBytes(32).toString('base64url')}`,
      );

    expect(res.status).toBe(500);
    expect(res.body).toEqual(INTERNAL_BODY);
  });

  it('DELETE /api/v1/devices/:id', async () => {
    const session = await owner();
    vi.mocked(lockActiveDeviceOfVenue).mockRejectedValueOnce(new Error('boom'));

    const res = await request(makeApp())
      .delete(`/api/v1/devices/${DEVICE_ID}`)
      .set('X-Pin-Confirmation', await pinProof(env, session.access))
      .set('Origin', ORIGIN)
      .set('X-CSRF-Token', session.csrf)
      .set('Cookie', `bp_s_at=${session.access}; bp_csrf=${session.csrf}`);

    expect(res.status).toBe(500);
    expect(res.body).toEqual(INTERNAL_BODY);
  });
});
