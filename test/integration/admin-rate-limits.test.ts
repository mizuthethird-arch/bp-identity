import { randomUUID } from 'node:crypto';
import { Writable } from 'node:stream';
import argon2 from 'argon2';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { ROLE_IDS } from '../../src/db/seed/reference-data.js';
import { createLogger } from '../../src/logger.js';
import { createMemoryStore } from '../../src/middleware/rate-limit.js';
import { runMigrations } from '../helpers/migrate.js';
import { clearLoginFixtures, seedLoginFixtures, VENUE_ID } from '../helpers/login-fixtures.js';
import { loginCsrf } from '../helpers/login-csrf.js';
import { pinProof } from '../helpers/pin-confirmation.js';

type App = ReturnType<typeof createApp>;

interface Session {
  access: string;
  csrf: string;
  proof: string;
}

interface Route {
  name: string;
  method: 'post' | 'patch' | 'put' | 'delete';
  path: string;
  body?: object;
  limit: number;
  windowSeconds: number;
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
const ORIGIN = 'http://127.0.0.1:5283';
const PASSWORD = 'Str0ng!Pass#1';
const OWNER_EMAIL = 'encargado@example.com';
const SECOND_OWNER_EMAIL = 'admin-limits-second@example.com';
const UNKNOWN_ID = randomUUID();
const HOUR = 3600;
const QUARTER_HOUR = 900;

/** Every authenticated admin mutation, with the per-staff limit that applies to it. */
const ROUTES: Route[] = [
  {
    name: 'invite',
    method: 'post',
    path: '/api/v1/staff',
    body: {},
    limit: 20,
    windowSeconds: HOUR,
  },
  {
    name: 'edit a person',
    method: 'patch',
    path: `/api/v1/staff/${UNKNOWN_ID}`,
    body: {},
    limit: 60,
    windowSeconds: QUARTER_HOUR,
  },
  {
    name: 'remove a person',
    method: 'delete',
    path: `/api/v1/staff/${UNKNOWN_ID}`,
    limit: 60,
    windowSeconds: QUARTER_HOUR,
  },
  {
    name: 'set a PIN',
    method: 'put',
    path: `/api/v1/staff/${UNKNOWN_ID}/pin`,
    body: {},
    limit: 30,
    windowSeconds: QUARTER_HOUR,
  },
  {
    name: 'set my own PIN',
    method: 'put',
    path: '/api/v1/staff/me/pin',
    body: {},
    limit: 30,
    windowSeconds: QUARTER_HOUR,
  },
  {
    name: 'replace role permissions',
    method: 'put',
    path: `/api/v1/roles/${UNKNOWN_ID}/permissions`,
    body: {},
    limit: 60,
    windowSeconds: QUARTER_HOUR,
  },
  {
    name: 'issue pairing codes',
    method: 'post',
    path: '/api/v1/devices/pairing-codes',
    body: {},
    limit: 20,
    windowSeconds: HOUR,
  },
  {
    name: 'revoke a device',
    method: 'delete',
    path: `/api/v1/devices/${UNKNOWN_ID}`,
    limit: 60,
    windowSeconds: QUARTER_HOUR,
  },
];

let pool: DbPool;

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
  const hash = await argon2.hash(PASSWORD);
  const userId = randomUUID();
  await pool.query(
    `INSERT INTO users (id, email, password_hash, display_name, kind) VALUES (?, ?, ?, ?, 'staff')`,
    [userId, SECOND_OWNER_EMAIL, hash, 'Second owner'],
  );
  await pool.query(
    `INSERT INTO staff_members (id, venue_id, user_id, role_id, display_name, is_active)
     VALUES (?, ?, ?, ?, 'Second owner', 1)`,
    [randomUUID(), VENUE_ID, userId, ROLE_IDS.owner],
  );
});

afterAll(async () => {
  await clearLoginFixtures(pool);
  await pool.end();
});

function makeApp(rateLimitStore = createMemoryStore()): App {
  return createApp({
    env: { ...env, CORS_ORIGINS: [ORIGIN] },
    logger,
    pool,
    rateLimitStore,
    mailer: { send: () => Promise.resolve() },
  });
}

async function login(app: App, email: string): Promise<Session> {
  const res = await request(app)
    .post('/api/v1/staff/auth/login')
    .use(loginCsrf())
    .send({ email, password: PASSWORD });
  expect(res.status).toBe(200);
  const raw = res.headers['set-cookie'];
  const lines = Array.isArray(raw) ? (raw as string[]) : [String(raw)];
  const valueOf = (name: string): string =>
    (lines.find((l) => l.startsWith(`${name}=`)) ?? '').split(';')[0]?.slice(name.length + 1) ?? '';
  const access = valueOf('bp_s_at');
  return { access, csrf: valueOf('bp_csrf'), proof: await pinProof(env, access) };
}

function send(app: App, route: Route, session: Session): request.Test {
  const call = request(app)[route.method](route.path);
  return call
    .set('Origin', ORIGIN)
    .set('X-CSRF-Token', session.csrf)
    .set('X-Pin-Confirmation', session.proof)
    .set('Cookie', `bp_s_at=${session.access}; bp_csrf=${session.csrf}`)
    .send(route.body ?? {});
}

describe('T049 admin mutations are limited per acting staff member', () => {
  it.each(ROUTES)(
    '$name answers 429 with Retry-After after its limit for one staff member',
    async (route) => {
      const app = makeApp();
      const owner = await login(app, OWNER_EMAIL);
      for (let i = 0; i < route.limit; i += 1) {
        expect((await send(app, route, owner)).status, `request ${String(i + 1)}`).not.toBe(429);
      }
      const limited = await send(app, route, owner);
      expect(limited.status).toBe(429);
      expect(limited.body).toEqual({
        error: { code: 'rate_limited', message: 'Too many requests. Try again later.' },
      });
      const retryAfter = Number(limited.headers['retry-after']);
      expect(retryAfter).toBeGreaterThan(route.windowSeconds - 60);
      expect(retryAfter).toBeLessThanOrEqual(route.windowSeconds);
    },
  );

  it('does not hold a second manager back on the same address', async () => {
    const app = makeApp();
    const first = await login(app, OWNER_EMAIL);
    const second = await login(app, SECOND_OWNER_EMAIL);
    const edit = ROUTES.find((route) => route.name === 'edit a person');
    if (edit === undefined) throw new Error('edit route missing from ROUTES');
    for (let i = 0; i < edit.limit; i += 1) {
      await send(app, edit, first);
    }
    expect((await send(app, edit, first)).status).toBe(429);
    expect((await send(app, edit, second)).status).not.toBe(429);
  });
});
