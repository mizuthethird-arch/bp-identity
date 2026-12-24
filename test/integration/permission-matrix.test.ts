import { fileURLToPath } from 'node:url';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { Writable } from 'node:stream';
import argon2 from 'argon2';
import request from 'supertest';
import { parse } from 'yaml';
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

// Permission matrix: every operation of the identity contract, read from its x-access field,
// answers the callers that field allows. pub is not refused without a session. auth and
// admin:<perm> answer 401 without one, and admin:<perm> answers 403 to a staff member without
// the permission.

type Method = 'get' | 'post' | 'put' | 'patch' | 'delete';
const METHODS: Method[] = ['get', 'post', 'put', 'patch', 'delete'];

interface ContractOperation {
  'x-access'?: string;
}

interface Contract {
  paths: Record<string, Partial<Record<Method, ContractOperation>>>;
}

interface MatrixCase {
  key: string;
  method: Method;
  url: string;
  access: string;
}

const contract = parse(
  readFileSync(
    fileURLToPath(import.meta.resolve('@barpraza/contracts/openapi/identity.yaml')),
    'utf8',
  ),
) as Contract;

/**
 * Where the contract's x-access differs from how the route is built, the matrix checks the
 * built behaviour. Each entry is a contract fix to make
 * upstream in @barpraza/contracts.
 * - switch runs behind requireAuth, so it is auth, not pub.
 * - the remembered-device routes and Google sign-in take their credential from a cookie or an
 *   OAuth code, not from a session, so they are pub.
 * - the second step of the sign-in answers 401 without the cookie of the first step.
 */
const SECOND_FACTOR = '/staff/auth/second-factor';
const ACCESS_OVERRIDES: Record<string, string> = {
  'POST /staff/auth/switch': 'auth',
  'GET /staff/auth/device': 'pub',
  'DELETE /staff/auth/device': 'pub',
  'POST /auth/google': 'pub',
  [`GET ${SECOND_FACTOR}`]: 'auth',
  [`POST ${SECOND_FACTOR}`]: 'auth',
  [`POST ${SECOND_FACTOR}/totp`]: 'auth',
  [`POST ${SECOND_FACTOR}/totp/confirm`]: 'auth',
  [`POST ${SECOND_FACTOR}/passkey/options`]: 'auth',
  [`POST ${SECOND_FACTOR}/passkey`]: 'auth',
};

const UNKNOWN_ID = randomUUID();
const ORIGIN = 'http://127.0.0.1:5283';
const CSRF = 'permission-matrix-csrf';
const PASSWORD = 'Str0ng!Pass#1';
const FLOOR_EMAIL = 'matrix-floor@example.com';

const env = parseEnv(process.env);
const logger = createLogger(
  'silent',
  new Writable({
    write: (_c, _e, cb) => {
      cb();
    },
  }),
);

const CASES: MatrixCase[] = Object.entries(contract.paths).flatMap(([path, operations]) =>
  METHODS.flatMap((method) => {
    const operation = operations[method];
    const key = `${method.toUpperCase()} ${path}`;
    if (operation === undefined) return [];
    return [
      {
        key,
        method,
        url: `/api/v1${path.replace(/\{[^}]+\}/g, UNKNOWN_ID)}`,
        access: ACCESS_OVERRIDES[key] ?? operation['x-access'] ?? '',
      },
    ];
  }),
);

/** The cases with the given access value, or every admin:<permission> case for 'admin:'. */
function byAccess(access: string): MatrixCase[] {
  return CASES.filter((item) =>
    access === 'admin:' ? item.access.startsWith('admin:') : item.access === access,
  );
}

let pool: DbPool;
let app: ReturnType<typeof createApp>;
let floorCookie = '';

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
  const userId = randomUUID();
  await pool.query(
    `INSERT INTO users (id, email, password_hash, display_name, kind) VALUES (?, ?, ?, ?, 'staff')`,
    [userId, FLOOR_EMAIL, await argon2.hash(PASSWORD), 'Matrix floor'],
  );
  await pool.query(
    `INSERT INTO staff_members (id, venue_id, user_id, role_id, display_name, is_active)
     VALUES (?, ?, ?, ?, 'Matrix floor', 1)`,
    [randomUUID(), VENUE_ID, userId, ROLE_IDS.floor],
  );
  app = createApp({
    env: { ...env, CORS_ORIGINS: [ORIGIN] },
    logger,
    pool,
    rateLimitStore: createMemoryStore(),
    mailer: { send: () => Promise.resolve() },
  });
  const login = await request(app)
    .post('/api/v1/staff/auth/login')
    .use(loginCsrf())
    .send({ email: FLOOR_EMAIL, password: PASSWORD });
  expect(login.status).toBe(200);
  const raw = login.headers['set-cookie'];
  const lines = Array.isArray(raw) ? (raw as string[]) : [String(raw)];
  floorCookie = (lines.find((line) => line.startsWith('bp_s_at=')) ?? '').split(';')[0] ?? '';
});

afterAll(async () => {
  await clearLoginFixtures(pool);
  await pool.end();
});

/** Sends a case with a valid Origin and CSRF pair, so only the auth guard decides the answer. */
function call(item: MatrixCase, cookies: string): request.Test {
  const agent = request(app);
  const req = agent[item.method](item.url)
    .set('Origin', ORIGIN)
    .set('X-CSRF-Token', CSRF)
    .set('Cookie', [`bp_csrf=${CSRF}`, cookies].filter((c) => c !== '').join('; '));
  return item.method === 'get' ? req : req.send({});
}

describe('T049 permission matrix over the identity contract', () => {
  it('reads the operations the contract declares', () => {
    expect(CASES.length).toBeGreaterThan(30);
    expect(CASES.find((item) => item.key === 'POST /staff/auth/switch')?.access).toBe('auth');
  });

  it.each(byAccess('pub'))('$key answers without a session', async (item) => {
    const res = await call(item, '');
    expect({ key: item.key, refused: [401, 403].includes(res.status) }).toEqual({
      key: item.key,
      refused: false,
    });
  });

  it.each(byAccess('auth'))('$key answers 401 without a session', async (item) => {
    const res = await call(item, '');
    expect({ key: item.key, status: res.status }).toEqual({ key: item.key, status: 401 });
  });

  it.each(byAccess('admin:'))('$key answers 401 without a session', async (item) => {
    const res = await call(item, '');
    expect({ key: item.key, status: res.status }).toEqual({ key: item.key, status: 401 });
  });

  it.each(byAccess('admin:'))(
    '$key answers 403 to a staff member without its permission',
    async (item) => {
      const res = await call(item, floorCookie);
      expect({ key: item.key, status: res.status }).toEqual({ key: item.key, status: 403 });
    },
  );
});
