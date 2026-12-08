import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import { randomUUID } from 'node:crypto';
import { Writable } from 'node:stream';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { ROLE_IDS } from '../../src/db/seed/reference-data.js';
import { assertRoleKeepsLockedPermissions } from '../../src/auth/permissions.js';
import {
  lockStaffOfVenue,
  listStaffOfVenue,
  lockActiveOwnerIds,
} from '../../src/auth/repositories/staff-admin.repository.js';
import {
  findRoleOfVenue,
  listRolesOfVenue,
} from '../../src/auth/repositories/role-admin.repository.js';
import { runMigrations } from '../helpers/migrate.js';
import { seedLoginFixtures, clearLoginFixtures } from '../helpers/login-fixtures.js';
import { loginCsrf } from '../helpers/login-csrf.js';
import { pinProof } from '../helpers/pin-confirmation.js';

// A repository call that fails makes the route answer 500 with the generic body. Each test
// makes exactly one call fail, so the failing request changes nothing.

vi.mock('../../src/auth/repositories/staff-admin.repository.js', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('../../src/auth/repositories/staff-admin.repository.js')>();
  return {
    ...actual,
    listStaffOfVenue: vi.fn(actual.listStaffOfVenue),
    lockStaffOfVenue: vi.fn(actual.lockStaffOfVenue),
    lockActiveOwnerIds: vi.fn(actual.lockActiveOwnerIds),
  };
});

vi.mock('../../src/auth/repositories/role-admin.repository.js', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('../../src/auth/repositories/role-admin.repository.js')>();
  return {
    ...actual,
    listRolesOfVenue: vi.fn(actual.listRolesOfVenue),
    findRoleOfVenue: vi.fn(actual.findRoleOfVenue),
  };
});

vi.mock('../../src/auth/permissions.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/auth/permissions.js')>();
  return {
    ...actual,
    assertRoleKeepsLockedPermissions: vi.fn(actual.assertRoleKeepsLockedPermissions),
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
const PASSWORD = 'Str0ng!Pass#1';
const OWNER_EMAIL = 'encargado@example.com';
const ORIGIN = 'http://127.0.0.1:5283';
const LOGIN = '/api/v1/staff/auth/login';
const STAFF = '/api/v1/staff';
const ROLES = '/api/v1/roles';
const INTERNAL_BODY = { error: { code: 'internal', message: 'Internal server error' } };

interface Session {
  access: string;
  csrf: string;
  proof: string;
}

let pool: DbPool;
let owner: Session;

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

function cookieValue(lines: string[], name: string): string {
  const line = lines.find((l) => l.startsWith(`${name}=`));
  return line === undefined ? '' : (line.slice(name.length + 1).split(';')[0] ?? '');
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
  method: 'get' | 'put' | 'patch' | 'delete',
  url: string,
  session: Session,
  body?: object,
): request.Test {
  const req = request(makeApp())[method](url).set('Origin', ORIGIN);
  req.set('X-CSRF-Token', session.csrf);
  req.set('X-Pin-Confirmation', session.proof);
  req.set('Cookie', `bp_s_at=${session.access}; bp_csrf=${session.csrf}`);
  return body === undefined ? req : req.send(body);
}

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
  owner = await login(OWNER_EMAIL);
});

afterAll(async () => {
  await clearLoginFixtures(pool);
  await pool.end();
});

describe('staff admin answers 500 when a dependency fails', () => {
  it('GET /api/v1/staff', async () => {
    vi.mocked(listStaffOfVenue).mockRejectedValueOnce(new Error('connection lost'));

    const res = await send('get', STAFF, owner);

    expect(res.status).toBe(500);
    expect(res.body).toEqual(INTERNAL_BODY);
  });

  it('PATCH /api/v1/staff/:id', async () => {
    vi.mocked(lockActiveOwnerIds).mockRejectedValueOnce(new Error('lock timeout'));

    const res = await send('patch', `${STAFF}/${randomUUID()}`, owner, { is_active: false });

    expect(res.status).toBe(500);
    expect(res.body).toEqual(INTERNAL_BODY);
  });

  it('PUT /api/v1/staff/:id/pin', async () => {
    vi.mocked(lockStaffOfVenue).mockRejectedValueOnce(new Error('connection lost'));

    const res = await send('put', `${STAFF}/${randomUUID()}/pin`, owner, { pin: '4826' });

    expect(res.status).toBe(500);
    expect(res.body).toEqual(INTERNAL_BODY);
  });

  it('DELETE /api/v1/staff/:id', async () => {
    vi.mocked(lockActiveOwnerIds).mockRejectedValueOnce(new Error('lock timeout'));

    const res = await send('delete', `${STAFF}/${randomUUID()}`, owner);

    expect(res.status).toBe(500);
    expect(res.body).toEqual(INTERNAL_BODY);
  });

  it('GET /api/v1/roles', async () => {
    vi.mocked(listRolesOfVenue).mockRejectedValueOnce(new Error('connection lost'));

    const res = await send('get', ROLES, owner);

    expect(res.status).toBe(500);
    expect(res.body).toEqual(INTERNAL_BODY);
  });

  it('PUT /api/v1/roles/:id/permissions', async () => {
    vi.mocked(findRoleOfVenue).mockRejectedValueOnce(new Error('connection lost'));

    const res = await send('put', `${ROLES}/${ROLE_IDS.floor}/permissions`, owner, {
      permissions: [],
    });

    expect(res.status).toBe(500);
    expect(res.body).toEqual(INTERNAL_BODY);
  });

  it('PUT /api/v1/roles/:id/permissions when the lock check fails for another reason', async () => {
    vi.mocked(assertRoleKeepsLockedPermissions).mockImplementationOnce(() => {
      throw new Error('unexpected');
    });

    const res = await send('put', `${ROLES}/${ROLE_IDS.floor}/permissions`, owner, {
      permissions: [],
    });

    expect(res.status).toBe(500);
    expect(res.body).toEqual(INTERNAL_BODY);
  });
});
