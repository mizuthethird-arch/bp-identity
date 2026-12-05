import { randomUUID } from 'node:crypto';
import { Writable } from 'node:stream';
import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createApp } from '../../src/app.js';
import { useSessionDenylist } from '../../src/auth/repositories/end-sessions.js';
import { revokeUserSessions } from '../../src/auth/repositories/password-reset.repository.js';
import {
  revokeSession,
  revokeSessionsByDevice,
  revokeSessionsByUser,
} from '../../src/auth/repositories/session.repository.js';
import { revokeSessionsOfStaff } from '../../src/auth/repositories/staff-admin.repository.js';
import { parseEnv } from '../../src/config/env.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { createLogger } from '../../src/logger.js';
import { LOGIN_ORIGIN, loginCsrf } from '../helpers/login-csrf.js';
import { clearLoginFixtures, seedLoginFixtures } from '../helpers/login-fixtures.js';
import { runMigrations } from '../helpers/migrate.js';

const env = parseEnv(process.env);
const silent = new Writable({
  write: (_c, _e, cb) => {
    cb();
  },
});
const denied: string[] = [];
const denylist = {
  add: (ids: string[]) => {
    denied.push(...ids);
    return Promise.resolve();
  },
};

let pool: DbPool;

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
});

beforeEach(() => {
  denied.length = 0;
});

afterAll(async () => {
  useSessionDenylist(undefined);
  await clearLoginFixtures(pool);
  await pool.end();
});

const makeApp = (): ReturnType<typeof createApp> =>
  createApp({
    env: { ...env, CORS_ORIGINS: [LOGIN_ORIGIN] },
    logger: createLogger('silent', silent),
    pool,
    denylist,
  });

/** Signs in and returns the id of the new session with its owner. */
async function signIn(): Promise<{ sid: string; sub: string; stf: string }> {
  const res = await request(makeApp())
    .post('/api/v1/staff/auth/login')
    .use(loginCsrf())
    .send({ email: 'encargado@example.com', password: 'Str0ng!Pass#1' });
  expect(res.status).toBe(200);
  const access = /bp_s_at=([^;]+)/.exec(String(res.headers['set-cookie']))?.[1] ?? '';
  const claims = JSON.parse(Buffer.from(String(access.split('.')[1]), 'base64url').toString()) as {
    sid: string;
    sub: string;
    stf: string;
  };
  return claims;
}

const now = (): Date => new Date();

describe('every way of ending a session announces it', () => {
  it('announces one session', async () => {
    const { sid } = await signIn();
    expect(await revokeSession(pool, sid, now())).toBe(true);
    expect(denied).toEqual([sid]);
    denied.length = 0;
    expect(await revokeSession(pool, sid, now())).toBe(false);
    expect(denied).toEqual([]);
  });

  it.each([
    ['all of a user', (who: { sub: string }) => revokeSessionsByUser(pool, who.sub, now())],
    ['a password reset', (who: { sub: string }) => revokeUserSessions(pool, who.sub, now())],
  ])('announces the sessions ended by %s', async (_case, end) => {
    const claims = await signIn();
    await end(claims);
    expect(denied).toContain(claims.sid);
  });

  it('announces the sessions of a deactivated staff member', async () => {
    const claims = await signIn();
    await revokeSessionsOfStaff(pool, claims.stf, now());
    expect(denied).toContain(claims.sid);
  });

  it('announces nothing for a device without sessions', async () => {
    expect(await revokeSessionsByDevice(pool, randomUUID(), now())).toBe(0);
    expect(denied).toEqual([]);
  });

  it('keeps the session live when the list cannot be written', async () => {
    const { sid } = await signIn();
    useSessionDenylist({ add: () => Promise.reject(new Error('valkey is down')) });
    await expect(revokeSession(pool, sid, now())).rejects.toThrow('valkey is down');
    useSessionDenylist(denylist);
    expect(await revokeSession(pool, sid, now())).toBe(true);
  });
});
