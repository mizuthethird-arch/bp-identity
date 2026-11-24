import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import request from 'supertest';
import { Writable } from 'node:stream';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { runMigrations } from '../../src/db/migrate.js';
import { seedLoginFixtures, clearLoginFixtures } from '../helpers/login-fixtures.js';
import { LOGIN_ORIGIN, loginCsrf } from '../helpers/login-csrf.js';

const env = parseEnv(process.env);
const silent = new Writable({
  write: (_c, _e, cb) => {
    cb();
  },
});
const logger = createLogger('silent', silent);
const LOGIN = '/api/v1/staff/auth/login';
const BODY = { email: 'encargado@example.com', password: 'Str0ng!Pass#1' };

let pool: DbPool;

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
});

afterAll(async () => {
  await clearLoginFixtures(pool);
  await pool.end();
});

const makeApp = (): ReturnType<typeof createApp> =>
  createApp({ env: { ...env, CORS_ORIGINS: [LOGIN_ORIGIN] }, logger, pool });

function errorCode(body: unknown): string | undefined {
  return (body as { error?: { code?: string } }).error?.code;
}

describe('POST /api/v1/staff/auth/login CSRF', () => {
  it('returns 403 csrf without X-CSRF-Token', async () => {
    const res = await request(makeApp())
      .post(LOGIN)
      .set('Origin', LOGIN_ORIGIN)
      .set('Cookie', 'bp_csrf=abc')
      .send(BODY);
    expect(res.status).toBe(403);
    expect(errorCode(res.body)).toBe('csrf');
  });

  it('returns 403 csrf for a foreign Origin even with a matching token', async () => {
    const res = await request(makeApp())
      .post(LOGIN)
      .use(loginCsrf())
      .set('Origin', 'https://evil.example')
      .send(BODY);
    expect(res.status).toBe(403);
    expect(errorCode(res.body)).toBe('csrf');
  });

  it('signs in with a matching token and an allowed Origin', async () => {
    const res = await request(makeApp()).post(LOGIN).use(loginCsrf()).send(BODY);
    expect(res.status).toBe(200);
  });
});
