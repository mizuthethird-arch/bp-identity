import { decodeJwt } from 'jose';
import request from 'supertest';
import { Writable } from 'node:stream';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp } from '../../src/app.js';
import { findStaffName } from '../../src/auth/repositories/staff.repository.js';
import { parseEnv } from '../../src/config/env.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { createLogger } from '../../src/logger.js';
import { LOGIN_ORIGIN, loginCsrf } from '../helpers/login-csrf.js';
import { clearLoginFixtures, seedLoginFixtures, VENUE_ID } from '../helpers/login-fixtures.js';
import { runMigrations } from '../helpers/migrate.js';

const env = parseEnv(process.env);
const silent = new Writable({
  write: (_c, _e, cb) => {
    cb();
  },
});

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

describe('staff access token claims', () => {
  it('carries venue_id, role, permissions and name for the other services', async () => {
    const app = createApp({
      env: { ...env, CORS_ORIGINS: [LOGIN_ORIGIN] },
      logger: createLogger('silent', silent),
      pool,
    });

    const res = await request(app)
      .post('/api/v1/staff/auth/login')
      .use(loginCsrf())
      .send({ email: 'encargado@example.com', password: 'Str0ng!Pass#1' });

    expect(res.status).toBe(200);
    const access = /bp_s_at=([^;]+)/.exec(String(res.headers['set-cookie']))?.[1] ?? '';
    const claims = decodeJwt(access);
    expect(claims).toMatchObject({ venue_id: VENUE_ID, role: 'owner', name: 'Encargado Test' });
    expect(claims['permissions']).toContain('orders.pause');
  });

  it('gives an empty name for a staff member that does not exist', async () => {
    expect(await findStaffName(pool, 'nobody')).toBe('');
  });
});
