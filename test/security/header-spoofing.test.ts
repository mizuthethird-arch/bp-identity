import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import request from 'supertest';
import { Writable } from 'node:stream';
import { signInternalHeader } from '@barpraza/service-kit';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { runMigrations } from '../helpers/migrate.js';
import { VENUE_ID } from '../helpers/login-fixtures.js';

const env = parseEnv(process.env);
const logger = createLogger(
  'silent',
  new Writable({
    write: (_c, _e, cb) => {
      cb();
    },
  }),
);
const REQUEST_ID = '6f1c2a40-1111-4222-8333-444455556666';

let pool: DbPool;

/** A correctly signed gateway header for an owner: identity must still ignore it. */
function ownerHeader(): string {
  return signInternalHeader(
    {
      userId: '00000000-0000-4000-8000-000000000001',
      venueId: VENUE_ID,
      role: 'owner',
      permissions: ['staff.manage'],
    },
    REQUEST_ID,
    'any-gateway-key',
  );
}

function call(path: string): request.Test {
  const app = createApp({ env, logger, pool, mailer: { send: () => Promise.resolve() } });
  return request(app).get(path).set('X-BP-Identity', ownerHeader()).set('X-Request-Id', REQUEST_ID);
}

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
});

afterAll(async () => {
  await pool.end();
});

describe('T049 identity reached directly ignores X-BP-Identity [SEC]', () => {
  it.each([
    '/api/v1/staff/auth/me',
    '/api/v1/staff',
    '/api/v1/roles',
    '/api/v1/devices',
    '/api/v1/me',
  ])('GET %s without a cookie answers 401', async (path) => {
    const res = await call(path);
    expect(res.status).toBe(401);
  });
});
