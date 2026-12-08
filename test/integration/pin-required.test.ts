import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import request from 'supertest';
import { randomUUID } from 'node:crypto';
import { Writable } from 'node:stream';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { runMigrations } from '../helpers/migrate.js';
import { seedLoginFixtures, clearLoginFixtures } from '../helpers/login-fixtures.js';
import { loginCsrf } from '../helpers/login-csrf.js';
import { pinProof } from '../helpers/pin-confirmation.js';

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

let pool: DbPool;
let access = '';
let csrf = '';

const makeApp = (): ReturnType<typeof createApp> =>
  createApp({ env: { ...env, CORS_ORIGINS: [ORIGIN] }, logger, pool });

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
  const res = await request(makeApp())
    .post('/api/v1/staff/auth/login')
    .use(loginCsrf())
    .send({ email: 'encargado@example.com', password: 'Str0ng!Pass#1' });
  const lines = (res.headers['set-cookie'] ?? []) as unknown as string[];
  const read = (name: string): string =>
    lines
      .find((l) => l.startsWith(`${name}=`))
      ?.split(';')[0]
      ?.slice(name.length + 1) ?? '';
  access = read('bp_s_at');
  csrf = read('bp_csrf');
});

afterAll(async () => {
  await clearLoginFixtures(pool);
  await pool.end();
});

describe.each([
  ['delete' as const, `/api/v1/devices/${randomUUID()}`],
  ['put' as const, `/api/v1/roles/${randomUUID()}/permissions`],
])('%s %s needs the PIN', (method, path) => {
  const call = (proof: string): request.Test => {
    const agent = request(makeApp());
    const req = method === 'put' ? agent.put(path) : agent.delete(path);
    return req
      .set('Origin', ORIGIN)
      .set('X-CSRF-Token', csrf)
      .set('Cookie', `bp_s_at=${access}; bp_csrf=${csrf}`)
      .set('X-Pin-Confirmation', proof)
      .send({ permissions: [] });
  };

  it.each([
    ['nothing', () => ''],
    ['text that is not a token', () => 'nope'],
    ['the access token itself', () => access],
  ])('refuses %s', async (_name, proofOf) => {
    const res = await call(proofOf());
    expect(res.status).toBe(403);
    expect(res.body).toMatchObject({ error: { code: 'pin_required' } });
  });

  it('goes on to the route with a fresh confirmation', async () => {
    const res = await call(await pinProof(env, access));
    expect(res.status).not.toBe(403);
  });
});
