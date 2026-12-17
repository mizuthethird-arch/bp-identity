import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import request from 'supertest';
import { randomUUID } from 'node:crypto';
import { Writable } from 'node:stream';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { runMigrations } from '../helpers/migrate.js';
import { clearLoginFixtures, seedLoginFixtures } from '../helpers/login-fixtures.js';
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
const STAFF_EMAIL = 'encargado@example.com';
const CUSTOMER_EMAIL = `enum-known-${randomUUID()}@example.com`;
const PASSWORD = 'Str0ng!Pass#1';
const SAMPLES = 9;
const MAX_MEDIAN_GAP_MS = 50;

let pool: DbPool;

function post(path: string, body: object): request.Test {
  const app = createApp({
    env: { ...env, CORS_ORIGINS: [ORIGIN] },
    logger,
    pool,
    mailer: { send: () => Promise.resolve() },
  });
  return request(app).post(path).use(loginCsrf()).send(body);
}

function unknownEmail(): string {
  return `enum-unknown-${randomUUID()}@example.com`;
}

function median(values: number[]): number {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)] as number;
}

async function timed(send: () => request.Test): Promise<{ ms: number; res: request.Response }> {
  const start = performance.now();
  const res = await send();
  return { ms: performance.now() - start, res };
}

/** Strips values that differ on every call (fresh ids), keeping the shape and the rest. */
function comparable(body: unknown): unknown {
  return JSON.parse(JSON.stringify(body), (key, value: unknown) => (key === 'id' ? 'ID' : value));
}

interface Case {
  name: string;
  path: string;
  known: () => object;
  unknown: () => object;
}

const CASES: Case[] = [
  {
    name: 'staff login with a wrong password',
    path: '/api/v1/staff/auth/login',
    known: () => ({ email: STAFF_EMAIL, password: 'Wrong!Pass#99' }),
    unknown: () => ({ email: unknownEmail(), password: 'Wrong!Pass#99' }),
  },
  {
    name: 'staff magic link request',
    path: '/api/v1/staff/auth/magic-link',
    known: () => ({ email: STAFF_EMAIL }),
    unknown: () => ({ email: unknownEmail() }),
  },
  {
    name: 'staff forgot password',
    path: '/api/v1/staff/auth/password/forgot',
    known: () => ({ email: STAFF_EMAIL }),
    unknown: () => ({ email: unknownEmail() }),
  },
  {
    name: 'customer login with a wrong password',
    path: '/api/v1/auth/login',
    known: () => ({ email: CUSTOMER_EMAIL, password: 'Wrong!Pass#99' }),
    unknown: () => ({ email: unknownEmail(), password: 'Wrong!Pass#99' }),
  },
  {
    name: 'customer forgot password',
    path: '/api/v1/auth/password/forgot',
    known: () => ({ email: CUSTOMER_EMAIL }),
    unknown: () => ({ email: unknownEmail() }),
  },
  {
    name: 'customer registration',
    path: '/api/v1/auth/register',
    known: () => ({ email: CUSTOMER_EMAIL, password: PASSWORD, display_name: 'Ana', consents: { terms: true } }),
    unknown: () => ({ email: unknownEmail(), password: PASSWORD, display_name: 'Ana', consents: { terms: true } }),
  },
];

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
  const res = await post('/api/v1/auth/register', {
    email: CUSTOMER_EMAIL,
    password: PASSWORD,
    display_name: 'Ana',
    consents: { terms: true },
  });
  expect(res.status).toBe(201);
});

afterAll(async () => {
  const users = `SELECT id FROM users WHERE email LIKE 'enum-%'`;
  await pool.query(
    `DELETE FROM refresh_tokens WHERE session_id IN (SELECT id FROM sessions WHERE user_id IN (${users}))`,
  );
  await pool.query(`DELETE FROM sessions WHERE user_id IN (${users})`);
  await pool.query(`DELETE FROM password_resets WHERE user_id IN (${users})`);
  await pool.query(`DELETE FROM outbox WHERE CAST(payload AS CHAR) LIKE '%enum-%'`);
  await pool.query(`DELETE FROM users WHERE email LIKE 'enum-%'`);
  await clearLoginFixtures(pool);
  await pool.end();
});

describe('T049 known and unknown emails answer alike [SEC]', () => {
  it.each(CASES)('$name: same status and body, medians within 50 ms', async (c) => {
    const knownTimes: number[] = [];
    const unknownTimes: number[] = [];
    for (let i = 0; i < SAMPLES; i += 1) {
      const known = await timed(() => post(c.path, c.known()));
      const unknown = await timed(() => post(c.path, c.unknown()));
      expect(unknown.res.status).toBe(known.res.status);
      expect(comparable(unknown.res.body)).toEqual(comparable(known.res.body));
      knownTimes.push(known.ms);
      unknownTimes.push(unknown.ms);
    }
    expect(Math.abs(median(knownTimes) - median(unknownTimes))).toBeLessThan(MAX_MEDIAN_GAP_MS);
  });
});
