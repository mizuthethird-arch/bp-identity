import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import request from 'supertest';
import { Writable } from 'node:stream';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { runMigrations } from '../helpers/migrate.js';
import { seedLoginFixtures } from '../helpers/login-fixtures.js';
import {
  createSecurityCustomer,
  createSecurityStaff,
  removeSecurityUsers,
  SECURITY_PASSWORD,
  securityEmail,
} from '../helpers/security-users.js';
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
let nextIp = 0;

/** A new client address per request, so the per-address limits never mix into the result. */
function clientIp(): string {
  nextIp += 1;
  return `10.49.${String(Math.floor(nextIp / 250))}.${String(nextIp % 250)}`;
}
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
  return request(app).post(path).use(loginCsrf()).set('X-Forwarded-For', clientIp()).send(body);
}

const staffEmails: string[] = [];
const customerEmails: string[] = [];

function unknownEmail(): string {
  return securityEmail('enum-unknown');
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

/** Replaces the values that differ on every call (fresh ids, the email sent), keeping the rest. */
function comparable(body: unknown, email: string): unknown {
  return JSON.parse(JSON.stringify(body), (key, value: unknown) => {
    if (key === 'id') return 'ID';
    return value === email ? 'EMAIL' : value;
  });
}

type Body = { email: string } & Record<string, unknown>;

interface Case {
  name: string;
  path: string;
  known: (i: number) => Body;
  unknown: () => Body;
}

function registration(email: string): Body {
  return { email, password: SECURITY_PASSWORD, display_name: 'Ana', consents: { terms: true } };
}

const CASES: Case[] = [
  {
    name: 'staff login with a wrong password',
    path: '/api/v1/staff/auth/login',
    known: (i) => ({ email: staffEmails[i] as string, password: 'Wrong!Pass#99' }),
    unknown: () => ({ email: unknownEmail(), password: 'Wrong!Pass#99' }),
  },
  {
    name: 'staff magic link request',
    path: '/api/v1/staff/auth/magic-link',
    known: (i) => ({ email: staffEmails[i] as string }),
    unknown: () => ({ email: unknownEmail() }),
  },
  {
    name: 'staff forgot password',
    path: '/api/v1/staff/auth/password/forgot',
    known: (i) => ({ email: staffEmails[i] as string }),
    unknown: () => ({ email: unknownEmail() }),
  },
  {
    name: 'customer login with a wrong password',
    path: '/api/v1/auth/login',
    known: (i) => ({ email: customerEmails[i] as string, password: 'Wrong!Pass#99' }),
    unknown: () => ({ email: unknownEmail(), password: 'Wrong!Pass#99' }),
  },
  {
    name: 'customer forgot password',
    path: '/api/v1/auth/password/forgot',
    known: (i) => ({ email: customerEmails[i] as string }),
    unknown: () => ({ email: unknownEmail() }),
  },
  {
    name: 'customer registration',
    path: '/api/v1/auth/register',
    known: (i) => registration(customerEmails[i] as string),
    unknown: () => registration(unknownEmail()),
  },
];

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
  for (let i = 0; i < SAMPLES; i += 1) {
    staffEmails.push(securityEmail('enum-staff'));
    customerEmails.push(securityEmail('enum-customer'));
    await createSecurityStaff(pool, staffEmails[i] as string);
    await createSecurityCustomer(pool, customerEmails[i] as string);
  }
});

afterAll(async () => {
  await removeSecurityUsers(pool);
  await pool.end();
});

describe('T049 known and unknown emails answer alike [SEC]', () => {
  it.each(CASES)('$name: same status and body, medians within 50 ms', async (c) => {
    const knownTimes: number[] = [];
    const unknownTimes: number[] = [];
    for (let i = 0; i < SAMPLES; i += 1) {
      const knownBody = c.known(i);
      const unknownBody = c.unknown();
      const known = await timed(() => post(c.path, knownBody));
      const unknown = await timed(() => post(c.path, unknownBody));
      expect(unknown.res.status).toBe(known.res.status);
      expect(comparable(unknown.res.body, unknownBody.email)).toEqual(
        comparable(known.res.body, knownBody.email),
      );
      knownTimes.push(known.ms);
      unknownTimes.push(unknown.ms);
    }
    expect(Math.abs(median(knownTimes) - median(unknownTimes))).toBeLessThan(MAX_MEDIAN_GAP_MS);
  });
});
