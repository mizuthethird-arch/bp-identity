import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { decodeJwt } from 'jose';
import { Writable } from 'node:stream';
import type { RowDataPacket } from 'mysql2';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { createPinService } from '../../src/auth/pin.service.js';
import { runMigrations } from '../helpers/migrate.js';
import { seedLoginFixtures, clearLoginFixtures } from '../helpers/login-fixtures.js';
import { loginCsrf } from '../helpers/login-csrf.js';

const env = parseEnv(process.env);
const silent = new Writable({
  write: (_c, _e, cb) => {
    cb();
  },
});
const logger = createLogger('silent', silent);
const PASSWORD = 'Str0ng!Pass#1';
const OWNER_EMAIL = 'encargado@example.com';
const OWNER_PIN = '1357';
const ORIGIN = 'http://127.0.0.1:5283';
const LOGIN = '/api/v1/staff/auth/login';
const CONFIRM = '/api/v1/staff/auth/confirm-pin';

let pool: DbPool;
let ownerStaffId: string;

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
  const [rows] = await pool.query<RowDataPacket[]>(
    `SELECT sm.id FROM staff_members sm JOIN users u ON u.id = sm.user_id WHERE u.email = ?`,
    [OWNER_EMAIL],
  );
  ownerStaffId = String(rows[0]?.id);
  await createPinService({ pool }).setPin(ownerStaffId, OWNER_PIN);
});

beforeEach(async () => {
  await pool.query(
    'UPDATE staff_pins SET failed_count = 0, locked_until = NULL WHERE staff_id = ?',
    [ownerStaffId],
  );
});

afterAll(async () => {
  await pool.query('DELETE FROM staff_pins WHERE staff_id = ?', [ownerStaffId]);
  await clearLoginFixtures(pool);
  await pool.end();
});

const makeApp = (): ReturnType<typeof createApp> =>
  createApp({ env: { ...env, CORS_ORIGINS: [ORIGIN] }, logger, pool });

function cookieValue(lines: string[], name: string): string {
  const line = lines.find((l) => l.startsWith(`${name}=`));
  return line === undefined ? '' : (line.slice(name.length + 1).split(';')[0] ?? '');
}

async function signedInCookies(): Promise<string> {
  const res = await request(makeApp())
    .post(LOGIN)
    .use(loginCsrf())
    .send({ email: OWNER_EMAIL, password: PASSWORD });
  const raw = res.headers['set-cookie'];
  const lines = Array.isArray(raw) ? raw.map(String) : [String(raw)];
  return `bp_s_at=${cookieValue(lines, 'bp_s_at')}; bp_csrf=${cookieValue(lines, 'bp_csrf')}`;
}

interface ErrorBody {
  code?: string;
  attempts_left?: number;
  locked_until?: string;
}

function errorOf(res: request.Response): ErrorBody {
  return (res.body as { error: ErrorBody }).error;
}

async function confirm(pin: string | undefined, cookies: string): Promise<request.Response> {
  const csrf = /bp_csrf=([^;]+)/.exec(cookies)?.[1] ?? '';
  return request(makeApp())
    .post(CONFIRM)
    .set('Origin', ORIGIN)
    .set('X-CSRF-Token', csrf)
    .set('Cookie', cookies)
    .send(pin === undefined ? {} : { pin });
}

describe('POST /api/v1/staff/auth/confirm-pin', () => {
  it('answers 204 when the signed-in owner gives the right PIN', async () => {
    const cookies = await signedInCookies();
    const res = await confirm(OWNER_PIN, cookies);
    expect(res.status).toBe(204);
    const proof = decodeJwt(String(res.headers['x-pin-confirmation']));
    expect(proof).toMatchObject({ aud: 'pin-confirmation', stf: ownerStaffId });
    expect(Number(proof.exp) - Number(proof.iat)).toBe(120);
  });

  it('answers 401 wrong_pin with the attempts left for a wrong PIN', async () => {
    const cookies = await signedInCookies();
    const res = await confirm('0000', cookies);
    expect(res.status).toBe(401);
    expect(errorOf(res).code).toBe('wrong_pin');
    expect(errorOf(res).attempts_left).toBe(4);
    expect(res.headers['x-pin-confirmation']).toBeUndefined();
  });

  it('answers 423 locked after too many wrong PINs, even with the right one', async () => {
    const cookies = await signedInCookies();
    for (let i = 0; i < 5; i += 1) await confirm('0000', cookies);
    const res = await confirm(OWNER_PIN, cookies);
    expect(res.status).toBe(423);
    expect(errorOf(res).code).toBe('locked');
    expect(errorOf(res).locked_until).toEqual(expect.any(String));
  });

  it('answers 400 when the PIN is missing or malformed', async () => {
    const cookies = await signedInCookies();
    expect((await confirm(undefined, cookies)).status).toBe(400);
    expect((await confirm('12', cookies)).status).toBe(400);
  });

  it('answers 401 without a session', async () => {
    const res = await request(makeApp())
      .post(CONFIRM)
      .set('Origin', ORIGIN)
      .set('X-CSRF-Token', 'x')
      .set('Cookie', 'bp_csrf=x')
      .send({ pin: OWNER_PIN });
    expect(res.status).toBe(401);
  });
});
