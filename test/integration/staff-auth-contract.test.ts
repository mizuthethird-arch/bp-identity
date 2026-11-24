import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { Writable } from 'node:stream';
import { Ajv2020 } from 'ajv/dist/2020.js';
import { parse } from 'yaml';
import type { RowDataPacket } from 'mysql2';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { runMigrations } from '../../src/db/migrate.js';
import { createPinService } from '../../src/auth/pin.service.js';
import { loginCsrf } from '../helpers/login-csrf.js';
import { seedLoginFixtures, clearLoginFixtures, VENUE_ID } from '../helpers/login-fixtures.js';

// Every staff-auth response is checked against test/contract/identity.yaml, a copy of
// @barpraza/contracts openapi/identity.yaml. Update the copy when the contract changes.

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
const EMAIL = 'encargado@example.com';
const PIN = '4321';
const ORIGIN = 'http://127.0.0.1:5283';
const CSRF = 'csrf-test-value';
const API = '/api/v1';
const DEVICE_COOKIE = '__Secure-bp_dev';

interface ResponseDef {
  $ref?: string;
  content?: unknown;
}
interface Spec {
  paths: Record<string, Record<string, { responses: Record<string, ResponseDef> }>>;
  components: { responses: Record<string, ResponseDef> };
}

const spec = parse(
  readFileSync(join(import.meta.dirname, '..', 'contract', 'identity.yaml'), 'utf8'),
) as Spec;
const ajv = new Ajv2020({ strict: false, allErrors: true });
for (const format of ['uuid', 'email', 'date-time']) ajv.addFormat(format, true);
ajv.addSchema({ ...spec, $id: 'https://contracts.test/identity' });

let pool: DbPool;
let staffId: string;

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
  const [rows] = await pool.query<RowDataPacket[]>(
    `SELECT sm.id FROM identity_staff_members sm
       JOIN identity_users u ON u.id = sm.user_id
      WHERE u.email = ? AND sm.is_active = 1`,
    [EMAIL],
  );
  staffId = String(rows[0]?.id);
  await createPinService({ pool }).setPin(staffId, PIN);
});

beforeEach(async () => {
  await pool.query('UPDATE identity_users SET deleted_at = NULL WHERE email = ?', [EMAIL]);
  await pool.query(
    'UPDATE identity_staff_pins SET failed_attempts = 0, locked_until = NULL WHERE staff_id = ?',
    [staffId],
  );
});

afterAll(async () => {
  await pool.query(
    `DELETE FROM identity_device_tokens WHERE device_id IN
    (SELECT id FROM identity_devices WHERE venue_id = ?)`,
    [VENUE_ID],
  );
  await pool.query('DELETE FROM identity_devices WHERE venue_id = ?', [VENUE_ID]);
  await pool.query('DELETE FROM identity_staff_pins WHERE staff_id = ?', [staffId]);
  await clearLoginFixtures(pool);
  await pool.end();
});

const makeApp = (): ReturnType<typeof createApp> =>
  createApp({ env: { ...env, CORS_ORIGINS: [ORIGIN] }, logger, pool });

function cookies(res: { headers: Record<string, unknown> }): string[] {
  const raw = res.headers['set-cookie'];
  return Array.isArray(raw) ? raw.filter((v): v is string => typeof v === 'string') : [];
}

function cookieValue(lines: string[], name: string): string {
  const line = lines.find((l) => l.startsWith(`${name}=`));
  return line === undefined ? '' : (line.slice(name.length + 1).split(';')[0] ?? '');
}

const pointer = (text: string): string => text.replaceAll('~', '~0').replaceAll('/', '~1');

/**
 * Fails when the status is not documented for the route or the body does not match its schema.
 */
function expectMatchesSpec(
  path: string,
  method: 'get' | 'post',
  res: { status: number; body: unknown; text: string },
): void {
  const documented = spec.paths[path]?.[method]?.responses[String(res.status)];
  expect(documented, `${method} ${path} does not document ${String(res.status)}`).toBeDefined();
  const ref = documented?.$ref;
  const location =
    ref === undefined ? `#/paths/${pointer(path)}/${method}/responses/${String(res.status)}` : ref;
  const definition =
    ref === undefined ? documented : spec.components.responses[ref.split('/').pop() ?? ''];
  if (definition?.content === undefined) {
    expect(res.text).toBe('');
    return;
  }
  const validate = ajv.compile({
    $ref: `https://contracts.test/identity${location}/content/application~1json/schema`,
  });
  expect(validate(res.body), JSON.stringify(validate.errors)).toBe(true);
}

async function login(email = EMAIL, extra: object = {}): Promise<request.Response> {
  return request(makeApp())
    .post(`${API}/staff/auth/login`)
    .use(loginCsrf())
    .send({ email, password: PASSWORD, ...extra });
}

describe('staff auth responses match @barpraza/contracts identity.yaml', () => {
  it('POST /staff/auth/login 200, 400, 401 and 403', async () => {
    const ok = await login();
    expect(ok.status).toBe(200);
    expectMatchesSpec('/staff/auth/login', 'post', ok);

    const malformed = await request(makeApp())
      .post(`${API}/staff/auth/login`)
      .use(loginCsrf())
      .send({ email: 1 });
    expect(malformed.status).toBe(400);
    expectMatchesSpec('/staff/auth/login', 'post', malformed);

    const wrong = await request(makeApp())
      .post(`${API}/staff/auth/login`)
      .use(loginCsrf())
      .send({ email: EMAIL, password: 'WrongPass!99' });
    expect(wrong.status).toBe(401);
    expectMatchesSpec('/staff/auth/login', 'post', wrong);

    const noAccess = await login('customer@example.com');
    expect(noAccess.status).toBe(403);
    expectMatchesSpec('/staff/auth/login', 'post', noAccess);
  });

  it('GET /staff/auth/me 200 and 401', async () => {
    const access = cookieValue(cookies(await login()), 'bp_s_at');
    const ok = await request(makeApp())
      .get(`${API}/staff/auth/me`)
      .set('Cookie', `bp_s_at=${access}`);
    expect(ok.status).toBe(200);
    expectMatchesSpec('/staff/auth/me', 'get', ok);

    const expired = await request(makeApp()).get(`${API}/staff/auth/me`);
    expect(expired.status).toBe(401);
    expectMatchesSpec('/staff/auth/me', 'get', expired);
  });

  it('GET /staff/auth/me answers 403 no_panel_access when the account is gone', async () => {
    const access = cookieValue(cookies(await login()), 'bp_s_at');
    await pool.query('UPDATE identity_users SET deleted_at = NOW(3) WHERE email = ?', [EMAIL]);
    const res = await request(makeApp())
      .get(`${API}/staff/auth/me`)
      .set('Cookie', `bp_s_at=${access}`);
    expect(res.status).toBe(403);
    expect(res.body).toHaveProperty('error.code', 'no_panel_access');
    expectMatchesSpec('/staff/auth/me', 'get', res);
  });

  it('GET /staff/auth/me answers 403 no_panel_access when the staff member is deactivated', async () => {
    const access = cookieValue(cookies(await login()), 'bp_s_at');
    await pool.query('UPDATE identity_staff_members SET is_active = 0 WHERE id = ?', [staffId]);
    try {
      const res = await request(makeApp())
        .get(`${API}/staff/auth/me`)
        .set('Cookie', `bp_s_at=${access}`);
      expect(res.status).toBe(403);
      expect(res.body).toHaveProperty('error.code', 'no_panel_access');
      expectMatchesSpec('/staff/auth/me', 'get', res);
    } finally {
      await pool.query('UPDATE identity_staff_members SET is_active = 1 WHERE id = ?', [staffId]);
    }
  });

  it('POST /staff/auth/refresh answers 204 with no body', async () => {
    const lines = cookies(await login());
    const res = await request(makeApp())
      .post(`${API}/staff/auth/refresh`)
      .set('Origin', ORIGIN)
      .set('X-CSRF-Token', CSRF)
      .set(
        'Cookie',
        `bp_s_rt=${cookieValue(lines, 'bp_s_rt')}; bp_s_at=${cookieValue(lines, 'bp_s_at')}; bp_csrf=${CSRF}`,
      );
    expect(res.status).toBe(204);
    expectMatchesSpec('/staff/auth/refresh', 'post', res);
  });

  it('POST /staff/auth/pin 200 returns the session fields', async () => {
    const device = cookieValue(
      cookies(await login(EMAIL, { remember_device: true })),
      DEVICE_COOKIE,
    );
    const res = await request(makeApp())
      .post(`${API}/staff/auth/pin`)
      .set('Origin', ORIGIN)
      .set('X-CSRF-Token', CSRF)
      .set('Cookie', `${DEVICE_COOKIE}=${device}; bp_csrf=${CSRF}`)
      .send({ pin: PIN });
    expect(res.status).toBe(200);
    expectMatchesSpec('/staff/auth/pin', 'post', res);
  });

  it('POST /staff/auth/pin keeps attempts_left and locked_until inside the error', async () => {
    const device = cookieValue(
      cookies(await login(EMAIL, { remember_device: true })),
      DEVICE_COOKIE,
    );
    const seen = new Set<number>();
    for (let attempt = 0; attempt < 6; attempt += 1) {
      const res = await request(makeApp())
        .post(`${API}/staff/auth/pin`)
        .set('Origin', ORIGIN)
        .set('X-CSRF-Token', CSRF)
        .set('Cookie', `${DEVICE_COOKIE}=${device}; bp_csrf=${CSRF}`)
        .send({ pin: '0000' });
      seen.add(res.status);
      expectMatchesSpec('/staff/auth/pin', 'post', res);
    }
    expect([...seen].sort()).toEqual([401, 423]);
  });
});
