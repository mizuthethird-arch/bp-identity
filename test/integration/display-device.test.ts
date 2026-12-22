import { randomBytes, randomUUID } from 'node:crypto';
import { Writable } from 'node:stream';
import { createLocalJWKSet, decodeJwt, jwtVerify, type JSONWebKeySet } from 'jose';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp } from '../../src/app.js';
import { cookieSpec } from '../../src/auth/cookies.js';
import { parseEnv } from '../../src/config/env.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { createLogger } from '../../src/logger.js';
import { LOGIN_ORIGIN, loginCsrf } from '../helpers/login-csrf.js';
import { clearLoginFixtures, seedLoginFixtures, VENUE_ID } from '../helpers/login-fixtures.js';
import { runMigrations } from '../helpers/migrate.js';
import { pinProof } from '../helpers/pin-confirmation.js';

type PairingKind = 'console_tablet' | 'staff_phone' | 'display_screen';

interface PairedDevice {
  id: string;
  token: string;
}

const env = parseEnv(process.env);
const logger = createLogger(
  'silent',
  new Writable({
    write: (_c, _e, cb) => {
      cb();
    },
  }),
);
const cookies = { prefix: env.COOKIE_NAME_PREFIX, secure: env.COOKIE_SECURE };
const deviceCookie = cookieSpec('device', cookies);
const accessCookie = cookieSpec('staff_access', cookies);
const HEARTBEAT = '/api/v1/devices/heartbeat';
const OTHER_VENUE_ID = '99999999-9999-4999-8999-999999999999';
const NAME_PREFIX = 'display-test-';
const TTL_SECONDS = 120;

let pool: DbPool;
let ownerAccess: string;

const makeApp = (): ReturnType<typeof createApp> =>
  createApp({
    env: { ...env, CORS_ORIGINS: [LOGIN_ORIGIN], STAFF_ACCESS_TTL_SECONDS: TTL_SECONDS },
    logger,
    pool,
    mailer: { send: () => Promise.resolve() },
  });

function setCookies(res: { headers: Record<string, unknown> }): string[] {
  const raw = res.headers['set-cookie'];
  return Array.isArray(raw) ? raw.map(String) : [];
}

function cookieLine(res: { headers: Record<string, unknown> }, name: string): string {
  return setCookies(res).find((line) => line.startsWith(`${name}=`)) ?? '';
}

function cookieValue(res: { headers: Record<string, unknown> }, name: string): string {
  return (
    cookieLine(res, name)
      .slice(name.length + 1)
      .split(';')[0] ?? ''
  );
}

function errorCode(body: unknown): string {
  return (body as { error: { code: string } }).error.code;
}

const heartbeat = (token: string): request.Test =>
  request(makeApp())
    .post(HEARTBEAT)
    .use(loginCsrf(`${deviceCookie.name}=${token}`));

async function pair(kind: PairingKind): Promise<PairedDevice> {
  const issued = await request(makeApp())
    .post('/api/v1/devices/pairing-codes')
    .use(loginCsrf(`${accessCookie.name}=${ownerAccess}`))
    .send({ kind, name: `${NAME_PREFIX}${randomUUID()}` });
  expect(issued.status).toBe(201);
  const { code } = issued.body as { code: string };
  const paired = await request(makeApp())
    .post('/api/v1/devices/pair')
    .use(loginCsrf())
    .send({ code });
  expect(paired.status).toBe(201);
  const { device } = paired.body as { device: { id: string; kind: string } };
  expect(device.kind).toBe(kind);
  return { id: device.id, token: cookieValue(paired, deviceCookie.name) };
}

async function removeFixtures(): Promise<void> {
  await pool.query(`DELETE FROM device_pairing_codes WHERE name LIKE '${NAME_PREFIX}%'`);
  await pool.query(`DELETE FROM devices WHERE name LIKE '${NAME_PREFIX}%'`);
}

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
  await removeFixtures();
  const login = await request(makeApp())
    .post('/api/v1/staff/auth/login')
    .use(loginCsrf())
    .send({ email: 'encargado@example.com', password: 'Str0ng!Pass#1' });
  expect(login.status).toBe(200);
  ownerAccess = cookieValue(login, accessCookie.name);
});

afterAll(async () => {
  try {
    await removeFixtures();
    await clearLoginFixtures(pool);
  } finally {
    await pool.end();
  }
});

describe('heartbeat of a paired TV', () => {
  it('answers the same body as any device, and is never cached', async () => {
    const tv = await pair('display_screen');
    const tablet = await pair('console_tablet');

    const res = await heartbeat(tv.token);

    expect(res.status).toBe(200);
    expect(res.body).toEqual((await heartbeat(tablet.token)).body);
    expect(res.headers['cache-control']).toBe('no-store');
  });

  it('gives a short access cookie that can only read the display', async () => {
    const tv = await pair('display_screen');

    const res = await heartbeat(tv.token);

    const claims = decodeJwt(cookieValue(res, accessCookie.name));
    expect(claims).toMatchObject({
      aud: env.JWT_AUDIENCE_STAFF,
      sub: tv.id,
      dev: tv.id,
      vid: VENUE_ID,
      venue_id: VENUE_ID,
      rol: 'display',
      role: 'display',
      permissions: ['display.view'],
    });
    expect(Number(claims.exp) - Number(claims.iat)).toBe(TTL_SECONDS);
    const line = cookieLine(res, accessCookie.name);
    expect(line).toContain(`Max-Age=${String(TTL_SECONDS)}`);
    expect(line).toContain('HttpOnly');
  });

  it('puts no session, staff member or person in the token', async () => {
    const tv = await pair('display_screen');

    const claims = decodeJwt(cookieValue(await heartbeat(tv.token), accessCookie.name));

    for (const claim of ['sid', 'stf', 'name']) expect(claims).not.toHaveProperty(claim);
  });

  it('signs the token with a key that identity publishes', async () => {
    const tv = await pair('display_screen');
    const token = cookieValue(await heartbeat(tv.token), accessCookie.name);
    const published = await request(makeApp()).get('/.well-known/jwks.json');

    const { payload } = await jwtVerify(token, createLocalJWKSet(published.body as JSONWebKeySet), {
      audience: env.JWT_AUDIENCE_STAFF,
    });

    expect(payload.sub).toBe(tv.id);
  });

  it('takes the venue from the device', async () => {
    const tv = await pair('display_screen');
    await pool.query('UPDATE devices SET venue_id = ? WHERE id = ?', [OTHER_VENUE_ID, tv.id]);

    const claims = decodeJwt(cookieValue(await heartbeat(tv.token), accessCookie.name));

    expect(claims).toMatchObject({ vid: OTHER_VENUE_ID, venue_id: OTHER_VENUE_ID });
  });

  it('slides the device cookie for 30 days with the same token', async () => {
    const tv = await pair('display_screen');

    const res = await heartbeat(tv.token);

    expect(cookieValue(res, deviceCookie.name)).toBe(tv.token);
    expect(cookieLine(res, deviceCookie.name)).toContain('Max-Age=2592000');
    expect(cookieLine(res, deviceCookie.name)).toContain('HttpOnly');
  });

  it('never puts a token in the body', async () => {
    const tv = await pair('display_screen');

    const res = await heartbeat(tv.token);

    expect(res.text).not.toContain(tv.token);
    expect(res.text).not.toContain(cookieValue(res, accessCookie.name));
  });

  it('answers 401 without an access cookie once the owner disconnects it', async () => {
    const tv = await pair('display_screen');
    const revoked = await request(makeApp())
      .delete(`/api/v1/devices/${tv.id}`)
      .use(loginCsrf(`${accessCookie.name}=${ownerAccess}`))
      .set('X-Pin-Confirmation', await pinProof(env, ownerAccess));
    expect(revoked.status).toBe(204);

    const res = await heartbeat(tv.token);

    expect(res.status).toBe(401);
    expect(errorCode(res.body)).toBe('device_revoked');
    expect(cookieValue(res, accessCookie.name)).toBe('');
  });

  it('answers 403 and no cookies without the CSRF header', async () => {
    const tv = await pair('display_screen');

    const res = await request(makeApp())
      .post(HEARTBEAT)
      .set('Origin', LOGIN_ORIGIN)
      .set('Cookie', `${deviceCookie.name}=${tv.token}`);

    expect(res.status).toBe(403);
    expect(setCookies(res)).toEqual([]);
  });
});

describe('heartbeat of anything else', () => {
  it.each(['console_tablet', 'staff_phone'] as const)('sets no cookie for a %s', async (kind) => {
    const device = await pair(kind);

    const res = await heartbeat(device.token);

    expect(res.status).toBe(200);
    expect(res.headers['set-cookie']).toBeUndefined();
  });

  it.each([
    ['an unknown token', randomBytes(32).toString('base64url')],
    ['an empty token', ''],
  ])('answers 401 without an access cookie for %s', async (_case, token) => {
    const res = await heartbeat(token);

    expect(res.status).toBe(401);
    expect(errorCode(res.body)).toBe('device_revoked');
    expect(cookieValue(res, accessCookie.name)).toBe('');
  });
});

describe('the display token on identity', () => {
  it.each(['/api/v1/staff/auth/me', '/api/v1/devices', '/api/v1/staff'])(
    'answers 401 on %s',
    async (path) => {
      const tv = await pair('display_screen');
      const access = cookieValue(await heartbeat(tv.token), accessCookie.name);
      expect(access).not.toBe('');

      const res = await request(makeApp())
        .get(path)
        .set('Cookie', `${accessCookie.name}=${access}`);

      expect(res.status).toBe(401);
    },
  );

  it('cannot issue a pairing code', async () => {
    const tv = await pair('display_screen');
    const access = cookieValue(await heartbeat(tv.token), accessCookie.name);

    const res = await request(makeApp())
      .post('/api/v1/devices/pairing-codes')
      .use(loginCsrf(`${accessCookie.name}=${access}`))
      .send({ kind: 'display_screen', name: `${NAME_PREFIX}no` });

    expect(res.status).toBe(401);
  });
});
