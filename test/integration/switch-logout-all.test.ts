import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { randomUUID } from 'node:crypto';
import { Writable } from 'node:stream';
import type { RowDataPacket } from 'mysql2';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { createPinService } from '../../src/auth/pin.service.js';
import { importSigningKey } from '../../src/auth/signing-keys.js';
import {
  signStaffAccessToken,
  verifyStaffAccessToken,
  type StaffTokenConfig,
} from '../../src/auth/staff-token.js';
import { runMigrations } from '../helpers/migrate.js';
import {
  seedLoginFixtures,
  clearLoginFixtures,
  ROLE_ID,
  VENUE_ID,
} from '../helpers/login-fixtures.js';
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
const COLLEAGUE_EMAIL = 'colega@example.com';
const OUTSIDER_EMAIL = 'otro-local@example.com';
const NO_PIN_EMAIL = 'sin-pin@example.com';
const COLLEAGUE_PIN = '2468';
const OWNER_PIN = '1357';
const DEVICE_COOKIE = '__Secure-bp_dev';
const UNLOCK = '/api/v1/staff/auth/pin';
const ORIGIN = 'http://127.0.0.1:5283';
const LOGIN = '/api/v1/staff/auth/login';
const ME = '/api/v1/staff/auth/me';
const REFRESH = '/api/v1/staff/auth/refresh';
const LOGOUT = '/api/v1/staff/auth/logout';
const SWITCH = '/api/v1/staff/auth/switch';

let pool: DbPool;
let ownerStaffId: string;
let colleagueStaffId: string;
let outsiderStaffId: string;
let noPinStaffId: string;
let otherVenueId: string;

async function addStaff(email: string, venueId: string, name: string): Promise<string> {
  const userId = randomUUID();
  const staffId = randomUUID();
  await pool.query(
    `INSERT INTO users (id, email, password_hash, display_name, kind, is_locked)
     VALUES (?, ?, 'x', ?, 'staff', 0)`,
    [userId, email, name],
  );
  await pool.query(
    `INSERT INTO staff_members (id, venue_id, user_id, role_id, display_name, is_active)
     VALUES (?, ?, ?, ?, ?, 1)`,
    [staffId, venueId, userId, ROLE_ID, name],
  );
  return staffId;
}

async function clearExtraUsers(): Promise<void> {
  const emails = [COLLEAGUE_EMAIL, OUTSIDER_EMAIL, NO_PIN_EMAIL];
  const users = `SELECT id FROM users WHERE email IN (?, ?, ?)`;
  await pool.query(
    `DELETE FROM refresh_tokens WHERE session_id IN (SELECT id FROM sessions WHERE user_id IN (${users}))`,
    emails,
  );
  await pool.query(`DELETE FROM sessions WHERE user_id IN (${users})`, emails);
  await pool.query(
    `DELETE FROM staff_pins WHERE staff_id IN (SELECT id FROM staff_members WHERE user_id IN (${users}))`,
    emails,
  );
  await pool.query(`DELETE FROM staff_members WHERE user_id IN (${users})`, emails);
  await pool.query(`DELETE FROM users WHERE email IN (?, ?, ?)`, emails);
}

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
  await clearExtraUsers();

  const [rows] = await pool.query<RowDataPacket[]>(
    `SELECT sm.id, sm.venue_id FROM staff_members sm
       JOIN users u ON u.id = sm.user_id WHERE u.email = ?`,
    [OWNER_EMAIL],
  );
  ownerStaffId = String(rows[0]?.id);
  const venueId = String(rows[0]?.venue_id);

  otherVenueId = randomUUID();
  await pool.query(`INSERT INTO venues (id, name) VALUES (?, 'Other Venue')`, [otherVenueId]);
  colleagueStaffId = await addStaff(COLLEAGUE_EMAIL, venueId, 'Colega');
  outsiderStaffId = await addStaff(OUTSIDER_EMAIL, otherVenueId, 'Otro local');
  noPinStaffId = await addStaff(NO_PIN_EMAIL, venueId, 'Sin PIN');

  const pins = createPinService({ pool });
  await pins.setPin(ownerStaffId, OWNER_PIN);
  await pins.setPin(colleagueStaffId, COLLEAGUE_PIN);
  await pins.setPin(outsiderStaffId, COLLEAGUE_PIN);
});

beforeEach(async () => {
  await pool.query('UPDATE staff_pins SET failed_count = 0, locked_until = NULL');
});

afterAll(async () => {
  await clearExtraUsers();
  await pool.query('DELETE FROM staff_pins WHERE staff_id = ?', [ownerStaffId]);
  await pool.query('DELETE FROM devices WHERE venue_id = ?', [VENUE_ID]);
  await pool.query('DELETE FROM venues WHERE id = ?', [otherVenueId]);
  await clearLoginFixtures(pool);
  await pool.end();
});

const makeApp = (): ReturnType<typeof createApp> =>
  createApp({ env: { ...env, CORS_ORIGINS: [ORIGIN] }, logger, pool });

function setCookies(res: { headers: Record<string, unknown> }): string[] {
  const raw = res.headers['set-cookie'];
  if (raw === undefined) return [];
  if (Array.isArray(raw)) return raw.filter((v): v is string => typeof v === 'string');
  return typeof raw === 'string' ? [raw] : [];
}

function cookieValue(lines: string[], name: string): string {
  const line = lines.find((l) => l.startsWith(`${name}=`));
  return line === undefined ? '' : (line.slice(name.length + 1).split(';')[0] ?? '');
}

interface Tokens {
  access: string;
  refresh: string;
  csrf: string;
}

async function login(): Promise<Tokens> {
  const res = await request(makeApp())
    .post(LOGIN)
    .use(loginCsrf())
    .send({ email: OWNER_EMAIL, password: PASSWORD });
  const lines = setCookies(res);
  return {
    access: cookieValue(lines, 'bp_s_at'),
    refresh: cookieValue(lines, 'bp_s_rt'),
    csrf: cookieValue(lines, 'bp_csrf'),
  };
}

function withCookies(req: request.Test, t: Partial<Tokens>): request.Test {
  const parts: string[] = [];
  if (t.access !== undefined) parts.push(`bp_s_at=${t.access}`);
  if (t.refresh !== undefined) parts.push(`bp_s_rt=${t.refresh}`);
  if (t.csrf !== undefined) {
    parts.push(`bp_csrf=${t.csrf}`);
    req.set('X-CSRF-Token', t.csrf);
  }
  return req.set('Origin', ORIGIN).set('Cookie', parts.join('; '));
}

function errorBody(body: unknown): {
  code?: string;
  attempts_left?: number;
  locked_until?: string;
} {
  return (body as { error: { code?: string } }).error;
}

describe('POST /api/v1/staff/auth/logout?all=true', () => {
  it('ends every session of the person, not only the current one', async () => {
    const first = await login();
    const second = await login();
    const app = makeApp();

    const out = await withCookies(request(app).post(`${LOGOUT}?all=true`), second);
    expect(out.status).toBe(204);

    const meFirst = await request(app).get(ME).set('Cookie', `bp_s_at=${first.access}`);
    const meSecond = await request(app).get(ME).set('Cookie', `bp_s_at=${second.access}`);
    expect(meFirst.status).toBe(401);
    expect(meSecond.status).toBe(401);
  });

  it('revokes the refresh tokens of the other sessions', async () => {
    const first = await login();
    const second = await login();
    const app = makeApp();

    await withCookies(request(app).post(`${LOGOUT}?all=true`), second);

    const refresh = await withCookies(request(app).post(REFRESH), {
      refresh: first.refresh,
      csrf: first.csrf,
    });
    expect(refresh.status).toBe(401);
  });

  it('records one session.revoked_all entry with the count', async () => {
    const first = await login();
    await login();
    const [before] = await pool.query<RowDataPacket[]>(
      `SELECT COUNT(*) AS n FROM outbox WHERE payload LIKE '%session.revoked_all%'`,
    );

    await withCookies(request(makeApp()).post(`${LOGOUT}?all=true`), first);

    const [after] = await pool.query<RowDataPacket[]>(
      `SELECT COUNT(*) AS n FROM outbox WHERE payload LIKE '%session.revoked_all%'`,
    );
    expect(Number(after[0]?.n)).toBe(Number(before[0]?.n) + 1);
  });

  it('without all=true leaves the other sessions alive', async () => {
    const first = await login();
    const second = await login();
    const app = makeApp();

    await withCookies(request(app).post(LOGOUT), second);

    const meFirst = await request(app).get(ME).set('Cookie', `bp_s_at=${first.access}`);
    expect(meFirst.status).toBe(200);
  });

  it('ignores all=true when the refresh token is unknown and still clears cookies', async () => {
    const t = await login();
    const res = await withCookies(request(makeApp()).post(`${LOGOUT}?all=true`), {
      refresh: 'unknown-token',
      csrf: t.csrf,
    });
    expect(res.status).toBe(204);
    expect(setCookies(res).some((l) => l.startsWith('bp_s_rt=;'))).toBe(true);
  });

  it('refuses a request without the CSRF header [SEC]', async () => {
    const t = await login();
    const res = await request(makeApp())
      .post(`${LOGOUT}?all=true`)
      .set('Origin', ORIGIN)
      .set('Cookie', `bp_s_rt=${t.refresh}; bp_csrf=${t.csrf}`);
    expect(res.status).toBe(403);
  });
});

describe('POST /api/v1/staff/auth/logout with only the access cookie', () => {
  it('ends the session of that access token', async () => {
    const tokens = await login();
    const app = makeApp();

    const out = await withCookies(request(app).post(LOGOUT), {
      access: tokens.access,
      csrf: tokens.csrf,
    });

    expect(out.status).toBe(204);
    const me = await request(app).get(ME).set('Cookie', `bp_s_at=${tokens.access}`);
    expect(me.status).toBe(401);
  });

  it('also revokes the refresh tokens of that session', async () => {
    const tokens = await login();
    const app = makeApp();

    await withCookies(request(app).post(LOGOUT), { access: tokens.access, csrf: tokens.csrf });

    const refresh = await withCookies(request(app).post(REFRESH), {
      refresh: tokens.refresh,
      csrf: tokens.csrf,
    });
    expect(refresh.status).toBe(401);
  });

  it('still answers 204 for an access token that is not valid [SEC]', async () => {
    const tokens = await login();

    const out = await withCookies(request(makeApp()).post(LOGOUT), {
      access: 'not.a.token',
      csrf: tokens.csrf,
    });

    expect(out.status).toBe(204);
  });
});

const SHORT_SESSION_SECONDS = 15;
// The API tolerates a clock difference, so a token is refused once it is that much past its end.
const SECONDS_AFTER_EXPIRY = SHORT_SESSION_SECONDS + env.JWT_CLOCK_SKEW_SECONDS + 5;

function staffTokenConfig(): StaffTokenConfig {
  return {
    keys: env.signingKeys.map(importSigningKey),
    activeKid: env.JWT_ACTIVE_KID,
    issuer: env.JWT_ISSUER,
    audience: env.JWT_AUDIENCE_STAFF,
    clockSkewSeconds: 0,
  };
}

/** The same session with an access token of 15 seconds, issued the given seconds ago. */
async function shortAccessIssued(access: string, secondsAgo: number): Promise<string> {
  const claims = await verifyStaffAccessToken(access, staffTokenConfig());
  if (!claims) throw new Error('login did not issue a valid access token');
  const issuedAt = new Date(Date.now() - secondsAgo * 1000);
  return signStaffAccessToken(claims, staffTokenConfig(), SHORT_SESSION_SECONDS, issuedAt);
}

describe('POST /api/v1/staff/auth/logout with a 15 second session', () => {
  it('still accepts the session 10 seconds after sign-in', async () => {
    const tokens = await login();
    const access = await shortAccessIssued(tokens.access, 10);

    const me = await request(makeApp()).get(ME).set('Cookie', `bp_s_at=${access}`);

    expect(me.status).toBe(200);
  });

  it('refuses the session once the 15 seconds and the clock tolerance have passed, with session_expired', async () => {
    const tokens = await login();
    const access = await shortAccessIssued(tokens.access, SECONDS_AFTER_EXPIRY);

    const me = await request(makeApp()).get(ME).set('Cookie', `bp_s_at=${access}`);

    expect(me.status).toBe(401);
    expect((me.body as { error: { code: string } }).error.code).toBe('session_expired');
  });

  it('logs out with an expired access token and a refresh cookie: 204, cookies cleared, session ended', async () => {
    const tokens = await login();
    const access = await shortAccessIssued(tokens.access, SECONDS_AFTER_EXPIRY);
    const app = makeApp();

    const out = await withCookies(request(app).post(LOGOUT), {
      access,
      refresh: tokens.refresh,
      csrf: tokens.csrf,
    });

    expect(out.status).toBe(204);
    expect(setCookies(out).join('\n')).toMatch(/bp_s_at=;/);
    const refresh = await withCookies(request(app).post(REFRESH), {
      refresh: tokens.refresh,
      csrf: tokens.csrf,
    });
    expect(refresh.status).toBe(401);
  });

  it('logs out with only an expired access token: 204 and cookies cleared', async () => {
    const tokens = await login();
    const access = await shortAccessIssued(tokens.access, SECONDS_AFTER_EXPIRY);

    const out = await withCookies(request(makeApp()).post(LOGOUT), {
      access,
      csrf: tokens.csrf,
    });

    expect(out.status).toBe(204);
    expect(setCookies(out).join('\n')).toMatch(/bp_s_at=;/);
  });
});

describe('POST /api/v1/staff/auth/switch', () => {
  const body = (staffId: string, pin: string): { staff_id: string; pin: string } => ({
    staff_id: staffId,
    pin,
  });

  it('signs in the colleague, ends the old session and rotates the cookies', async () => {
    const owner = await login();
    const app = makeApp();

    const res = await withCookies(request(app).post(SWITCH), owner).send(
      body(colleagueStaffId, COLLEAGUE_PIN),
    );

    expect(res.status).toBe(200);
    expect(res.headers['cache-control']).toBe('no-store');
    expect(res.body).toMatchObject({ staff: { id: colleagueStaffId } });
    const lines = setCookies(res);
    const newAccess = cookieValue(lines, 'bp_s_at');
    expect(newAccess).not.toBe('');
    expect(newAccess).not.toBe(owner.access);

    const oldMe = await request(app).get(ME).set('Cookie', `bp_s_at=${owner.access}`);
    expect(oldMe.status).toBe(401);
    const newMe = await request(app).get(ME).set('Cookie', `bp_s_at=${newAccess}`);
    expect(newMe.status).toBe(200);
  });

  it('revokes the refresh token of the previous person', async () => {
    const owner = await login();
    const app = makeApp();

    await withCookies(request(app).post(SWITCH), owner).send(body(colleagueStaffId, COLLEAGUE_PIN));

    const refresh = await withCookies(request(app).post(REFRESH), {
      refresh: owner.refresh,
      csrf: owner.csrf,
    });
    expect(refresh.status).toBe(401);
  });

  it('opens the new session with auth_method pin and records who switched', async () => {
    const owner = await login();
    await withCookies(request(makeApp()).post(SWITCH), owner).send(
      body(colleagueStaffId, COLLEAGUE_PIN),
    );

    const [sessions] = await pool.query<RowDataPacket[]>(
      `SELECT auth_method FROM sessions WHERE staff_id = ? ORDER BY created_at DESC LIMIT 1`,
      [colleagueStaffId],
    );
    expect(sessions[0]?.auth_method).toBe('pin');
    const [audit] = await pool.query<RowDataPacket[]>(
      `SELECT COUNT(*) AS n FROM outbox WHERE payload LIKE '%session.switched%'`,
    );
    expect(Number(audit[0]?.n)).toBeGreaterThan(0);
  });

  it('answers 401 wrong_pin with attempts left and keeps the current session', async () => {
    const owner = await login();
    const app = makeApp();

    const res = await withCookies(request(app).post(SWITCH), owner).send(
      body(colleagueStaffId, '0000'),
    );

    expect(res.status).toBe(401);
    expect(errorBody(res.body).code).toBe('wrong_pin');
    expect(errorBody(res.body).attempts_left).toBe(4);
    const me = await request(app).get(ME).set('Cookie', `bp_s_at=${owner.access}`);
    expect(me.status).toBe(200);
  });

  it('answers 423 once the colleague is locked, even with the right PIN', async () => {
    const owner = await login();
    const app = makeApp();
    for (let i = 0; i < 5; i += 1) {
      await withCookies(request(app).post(SWITCH), owner).send(body(colleagueStaffId, '0000'));
    }

    const res = await withCookies(request(app).post(SWITCH), owner).send(
      body(colleagueStaffId, COLLEAGUE_PIN),
    );

    expect(res.status).toBe(423);
    expect(errorBody(res.body).code).toBe('locked');
    expect(errorBody(res.body).locked_until).toBeTruthy();
  });

  it.each([
    ['an unknown staff member', () => randomUUID()],
    ['a staff member of another venue [SEC]', () => outsiderStaffId],
    ['a staff member without a PIN', () => noPinStaffId],
  ])('answers 401 wrong_pin for %s without attempts_left', async (_label, pick) => {
    const owner = await login();

    const res = await withCookies(request(makeApp()).post(SWITCH), owner).send(
      body(pick(), COLLEAGUE_PIN),
    );

    expect(res.status).toBe(401);
    expect(errorBody(res.body).code).toBe('wrong_pin');
    expect(errorBody(res.body).attempts_left).toBeUndefined();
  });

  it('answers 400 for a malformed body', async () => {
    const owner = await login();
    const res = await withCookies(request(makeApp()).post(SWITCH), owner).send({
      staff_id: 'nope',
      pin: '12',
    });
    expect(res.status).toBe(400);
    expect(errorBody(res.body).code).toBe('validation_error');
  });

  it('answers 401 without a session [SEC]', async () => {
    const owner = await login();
    const res = await request(makeApp())
      .post(SWITCH)
      .set('Origin', ORIGIN)
      .set('Cookie', `bp_csrf=${owner.csrf}`)
      .set('X-CSRF-Token', owner.csrf)
      .send(body(colleagueStaffId, COLLEAGUE_PIN));
    expect(res.status).toBe(401);
  });

  it('answers 403 without the CSRF header [SEC]', async () => {
    const owner = await login();
    const res = await request(makeApp())
      .post(SWITCH)
      .set('Origin', ORIGIN)
      .set('Cookie', `bp_s_at=${owner.access}; bp_csrf=${owner.csrf}`)
      .send(body(colleagueStaffId, COLLEAGUE_PIN));
    expect(res.status).toBe(403);
  });

  it('works without a refresh cookie and still ends the current session', async () => {
    const owner = await login();
    const app = makeApp();

    const res = await withCookies(request(app).post(SWITCH), {
      access: owner.access,
      csrf: owner.csrf,
    }).send(body(colleagueStaffId, COLLEAGUE_PIN));

    expect(res.status).toBe(200);
    const me = await request(app).get(ME).set('Cookie', `bp_s_at=${owner.access}`);
    expect(me.status).toBe(401);
  });

  it('leaves the refresh tokens of another session alone [SEC]', async () => {
    const owner = await login();
    const other = await login();
    const app = makeApp();

    await withCookies(request(app).post(SWITCH), {
      access: owner.access,
      refresh: other.refresh,
      csrf: owner.csrf,
    }).send(body(colleagueStaffId, COLLEAGUE_PIN));

    const refresh = await withCookies(request(app).post(REFRESH), {
      refresh: other.refresh,
      csrf: other.csrf,
    });
    expect(refresh.status).toBe(204);
  });

  it('keeps the new session on the remembered device', async () => {
    const app = makeApp();
    const remembered = await request(app)
      .post(LOGIN)
      .use(loginCsrf())
      .send({ email: OWNER_EMAIL, password: PASSWORD, remember_device: true });
    const device = cookieValue(setCookies(remembered), DEVICE_COOKIE);
    const csrf = 'switch-device-csrf';
    const unlocked = await request(app)
      .post(UNLOCK)
      .set('Origin', ORIGIN)
      .set('X-CSRF-Token', csrf)
      .set('Cookie', `${DEVICE_COOKIE}=${device}; bp_csrf=${csrf}`)
      .send({ pin: OWNER_PIN });
    const lines = setCookies(unlocked);
    const owner: Tokens = {
      access: cookieValue(lines, 'bp_s_at'),
      refresh: cookieValue(lines, 'bp_s_rt'),
      csrf,
    };

    const res = await withCookies(request(app).post(SWITCH), owner).send(
      body(colleagueStaffId, COLLEAGUE_PIN),
    );

    expect(res.status).toBe(200);
    const [rows] = await pool.query<RowDataPacket[]>(
      `SELECT device_id FROM sessions WHERE staff_id = ? ORDER BY created_at DESC LIMIT 1`,
      [colleagueStaffId],
    );
    expect(rows[0]?.device_id).toBeTruthy();
  });
});

async function signedInCount(method: string, staffId: string): Promise<number> {
  const [rows] = await pool.query<RowDataPacket[]>(
    `SELECT COUNT(*) AS n FROM outbox
      WHERE type = 'staff.signed_in'
        AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.data.method')) = ?
        AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.data.staff_id')) = ?`,
    [method, staffId],
  );
  return Number(rows[0]?.n);
}

describe('staff.signed_in', () => {
  it('is published for a password sign-in', async () => {
    const before = await signedInCount('password', ownerStaffId);
    await login();
    expect(await signedInCount('password', ownerStaffId)).toBe(before + 1);
  });

  it('is published for a switch, for the person who takes over', async () => {
    const owner = await login();
    const before = await signedInCount('switch', colleagueStaffId);

    await withCookies(request(makeApp()).post(SWITCH), owner).send({
      staff_id: colleagueStaffId,
      pin: COLLEAGUE_PIN,
    });

    expect(await signedInCount('switch', colleagueStaffId)).toBe(before + 1);
  });

  it('is published for a PIN unlock with the device id', async () => {
    const app = makeApp();
    const remembered = await request(app)
      .post(LOGIN)
      .use(loginCsrf())
      .send({ email: OWNER_EMAIL, password: PASSWORD, remember_device: true });
    const device = cookieValue(setCookies(remembered), DEVICE_COOKIE);
    const before = await signedInCount('pin', ownerStaffId);

    await request(app)
      .post(UNLOCK)
      .set('Origin', ORIGIN)
      .set('X-CSRF-Token', 'pin-event-csrf')
      .set('Cookie', `${DEVICE_COOKIE}=${device}; bp_csrf=pin-event-csrf`)
      .send({ pin: OWNER_PIN });

    expect(await signedInCount('pin', ownerStaffId)).toBe(before + 1);
    const [rows] = await pool.query<RowDataPacket[]>(
      `SELECT JSON_UNQUOTE(JSON_EXTRACT(payload, '$.data.device_id')) AS device_id FROM outbox
        WHERE type = 'staff.signed_in'
          AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.data.method')) = 'pin'
        ORDER BY occurred_at DESC LIMIT 1`,
    );
    expect(rows[0]?.device_id).toBeTruthy();
  });
});
