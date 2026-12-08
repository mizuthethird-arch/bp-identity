import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import request from 'supertest';
import argon2 from 'argon2';
import { randomBytes, randomUUID } from 'node:crypto';
import { Writable } from 'node:stream';
import type { RowDataPacket } from 'mysql2';
import { createApp } from '../../src/app.js';
import { cookieSpec } from '../../src/auth/cookies.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { ROLE_IDS } from '../../src/db/seed/reference-data.js';
import type { Mailer } from '../../src/mail/mailer.js';
import { runMigrations } from '../helpers/migrate.js';
import { seedLoginFixtures, clearLoginFixtures, VENUE_ID } from '../helpers/login-fixtures.js';
import { loginCsrf } from '../helpers/login-csrf.js';
import { pinProof } from '../helpers/pin-confirmation.js';

type App = ReturnType<typeof createApp>;
type Method = 'get' | 'post' | 'delete';
type PairingKind = 'console_tablet' | 'staff_phone';

interface Session {
  access: string;
  csrf: string;
  proof: string;
}

interface Person {
  userId: string;
  staffId: string;
  email: string;
}

interface PairedDevice {
  deviceId: string;
  token: string;
}

interface DeviceSeed {
  name: string;
  kind: PairingKind;
  venueId: string;
  createdAt: Date;
  lastSeenAt: Date | null;
  revokedAt: Date | null;
}

interface CodeBody {
  code: string;
  expires_at: string;
}

interface DeviceBody {
  id: string;
  name: string;
  kind: string;
}

interface PairBody {
  device: DeviceBody;
}

interface HeartbeatBody {
  config: { console_sound: boolean };
  commands: unknown[];
}

interface ListedDevice {
  id: string;
  name: string;
  kind: string;
  online: boolean;
  last_seen_at: string | null;
  created_at: string;
  revoked: boolean;
}

interface OwnerRow extends RowDataPacket {
  staff_id: string;
  user_id: string;
}

interface CountRow extends RowDataPacket {
  total: number | string;
}

interface DeviceRow extends RowDataPacket {
  id: string;
  venue_id: string;
  kind: string;
  name: string | null;
  paired_by: string | null;
  revoked_at: Date | null;
  last_seen_at: Date | null;
}

interface RevokedAtRow extends RowDataPacket {
  revoked_at: Date | null;
}

interface PayloadRow extends RowDataPacket {
  payload: string;
}

interface OutboxEvent {
  type: string;
  producer: string;
  venue_id: string;
  data: Record<string, unknown>;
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
const mailer: Mailer = { send: () => Promise.resolve() };
const deviceCookie = cookieSpec('device', {
  prefix: env.COOKIE_NAME_PREFIX,
  secure: env.COOKIE_SECURE,
});
const PASSWORD = 'Str0ng!Pass#1';
const OWNER_EMAIL = 'encargado@example.com';
const ORIGIN = 'http://127.0.0.1:5283';
const LOGIN = '/api/v1/staff/auth/login';
const PAIRING_CODES = '/api/v1/devices/pairing-codes';
const PAIR = '/api/v1/devices/pair';
const HEARTBEAT = '/api/v1/devices/heartbeat';
const DEVICES = '/api/v1/devices';
const PAIR_CSRF = 'pair-csrf-token';
const HEARTBEAT_CSRF = 'heartbeat-csrf-token';
const OTHER_VENUE_ID = '99999999-9999-4999-8999-999999999999';
const UNKNOWN_CODE = '000000';
const WRONG_CODES = ['100001', '100002', '100003', '100004', '100005'];
const NAME_PREFIX = 'pairing-test-';
const HOSTILE_NAME = "pairing-test-<img src=x onerror=alert(1)>'); DROP TABLE devices;--";
const LONGEST_NAME = `${NAME_PREFIX}${'a'.repeat(67)}`;
const TOO_LONG_NAME = `${NAME_PREFIX}${'a'.repeat(68)}`;
const SECOND_MS = 1000;
const MINUTE_MS = 60 * SECOND_MS;
const HOUR_MS = 60 * MINUTE_MS;
const DAY_MS = 24 * HOUR_MS;
const TEN_MINUTES_MS = 10 * MINUTE_MS;
const EXPIRY_TOLERANCE_MS = 5 * SECOND_MS;
const FIXTURE_USERS = `SELECT id FROM users WHERE email LIKE 'devices-pairing-%@example.com'`;
const FIXTURE_STAFF = `SELECT id FROM staff_members WHERE user_id IN (${FIXTURE_USERS})`;
const FIXTURE_DEVICES = `SELECT id FROM devices WHERE name LIKE '${NAME_PREFIX}%'`;
const ANONYMOUS: Session = { access: '', csrf: 'anonymous-csrf', proof: '' };

let pool: DbPool;
let ownerStaffId: string;
let ownerUserId: string;

const makeApp = (): App =>
  createApp({ env: { ...env, CORS_ORIGINS: [ORIGIN] }, logger, pool, mailer });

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

function errorCode(body: unknown): string {
  return (body as { error: { code: string } }).error.code;
}

async function rowsOf<T extends RowDataPacket>(sql: string, params: unknown[] = []): Promise<T[]> {
  const [rows] = await pool.query<T[]>(sql, params);
  return rows;
}

async function countOf(sql: string, params: unknown[] = []): Promise<number> {
  const rows = await rowsOf<CountRow>(sql, params);
  return Number(rows[0]?.total);
}

async function removeFixtures(): Promise<void> {
  await pool.query(
    `DELETE FROM refresh_tokens WHERE session_id IN
       (SELECT id FROM sessions WHERE device_id IN (${FIXTURE_DEVICES})
          OR user_id IN (${FIXTURE_USERS}))`,
  );
  await pool.query(
    `DELETE FROM sessions WHERE device_id IN (${FIXTURE_DEVICES}) OR user_id IN (${FIXTURE_USERS})`,
  );
  await pool.query(`DELETE FROM devices WHERE name LIKE '${NAME_PREFIX}%'`);
  await pool.query(`DELETE FROM staff_pins WHERE staff_id IN (${FIXTURE_STAFF})`);
  await pool.query(`DELETE FROM staff_members WHERE user_id IN (${FIXTURE_USERS})`);
  await pool.query(`DELETE FROM users WHERE email LIKE 'devices-pairing-%@example.com'`);
}

async function createPerson(options: { displayName: string; roleId: string }): Promise<Person> {
  const person = {
    userId: randomUUID(),
    staffId: randomUUID(),
    email: `devices-pairing-${randomUUID()}@example.com`,
  };
  await pool.query(
    `INSERT INTO users (id, email, password_hash, display_name, kind) VALUES (?, ?, ?, ?, 'staff')`,
    [person.userId, person.email, await argon2.hash(PASSWORD), options.displayName],
  );
  await pool.query(
    `INSERT INTO staff_members (id, venue_id, user_id, role_id, display_name, is_active)
     VALUES (?, ?, ?, ?, ?, 1)`,
    [person.staffId, VENUE_ID, person.userId, options.roleId, options.displayName],
  );
  return person;
}

async function login(email: string): Promise<Session> {
  const res = await request(makeApp())
    .post(LOGIN)
    .use(loginCsrf())
    .send({ email, password: PASSWORD });
  expect(res.status).toBe(200);
  const lines = setCookies(res);
  const access = cookieValue(lines, 'bp_s_at');
  return { access, csrf: cookieValue(lines, 'bp_csrf'), proof: await pinProof(env, access) };
}

function send(
  app: App,
  method: Method,
  url: string,
  session: Session,
  body?: object,
  withCsrf = true,
): request.Test {
  const req = request(app)[method](url).set('Origin', ORIGIN);
  req.set('X-Pin-Confirmation', session.proof);
  const cookies: string[] = [];
  if (session.access !== '') cookies.push(`bp_s_at=${session.access}`);
  if (withCsrf) {
    cookies.push(`bp_csrf=${session.csrf}`);
    req.set('X-CSRF-Token', session.csrf);
  }
  req.set('Cookie', cookies.join('; '));
  return body === undefined ? req : req.send(body);
}

function pairRequest(app: App, body: object | undefined, withCsrf = true): request.Test {
  const req = request(app).post(PAIR).set('Origin', ORIGIN);
  if (withCsrf) {
    req.set('X-CSRF-Token', PAIR_CSRF).set('Cookie', `bp_csrf=${PAIR_CSRF}`);
  }
  return body === undefined ? req : req.send(body);
}

function heartbeatRequest(app: App, cookies: string[], withCsrf = true): request.Test {
  const req = request(app).post(HEARTBEAT).set('Origin', ORIGIN);
  const all = [...cookies];
  if (withCsrf) {
    all.push(`bp_csrf=${HEARTBEAT_CSRF}`);
    req.set('X-CSRF-Token', HEARTBEAT_CSRF);
  }
  return req.set('Cookie', all.join('; '));
}

async function createCode(session: Session, kind: PairingKind, name: string): Promise<string> {
  const res = await send(makeApp(), 'post', PAIRING_CODES, session, { kind, name });
  expect(res.status).toBe(201);
  return (res.body as CodeBody).code;
}

async function pairDevice(kind: PairingKind, name: string): Promise<PairedDevice> {
  const code = await createCode(await login(OWNER_EMAIL), kind, name);
  const res = await pairRequest(makeApp(), { code });
  expect(res.status).toBe(201);
  return {
    deviceId: (res.body as PairBody).device.id,
    token: cookieValue(setCookies(res), deviceCookie.name),
  };
}

async function expireUnusedCodes(expiresAt: Date): Promise<void> {
  await pool.query(
    'UPDATE device_pairing_codes SET expires_at = ? WHERE created_by = ? AND used_at IS NULL',
    [expiresAt, ownerStaffId],
  );
}

async function seedDevice(seed: DeviceSeed): Promise<string> {
  const id = randomUUID();
  await pool.query(
    `INSERT INTO devices (id, venue_id, name, kind, created_at, last_seen_at, revoked_at, paired_by)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      id,
      seed.venueId,
      seed.name,
      seed.kind,
      seed.createdAt,
      seed.lastSeenAt,
      seed.revokedAt,
      ownerStaffId,
    ],
  );
  return id;
}

async function deviceRow(id: string): Promise<DeviceRow | undefined> {
  const rows = await rowsOf<DeviceRow>(
    `SELECT id, venue_id, kind, name, paired_by, revoked_at, last_seen_at
       FROM devices WHERE id = ?`,
    [id],
  );
  return rows[0];
}

async function auditPayloads(action: string, entityId: string): Promise<string[]> {
  const rows = await rowsOf<PayloadRow>(
    `SELECT CAST(payload AS CHAR) AS payload FROM outbox
      WHERE type = 'audit.entry'
        AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.data.action')) = ?
        AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.data.entity_id')) = ?`,
    [action, entityId],
  );
  return rows.map((row) => row.payload);
}

async function revokedEvents(deviceId: string): Promise<OutboxEvent[]> {
  const rows = await rowsOf<PayloadRow>(
    `SELECT CAST(payload AS CHAR) AS payload FROM outbox
      WHERE type = 'device.revoked'
        AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.data.device_id')) = ?`,
    [deviceId],
  );
  return rows.map((row) => JSON.parse(row.payload) as OutboxEvent);
}

async function insertSession(deviceId: string): Promise<string> {
  const sessionId = randomUUID();
  const expiresAt = new Date(Date.now() + DAY_MS);
  await pool.query(
    `INSERT INTO sessions (id, user_id, staff_id, device_id, surface, auth_method, expires_at)
     VALUES (?, ?, ?, ?, 'panel', 'password', ?)`,
    [sessionId, ownerUserId, ownerStaffId, deviceId, expiresAt],
  );
  await pool.query(
    `INSERT INTO refresh_tokens (id, session_id, family_id, token_hash, expires_at)
     VALUES (?, ?, ?, ?, ?)`,
    [randomUUID(), sessionId, randomUUID(), randomBytes(32), expiresAt],
  );
  return sessionId;
}

async function sessionRevokedAt(sessionId: string): Promise<Date | null> {
  const rows = await rowsOf<RevokedAtRow>('SELECT revoked_at FROM sessions WHERE id = ?', [
    sessionId,
  ]);
  return rows[0]?.revoked_at ?? null;
}

async function refreshRevokedAt(sessionId: string): Promise<Date | null> {
  const rows = await rowsOf<RevokedAtRow>(
    'SELECT revoked_at FROM refresh_tokens WHERE session_id = ?',
    [sessionId],
  );
  return rows[0]?.revoked_at ?? null;
}

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
  await removeFixtures();
  const owners = await rowsOf<OwnerRow>(
    `SELECT sm.id AS staff_id, u.id AS user_id
       FROM staff_members sm JOIN users u ON u.id = sm.user_id
      WHERE u.email = ?`,
    [OWNER_EMAIL],
  );
  ownerStaffId = String(owners[0]?.staff_id);
  ownerUserId = String(owners[0]?.user_id);
});

afterAll(async () => {
  try {
    await pool.query('DELETE FROM device_pairing_codes WHERE created_by = ?', [ownerStaffId]);
    await removeFixtures();
    await clearLoginFixtures(pool);
  } finally {
    await pool.end();
  }
});

describe('POST /api/v1/devices/pairing-codes', () => {
  it('issues a six-digit code that expires in ten minutes', async () => {
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'post', PAIRING_CODES, owner, {
      kind: 'console_tablet',
      name: `${NAME_PREFIX}Barra`,
    });

    expect(res.status).toBe(201);
    const body = res.body as CodeBody;
    expect(Object.keys(body).sort()).toEqual(['code', 'expires_at']);
    expect(body.code).toMatch(/^\d{6}$/);
    const expiresInMs = Date.parse(body.expires_at) - Date.now();
    expect(expiresInMs).toBeGreaterThanOrEqual(TEN_MINUTES_MS - EXPIRY_TOLERANCE_MS);
    expect(expiresInMs).toBeLessThanOrEqual(TEN_MINUTES_MS + EXPIRY_TOLERANCE_MS);
  });

  it('stores only a hash of the code, never the code itself', async () => {
    const owner = await login(OWNER_EMAIL);
    const name = `${NAME_PREFIX}Hash`;
    const res = await send(makeApp(), 'post', PAIRING_CODES, owner, {
      kind: 'console_tablet',
      name,
    });
    expect(res.status).toBe(201);
    const { code } = res.body as CodeBody;

    const rows = await rowsOf<RowDataPacket>(
      'SELECT * FROM device_pairing_codes WHERE created_by = ? AND name = ?',
      [ownerStaffId, name],
    );

    expect(rows).toHaveLength(1);
    expect(rows.some((row) => Object.values(row).some((value: unknown) => value === code))).toBe(
      false,
    );
    expect(rows[0]).toMatchObject({ kind: 'console_tablet', name, used_at: null });
  });

  it('accepts a staff_phone code', async () => {
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'post', PAIRING_CODES, owner, {
      kind: 'staff_phone',
      name: `${NAME_PREFIX}Movil`,
    });

    expect(res.status).toBe(201);
    expect((res.body as CodeBody).code).toMatch(/^\d{6}$/);
  });

  it('refuses a kind outside console_tablet and staff_phone with 400 validation_error', async () => {
    const owner = await login(OWNER_EMAIL);
    const app = makeApp();
    const kinds = ['panel_browser', 'bar_tablet', 'owner_desktop', 'Console_Tablet', ''];

    for (const kind of kinds) {
      const res = await send(app, 'post', PAIRING_CODES, owner, {
        kind,
        name: `${NAME_PREFIX}Kind`,
      });
      expect(res.status).toBe(400);
      expect(errorCode(res.body)).toBe('validation_error');
    }
  });

  it('refuses an empty body, a missing body and extra fields with 400 validation_error', async () => {
    const owner = await login(OWNER_EMAIL);
    const app = makeApp();
    const bodies: Array<object | undefined> = [
      undefined,
      {},
      { kind: 'console_tablet', name: `${NAME_PREFIX}Extra`, venue_id: OTHER_VENUE_ID },
      { kind: 'console_tablet', name: `${NAME_PREFIX}Extra`, role: 'owner' },
    ];

    for (const body of bodies) {
      const res = await send(app, 'post', PAIRING_CODES, owner, body);
      expect(res.status).toBe(400);
      expect(errorCode(res.body)).toBe('validation_error');
    }
  });

  it('bounds the name to 1 to 80 characters', async () => {
    const owner = await login(OWNER_EMAIL);
    const app = makeApp();

    const empty = await send(app, 'post', PAIRING_CODES, owner, {
      kind: 'console_tablet',
      name: '',
    });
    const tooLong = await send(app, 'post', PAIRING_CODES, owner, {
      kind: 'console_tablet',
      name: TOO_LONG_NAME,
    });
    const longest = await send(app, 'post', PAIRING_CODES, owner, {
      kind: 'console_tablet',
      name: LONGEST_NAME,
    });

    expect(empty.status).toBe(400);
    expect(errorCode(empty.body)).toBe('validation_error');
    expect(tooLong.status).toBe(400);
    expect(errorCode(tooLong.body)).toBe('validation_error');
    expect(longest.status).toBe(201);
  });

  it('refuses a name that is not a string with 400 validation_error', async () => {
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'post', PAIRING_CODES, owner, {
      kind: 'console_tablet',
      name: 42,
    });

    expect(res.status).toBe(400);
    expect(errorCode(res.body)).toBe('validation_error');
  });

  it('answers 403 forbidden to floor and kitchen people', async () => {
    const floor = await createPerson({ displayName: 'Devices Floor', roleId: ROLE_IDS.floor });
    const kitchen = await createPerson({
      displayName: 'Devices Kitchen',
      roleId: ROLE_IDS.kitchen,
    });
    const app = makeApp();

    for (const person of [floor, kitchen]) {
      const res = await send(app, 'post', PAIRING_CODES, await login(person.email), {
        kind: 'console_tablet',
        name: `${NAME_PREFIX}Denied`,
      });
      expect(res.status).toBe(403);
      expect(errorCode(res.body)).toBe('forbidden');
    }
    expect(
      await countOf(
        'SELECT COUNT(*) AS total FROM device_pairing_codes WHERE created_by IN (?, ?)',
        [floor.staffId, kitchen.staffId],
      ),
    ).toBe(0);
  });

  it('answers 401 session_expired without a session', async () => {
    const res = await send(makeApp(), 'post', PAIRING_CODES, ANONYMOUS, {
      kind: 'console_tablet',
      name: `${NAME_PREFIX}Anonimo`,
    });

    expect(res.status).toBe(401);
    expect(errorCode(res.body)).toBe('session_expired');
  });

  it('answers 403 csrf without the CSRF header and leaves no code behind', async () => {
    const owner = await login(OWNER_EMAIL);
    const name = `${NAME_PREFIX}SinCsrf`;

    const res = await send(
      makeApp(),
      'post',
      PAIRING_CODES,
      owner,
      { kind: 'console_tablet', name },
      false,
    );

    expect(res.status).toBe(403);
    expect(errorCode(res.body)).toBe('csrf');
    expect(
      await countOf(
        'SELECT COUNT(*) AS total FROM device_pairing_codes WHERE created_by = ? AND name = ?',
        [ownerStaffId, name],
      ),
    ).toBe(0);
  });
});

describe('POST /api/v1/devices/pair', () => {
  it('pairs the device with 201, sets the device cookie and never puts the token in the body', async () => {
    const name = `${NAME_PREFIX}Barra`;
    const code = await createCode(await login(OWNER_EMAIL), 'console_tablet', name);

    const res = await pairRequest(makeApp(), { code });

    expect(res.status).toBe(201);
    const body = res.body as PairBody;
    expect(Object.keys(body)).toEqual(['device']);
    expect(Object.keys(body.device).sort()).toEqual(['id', 'kind', 'name']);
    expect(body.device).toMatchObject({ name, kind: 'console_tablet' });
    const lines = setCookies(res);
    const token = cookieValue(lines, deviceCookie.name);
    expect(token).toMatch(/^[A-Za-z0-9_-]+$/);
    const line = lines.find((l) => l.startsWith(`${deviceCookie.name}=`));
    expect(line).toContain('HttpOnly');
    expect(line).toContain(`Path=${deviceCookie.path}`);
    expect(JSON.stringify(res.body)).not.toContain(token);
    expect(res.text).not.toContain(token);
  });

  it('stores the device with its venue, kind, name and the creator as paired_by', async () => {
    const name = `${NAME_PREFIX}Movil`;
    const owner = await login(OWNER_EMAIL);
    const code = await createCode(owner, 'staff_phone', name);

    const res = await pairRequest(makeApp(), { code });

    expect(res.status).toBe(201);
    const deviceId = (res.body as PairBody).device.id;
    expect(await deviceRow(deviceId)).toMatchObject({
      id: deviceId,
      venue_id: VENUE_ID,
      kind: 'staff_phone',
      name,
      paired_by: ownerStaffId,
      revoked_at: null,
    });
    expect(await auditPayloads('device.paired', deviceId)).toHaveLength(1);
  });

  it('keeps a hostile device name as plain text', async () => {
    const code = await createCode(await login(OWNER_EMAIL), 'console_tablet', HOSTILE_NAME);

    const res = await pairRequest(makeApp(), { code });

    expect(res.status).toBe(201);
    const deviceId = (res.body as PairBody).device.id;
    expect((res.body as PairBody).device.name).toBe(HOSTILE_NAME);
    expect((await deviceRow(deviceId))?.name).toBe(HOSTILE_NAME);
    expect(await countOf('SELECT COUNT(*) AS total FROM devices')).toBeGreaterThan(0);
  });

  it('accepts a code only once: the second use answers 410 code_expired', async () => {
    const name = `${NAME_PREFIX}Una vez`;
    const code = await createCode(await login(OWNER_EMAIL), 'console_tablet', name);
    const first = await pairRequest(makeApp(), { code });
    expect(first.status).toBe(201);

    const second = await pairRequest(makeApp(), { code });

    expect(second.status).toBe(410);
    expect(errorCode(second.body)).toBe('code_expired');
    expect(await countOf('SELECT COUNT(*) AS total FROM devices WHERE name = ?', [name])).toBe(1);
  });

  it('lets exactly one of two concurrent uses of one code pair the device', async () => {
    const name = `${NAME_PREFIX}Carrera`;
    const code = await createCode(await login(OWNER_EMAIL), 'console_tablet', name);
    const app = makeApp();

    const results = await Promise.all([pairRequest(app, { code }), pairRequest(app, { code })]);

    expect(results.map((r) => r.status).sort((a, b) => a - b)).toEqual([201, 410]);
    const loser = results.find((r) => r.status === 410);
    expect(errorCode(loser?.body)).toBe('code_expired');
    expect(await countOf('SELECT COUNT(*) AS total FROM devices WHERE name = ?', [name])).toBe(1);
  });

  it('answers 410 code_expired for a code just past its expiry', async () => {
    const name = `${NAME_PREFIX}Vencido`;
    const code = await createCode(await login(OWNER_EMAIL), 'console_tablet', name);
    await expireUnusedCodes(new Date(Date.now() - SECOND_MS));

    const res = await pairRequest(makeApp(), { code });

    expect(res.status).toBe(410);
    expect(errorCode(res.body)).toBe('code_expired');
    expect(await countOf('SELECT COUNT(*) AS total FROM devices WHERE name = ?', [name])).toBe(0);
  });

  it('answers an unknown code with the same 410 body as an expired one', async () => {
    const code = await createCode(
      await login(OWNER_EMAIL),
      'console_tablet',
      `${NAME_PREFIX}Caducado`,
    );
    await expireUnusedCodes(new Date(Date.now() - SECOND_MS));

    const expired = await pairRequest(makeApp(), { code });
    const unknown = await pairRequest(makeApp(), { code: UNKNOWN_CODE });

    expect(expired.status).toBe(410);
    expect(unknown.status).toBe(410);
    expect(unknown.body).toEqual(expired.body);
    expect(unknown.text).toBe(expired.text);
  });

  it('refuses malformed codes with 400 validation_error before any lookup', async () => {
    const bodies: Array<object | undefined> = [
      undefined,
      {},
      { code: '12345' },
      { code: '1234567' },
      { code: 'abcdef' },
      { code: '12 456' },
      { code: '123456 ' },
      { code: ' 123456' },
      { code: '12-456' },
      { code: '١٢٣٤٥٦' },
      { code: 123456 },
      { code: null },
      { code: '123456', extra: true },
    ];

    for (const body of bodies) {
      const res = await pairRequest(makeApp(), body);
      expect(res.status).toBe(400);
      expect(errorCode(res.body)).toBe('validation_error');
    }
  });

  it('answers 403 csrf without the CSRF header and does not spend the code', async () => {
    const code = await createCode(
      await login(OWNER_EMAIL),
      'console_tablet',
      `${NAME_PREFIX}SinCsrf`,
    );
    const app = makeApp();

    const blocked = await pairRequest(app, { code }, false);
    const paired = await pairRequest(app, { code });

    expect(blocked.status).toBe(403);
    expect(errorCode(blocked.body)).toBe('csrf');
    expect(paired.status).toBe(201);
  });

  it('answers 429 rate_limited after five wrong codes from one address', async () => {
    const code = await createCode(
      await login(OWNER_EMAIL),
      'console_tablet',
      `${NAME_PREFIX}Fuerza`,
    );
    const app = makeApp();

    for (const wrong of WRONG_CODES) {
      const res = await pairRequest(app, { code: wrong });
      expect(res.status).toBe(410);
    }
    const blocked = await pairRequest(app, { code });

    expect(blocked.status).toBe(429);
    expect(errorCode(blocked.body)).toBe('rate_limited');
  });
});

describe('POST /api/v1/devices/heartbeat', () => {
  it('answers the device config and an empty command list, and stamps last_seen_at', async () => {
    const paired = await pairDevice('console_tablet', `${NAME_PREFIX}Latido`);
    const stale = new Date(Date.now() - HOUR_MS);
    await pool.query('UPDATE devices SET last_seen_at = ? WHERE id = ?', [stale, paired.deviceId]);

    const res = await heartbeatRequest(makeApp(), [`${deviceCookie.name}=${paired.token}`]);

    expect(res.status).toBe(200);
    const body = res.body as HeartbeatBody;
    expect(Object.keys(body).sort()).toEqual(['commands', 'config']);
    expect(Object.keys(body.config)).toEqual(['console_sound']);
    expect(typeof body.config.console_sound).toBe('boolean');
    expect(body.commands).toEqual([]);
    const seen = await deviceRow(paired.deviceId);
    expect(seen?.last_seen_at).toBeInstanceOf(Date);
    expect(seen?.last_seen_at?.getTime()).toBeGreaterThan(stale.getTime());
  });

  it('answers 401 device_revoked without a device cookie', async () => {
    const res = await heartbeatRequest(makeApp(), []);

    expect(res.status).toBe(401);
    expect(errorCode(res.body)).toBe('device_revoked');
  });

  it('ignores a staff session cookie: a session alone is not a device', async () => {
    const owner = await login(OWNER_EMAIL);

    const res = await heartbeatRequest(makeApp(), [`bp_s_at=${owner.access}`]);

    expect(res.status).toBe(401);
    expect(errorCode(res.body)).toBe('device_revoked');
  });

  it('answers 401 device_revoked for a token that is not a paired device', async () => {
    const res = await heartbeatRequest(makeApp(), [
      `${deviceCookie.name}=${randomBytes(32).toString('base64url')}`,
    ]);

    expect(res.status).toBe(401);
    expect(errorCode(res.body)).toBe('device_revoked');
  });

  it('answers 401 device_revoked and clears the cookie once the device is revoked', async () => {
    const paired = await pairDevice('console_tablet', `${NAME_PREFIX}Retirado`);
    const owner = await login(OWNER_EMAIL);
    const revoke = await send(makeApp(), 'delete', `${DEVICES}/${paired.deviceId}`, owner);
    expect(revoke.status).toBe(204);

    const res = await heartbeatRequest(makeApp(), [`${deviceCookie.name}=${paired.token}`]);

    expect(res.status).toBe(401);
    expect(errorCode(res.body)).toBe('device_revoked');
    const cleared = setCookies(res).find((l) => l.startsWith(`${deviceCookie.name}=`));
    expect(cleared).toContain('Max-Age=0');
  });

  it('answers 403 csrf without the CSRF header', async () => {
    const paired = await pairDevice('staff_phone', `${NAME_PREFIX}SinCsrf`);

    const res = await heartbeatRequest(makeApp(), [`${deviceCookie.name}=${paired.token}`], false);

    expect(res.status).toBe(403);
    expect(errorCode(res.body)).toBe('csrf');
  });
});

describe('GET /api/v1/devices', () => {
  it('lists the venue devices with online state, last seen time and revoked flag', async () => {
    const now = Date.now();
    const createdAt = new Date(now - HOUR_MS);
    const recentAt = new Date(now - MINUTE_MS);
    const staleAt = new Date(now - 2 * MINUTE_MS);
    const live = await seedDevice({
      name: `${NAME_PREFIX}En barra`,
      kind: 'console_tablet',
      venueId: VENUE_ID,
      createdAt,
      lastSeenAt: recentAt,
      revokedAt: null,
    });
    const stale = await seedDevice({
      name: `${NAME_PREFIX}Sin conexion`,
      kind: 'staff_phone',
      venueId: VENUE_ID,
      createdAt,
      lastSeenAt: staleAt,
      revokedAt: null,
    });
    const retired = await seedDevice({
      name: `${NAME_PREFIX}Retirada`,
      kind: 'console_tablet',
      venueId: VENUE_ID,
      createdAt,
      lastSeenAt: recentAt,
      revokedAt: new Date(now - MINUTE_MS),
    });
    const neverSeen = await seedDevice({
      name: `${NAME_PREFIX}Nunca`,
      kind: 'staff_phone',
      venueId: VENUE_ID,
      createdAt,
      lastSeenAt: null,
      revokedAt: null,
    });
    const elsewhere = await seedDevice({
      name: `${NAME_PREFIX}Otro local`,
      kind: 'console_tablet',
      venueId: OTHER_VENUE_ID,
      createdAt,
      lastSeenAt: recentAt,
      revokedAt: null,
    });
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'get', DEVICES, owner);

    expect(res.status).toBe(200);
    const listed = (res.body as { devices: ListedDevice[] }).devices;
    expect(listed.find((d) => d.id === live)).toEqual({
      id: live,
      name: `${NAME_PREFIX}En barra`,
      kind: 'console_tablet',
      online: true,
      last_seen_at: recentAt.toISOString(),
      created_at: createdAt.toISOString(),
      revoked: false,
    });
    expect(listed.find((d) => d.id === stale)).toMatchObject({
      online: false,
      revoked: false,
      last_seen_at: staleAt.toISOString(),
    });
    expect(listed.find((d) => d.id === retired)).toMatchObject({ revoked: true });
    expect(listed.find((d) => d.id === neverSeen)).toMatchObject({
      online: false,
      last_seen_at: null,
    });
    expect(listed.some((d) => d.id === elsewhere)).toBe(false);
  });

  it('returns only the public device fields, never a token hash', async () => {
    const id = await seedDevice({
      name: `${NAME_PREFIX}Campos`,
      kind: 'console_tablet',
      venueId: VENUE_ID,
      createdAt: new Date(),
      lastSeenAt: new Date(),
      revokedAt: null,
    });
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'get', DEVICES, owner);

    expect(res.status).toBe(200);
    const row = (res.body as { devices: ListedDevice[] }).devices.find((d) => d.id === id);
    expect(Object.keys(row ?? {}).sort()).toEqual([
      'created_at',
      'id',
      'kind',
      'last_seen_at',
      'name',
      'online',
      'revoked',
    ]);
    expect(JSON.stringify(row)).not.toMatch(/token|hash/i);
  });

  it('answers 403 forbidden to floor and kitchen people', async () => {
    const floor = await createPerson({ displayName: 'Devices Floor', roleId: ROLE_IDS.floor });
    const kitchen = await createPerson({
      displayName: 'Devices Kitchen',
      roleId: ROLE_IDS.kitchen,
    });
    const app = makeApp();

    for (const person of [floor, kitchen]) {
      const res = await send(app, 'get', DEVICES, await login(person.email));
      expect(res.status).toBe(403);
      expect(errorCode(res.body)).toBe('forbidden');
    }
  });

  it('answers 401 session_expired without a session', async () => {
    const res = await send(makeApp(), 'get', DEVICES, ANONYMOUS);

    expect(res.status).toBe(401);
    expect(errorCode(res.body)).toBe('session_expired');
  });
});

describe('DELETE /api/v1/devices/:id', () => {
  it('answers 204 and revokes the device, its sessions and its refresh tokens', async () => {
    const paired = await pairDevice('console_tablet', `${NAME_PREFIX}Revocar`);
    const other = await pairDevice('staff_phone', `${NAME_PREFIX}Sigue`);
    const sessionId = await insertSession(paired.deviceId);
    const otherSessionId = await insertSession(other.deviceId);
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'delete', `${DEVICES}/${paired.deviceId}`, owner);

    expect(res.status).toBe(204);
    expect(res.text).toBe('');
    expect((await deviceRow(paired.deviceId))?.revoked_at).toBeInstanceOf(Date);
    expect(await sessionRevokedAt(sessionId)).toBeInstanceOf(Date);
    expect(await refreshRevokedAt(sessionId)).toBeInstanceOf(Date);
    expect(await deviceRow(other.deviceId)).toMatchObject({ revoked_at: null });
    expect(await sessionRevokedAt(otherSessionId)).toBeNull();
    expect(await refreshRevokedAt(otherSessionId)).toBeNull();
  });

  it('writes one device.revoked event with exactly the contract data fields', async () => {
    const paired = await pairDevice('console_tablet', `${NAME_PREFIX}Evento`);
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'delete', `${DEVICES}/${paired.deviceId}`, owner);

    expect(res.status).toBe(204);
    const events = await revokedEvents(paired.deviceId);
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({
      type: 'device.revoked',
      producer: 'identity',
      venue_id: VENUE_ID,
    });
    expect(Object.keys(events[0]?.data ?? {}).sort()).toEqual([
      'device_id',
      'revoked_by',
      'venue_id',
    ]);
    expect(events[0]?.data).toEqual({
      device_id: paired.deviceId,
      venue_id: VENUE_ID,
      revoked_by: ownerStaffId,
    });
  });

  it('writes the device.revoked audit entry for the device', async () => {
    const paired = await pairDevice('staff_phone', `${NAME_PREFIX}Auditoria`);
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'delete', `${DEVICES}/${paired.deviceId}`, owner);

    expect(res.status).toBe(204);
    expect(await auditPayloads('device.revoked', paired.deviceId)).toHaveLength(1);
  });

  it('answers 404 device_not_found for an already revoked device, with no second event', async () => {
    const paired = await pairDevice('console_tablet', `${NAME_PREFIX}Dos veces`);
    const owner = await login(OWNER_EMAIL);
    const app = makeApp();
    const first = await send(app, 'delete', `${DEVICES}/${paired.deviceId}`, owner);
    expect(first.status).toBe(204);

    const again = await send(app, 'delete', `${DEVICES}/${paired.deviceId}`, owner);

    expect(again.status).toBe(404);
    expect(errorCode(again.body)).toBe('device_not_found');
    expect(await revokedEvents(paired.deviceId)).toHaveLength(1);
  });

  it('answers 404 device_not_found for an unknown device', async () => {
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'delete', `${DEVICES}/${randomUUID()}`, owner);

    expect(res.status).toBe(404);
    expect(errorCode(res.body)).toBe('device_not_found');
  });

  it('answers 404 device_not_found for a device of another venue and leaves it working', async () => {
    const elsewhere = await seedDevice({
      name: `${NAME_PREFIX}Otro local`,
      kind: 'console_tablet',
      venueId: OTHER_VENUE_ID,
      createdAt: new Date(),
      lastSeenAt: new Date(),
      revokedAt: null,
    });
    const owner = await login(OWNER_EMAIL);

    const res = await send(makeApp(), 'delete', `${DEVICES}/${elsewhere}`, owner);

    expect(res.status).toBe(404);
    expect(errorCode(res.body)).toBe('device_not_found');
    expect(await deviceRow(elsewhere)).toMatchObject({ revoked_at: null });
    expect(await revokedEvents(elsewhere)).toHaveLength(0);
  });

  it('answers 400 validation_error for an id that is not a uuid', async () => {
    const owner = await login(OWNER_EMAIL);
    const app = makeApp();

    for (const id of ['not-a-uuid', '%27%20OR%201%3D1--']) {
      const res = await send(app, 'delete', `${DEVICES}/${id}`, owner);
      expect(res.status).toBe(400);
      expect(errorCode(res.body)).toBe('validation_error');
    }
  });

  it('answers 403 forbidden to floor people and leaves the device working', async () => {
    const paired = await pairDevice('console_tablet', `${NAME_PREFIX}Piso`);
    const floor = await createPerson({ displayName: 'Devices Floor', roleId: ROLE_IDS.floor });

    const res = await send(
      makeApp(),
      'delete',
      `${DEVICES}/${paired.deviceId}`,
      await login(floor.email),
    );

    expect(res.status).toBe(403);
    expect(errorCode(res.body)).toBe('forbidden');
    expect(await deviceRow(paired.deviceId)).toMatchObject({ revoked_at: null });
  });

  it('answers 401 session_expired without a session and 403 csrf without the header', async () => {
    const paired = await pairDevice('console_tablet', `${NAME_PREFIX}Sin sesion`);
    const owner = await login(OWNER_EMAIL);
    const app = makeApp();
    const url = `${DEVICES}/${paired.deviceId}`;

    const anonymous = await send(app, 'delete', url, ANONYMOUS);
    const noCsrf = await send(app, 'delete', url, owner, undefined, false);

    expect(anonymous.status).toBe(401);
    expect(errorCode(anonymous.body)).toBe('session_expired');
    expect(noCsrf.status).toBe(403);
    expect(errorCode(noCsrf.body)).toBe('csrf');
    expect(await deviceRow(paired.deviceId)).toMatchObject({ revoked_at: null });
  });
});
