import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import argon2 from 'argon2';
import { decodeJwt } from 'jose';
import { randomBytes, randomUUID } from 'node:crypto';
import { Writable } from 'node:stream';
import type { RowDataPacket } from 'mysql2';
import { customerRegisteredData } from '@barpraza/contracts';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { ROLE_IDS } from '../../src/db/seed/reference-data.js';
import type { Mailer, MailMessage } from '../../src/mail/mailer.js';
import { runMigrations } from '../helpers/migrate.js';
import { seedLoginFixtures, clearLoginFixtures, VENUE_ID } from '../helpers/login-fixtures.js';
import { loginCsrf } from '../helpers/login-csrf.js';
import {
  startFakeOidc,
  type Authorization,
  type FakeOidc,
  type IdTokenClaims,
} from '../helpers/fake-oidc.js';

class CapturingMailer implements Mailer {
  readonly sent: MailMessage[] = [];

  async send(message: MailMessage): Promise<void> {
    await Promise.resolve();
    this.sent.push(message);
  }
}

type App = ReturnType<typeof createApp>;
type Surface = 'pwa' | 'panel';

interface SignInBody {
  code: string;
  code_verifier: string;
  nonce: string;
  surface: Surface;
}

interface Person {
  id: string;
  email: string;
}

interface StaffPerson extends Person {
  staffId: string;
}

interface Counts {
  users: number;
  links: number;
  sessions: number;
}

interface RejectedToken {
  name: string;
  claims: IdTokenClaims;
  foreignKey?: boolean;
}

interface UserRow extends RowDataPacket {
  id: string;
  email: string;
  kind: string;
  password_hash: string | null;
  display_name: string;
  locale: string;
  is_locked: number;
  email_verified_at: Date | null;
}

interface LinkRow extends RowDataPacket {
  user_id: string;
  email: string;
}

interface CountRow extends RowDataPacket {
  total: number | string;
}

interface SessionRow extends RowDataPacket {
  staff_id: string | null;
  auth_method: string;
}

interface PayloadRow extends RowDataPacket {
  payload: string;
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
const mailer = new CapturingMailer();
const PASSWORD = 'Str0ng!Pass#1';
const ORIGIN = 'http://127.0.0.1:5283';
const GOOGLE = '/api/v1/auth/google';
const STAFF_LOGIN = '/api/v1/staff/auth/login';
const NONCE = 'google-test-nonce-0123456789abcdef';
const GOOGLE_NAME = 'Ana Google';
const HOSTILE_NAME = "<img src=x onerror=alert(1)>'); DROP TABLE users;--";
const DISPLAY_NAME_MAX = 80;
const EMAIL_PREFIX = 'google-test-';
const OVER_LIMIT_EMAIL = `${'a'.repeat(250)}@example.com`;
const ACCESS_COOKIE = `${env.COOKIE_NAME_PREFIX}bp_c_at`;
const REFRESH_COOKIE = 'bp_c_rt';
const STAFF_ACCESS_COOKIE = `${env.COOKIE_NAME_PREFIX}bp_s_at`;
const STAFF_REFRESH_COOKIE = 'bp_s_rt';
const CSRF_COOKIE = `${env.COOKIE_NAME_PREFIX}bp_csrf`;
const LIMIT_PROBES = 40;
const GOOGLE_USERS = `SELECT id FROM users WHERE email LIKE '${EMAIL_PREFIX}%'`;

const REJECTED_ID_TOKENS: RejectedToken[] = [
  { name: 'a wrong audience', claims: { aud: 'another-client.apps.example' } },
  { name: 'a wrong issuer', claims: { iss: 'https://accounts.google.example' } },
  { name: 'a signature from another key', claims: {}, foreignKey: true },
  { name: 'an expired token', claims: { exp: Math.floor(Date.now() / 1000) - 60 } },
  { name: 'a nonce mismatch', claims: { nonce: 'a-nonce-of-another-request' } },
  { name: 'email_verified false', claims: { email_verified: false } },
  { name: 'email_verified missing', claims: { email_verified: undefined } },
  { name: 'a missing email', claims: { email: undefined } },
  { name: 'an email over 254 characters', claims: { email: OVER_LIMIT_EMAIL } },
];

let pool: DbPool;
let oidc: FakeOidc;

function makeApp(): App {
  const googleEnv = {
    ...env,
    CORS_ORIGINS: [ORIGIN],
    GOOGLE_ISSUER: oidc.issuer,
    GOOGLE_CLIENT_ID: oidc.clientId,
    GOOGLE_CLIENT_SECRET: oidc.clientSecret,
  };
  return createApp({ env: googleEnv, logger, pool, mailer });
}

function freshEmail(): string {
  return `${EMAIL_PREFIX}${randomUUID()}@example.com`;
}

function randomVerifier(): string {
  return randomBytes(48).toString('base64url');
}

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

function errorCode(body: unknown): string | undefined {
  return (body as { error?: { code?: string } }).error?.code;
}

function googleAccount(claims: IdTokenClaims = {}, foreignKey = false): Authorization {
  return oidc.authorize({
    claims: {
      sub: randomUUID(),
      email: freshEmail(),
      email_verified: true,
      name: GOOGLE_NAME,
      nonce: NONCE,
      ...claims,
    },
    foreignKey,
  });
}

function signInBody(auth: Authorization, surface: Surface, nonce = NONCE): SignInBody {
  return { code: auth.code, code_verifier: auth.codeVerifier, nonce, surface };
}

function unknownCodeBody(): SignInBody {
  return {
    code: 'never-issued-code',
    code_verifier: randomVerifier(),
    nonce: NONCE,
    surface: 'pwa',
  };
}

function postGoogle(body: object, app: App = makeApp()): request.Test {
  return request(app).post(GOOGLE).use(loginCsrf()).send(body);
}

async function untilLimited(send: () => request.Test): Promise<request.Response> {
  let res = await send();
  for (let attempt = 1; attempt < LIMIT_PROBES && res.status !== 429; attempt += 1) {
    res = await send();
  }
  return res;
}

async function passwordStaffLogin(email: string): Promise<request.Response> {
  return request(makeApp()).post(STAFF_LOGIN).use(loginCsrf()).send({ email, password: PASSWORD });
}

async function rowsOf<T extends RowDataPacket>(sql: string, params: unknown[] = []): Promise<T[]> {
  const [rows] = await pool.query<T[]>(sql, params);
  return rows;
}

async function countOf(sql: string, params: unknown[] = []): Promise<number> {
  const rows = await rowsOf<CountRow>(sql, params);
  return Number(rows[0]?.total);
}

async function countsNow(): Promise<Counts> {
  return {
    users: await countOf('SELECT COUNT(*) AS total FROM users'),
    links: await countOf('SELECT COUNT(*) AS total FROM oauth_identities'),
    sessions: await countOf('SELECT COUNT(*) AS total FROM sessions'),
  };
}

async function userByEmail(email: string): Promise<UserRow> {
  const rows = await rowsOf<UserRow>(
    `SELECT id, email, kind, password_hash, display_name, locale, is_locked, email_verified_at
       FROM users WHERE email = ?`,
    [email],
  );
  const row = rows[0];
  if (!row) throw new Error('user row not found');
  return row;
}

async function linksOf(subject: string): Promise<LinkRow[]> {
  return rowsOf<LinkRow>(
    `SELECT user_id, email FROM oauth_identities WHERE provider = 'google' AND subject = ?`,
    [subject],
  );
}

async function linksForUser(userId: string): Promise<LinkRow[]> {
  return rowsOf<LinkRow>(`SELECT user_id, email FROM oauth_identities WHERE user_id = ?`, [userId]);
}

async function registeredEvents(userId: string): Promise<unknown[]> {
  const rows = await rowsOf<PayloadRow>(
    `SELECT CAST(payload AS CHAR) AS payload FROM outbox
      WHERE type = 'customer.registered'
        AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.data.user_id')) = ?`,
    [userId],
  );
  return rows.map((row) => (JSON.parse(row.payload) as { data: unknown }).data);
}

async function loginAuditRows(staffId: string, sessionId: string): Promise<number> {
  return countOf(
    `SELECT COUNT(*) AS total FROM outbox
      WHERE type = 'audit.entry'
        AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.data.action')) = 'login.succeeded'
        AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.data.actor_id')) = ?
        AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.data.entity_id')) = ?`,
    [staffId, sessionId],
  );
}

async function sessionOf(sessionId: string): Promise<SessionRow | undefined> {
  const rows = await rowsOf<SessionRow>('SELECT staff_id, auth_method FROM sessions WHERE id = ?', [
    sessionId,
  ]);
  return rows[0];
}

async function seedCustomer(options: { email?: string; locked?: boolean } = {}): Promise<Person> {
  const person = { id: randomUUID(), email: options.email ?? freshEmail() };
  await pool.query(
    `INSERT INTO users (id, email, password_hash, display_name, kind, is_locked)
     VALUES (?, ?, ?, 'Cliente Google', 'customer', ?)`,
    [person.id, person.email, await argon2.hash(PASSWORD), options.locked === true ? 1 : 0],
  );
  return person;
}

async function seedStaff(
  options: { email?: string; active?: boolean; locked?: boolean } = {},
): Promise<StaffPerson> {
  const person = { id: randomUUID(), email: options.email ?? freshEmail(), staffId: randomUUID() };
  await pool.query(
    `INSERT INTO users (id, email, password_hash, display_name, kind, is_locked)
     VALUES (?, ?, ?, 'Encargado Google', 'staff', ?)`,
    [person.id, person.email, await argon2.hash(PASSWORD), options.locked === true ? 1 : 0],
  );
  await pool.query(
    `INSERT INTO staff_members (id, venue_id, user_id, role_id, display_name, is_active)
     VALUES (?, ?, ?, ?, 'Encargado Google', ?)`,
    [person.staffId, VENUE_ID, person.id, ROLE_IDS.owner, options.active === false ? 0 : 1],
  );
  return person;
}

async function linkIdentity(userId: string, subject: string, email: string): Promise<void> {
  await pool.query(
    `INSERT INTO oauth_identities (user_id, provider, subject, email, linked_at)
     VALUES (?, 'google', ?, ?, ?)`,
    [userId, subject, email, new Date()],
  );
}

async function removeFixtures(): Promise<void> {
  await pool.query(`DELETE FROM oauth_identities WHERE user_id IN (${GOOGLE_USERS})`);
  await pool.query(
    `DELETE FROM outbox
      WHERE JSON_UNQUOTE(JSON_EXTRACT(payload, '$.data.actor_id'))
            IN (SELECT id FROM staff_members WHERE user_id IN (${GOOGLE_USERS}))`,
  );
  await pool.query(`DELETE FROM outbox WHERE CAST(payload AS CHAR) LIKE '%${EMAIL_PREFIX}%'`);
  await pool.query(
    `DELETE FROM refresh_tokens WHERE session_id IN
      (SELECT id FROM sessions WHERE user_id IN (${GOOGLE_USERS}))`,
  );
  await pool.query(`DELETE FROM sessions WHERE user_id IN (${GOOGLE_USERS})`);
  await pool.query(`DELETE FROM staff_members WHERE user_id IN (${GOOGLE_USERS})`);
  await pool.query(`DELETE FROM users WHERE email LIKE '${EMAIL_PREFIX}%'`);
}

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
});

beforeEach(async () => {
  mailer.sent.length = 0;
  oidc = await startFakeOidc();
});

afterEach(async () => {
  await oidc.close();
});

afterAll(async () => {
  try {
    await removeFixtures();
    await clearLoginFixtures(pool);
  } finally {
    await pool.end();
  }
});

describe('POST /api/v1/auth/google, surface pwa (customer)', () => {
  it('creates a customer for an unknown verified email, links it and signs in with the customer cookies only', async () => {
    const email = freshEmail();
    const subject = randomUUID();
    const before = await countsNow();

    const res = await postGoogle(
      signInBody(googleAccount({ sub: subject, email, name: GOOGLE_NAME }), 'pwa'),
    );

    expect(res.status).toBe(200);
    const customer = await userByEmail(email);
    expect(res.body).toEqual({
      user: { id: customer.id, email, display_name: GOOGLE_NAME, locale: customer.locale },
    });
    expect(customer.kind).toBe('customer');
    expect(customer.email_verified_at).not.toBeNull();
    expect(customer.password_hash).toBeNull();
    const links = await linksOf(subject);
    expect(links).toHaveLength(1);
    expect(links[0]).toMatchObject({ user_id: customer.id, email });
    const lines = setCookies(res);
    expect(cookieValue(lines, ACCESS_COOKIE)).not.toBe('');
    expect(cookieValue(lines, REFRESH_COOKIE)).not.toBe('');
    expect(lines.some((line) => line.startsWith('bp_s_'))).toBe(false);
    expect(await countsNow()).toEqual({
      users: before.users + 1,
      links: before.links + 1,
      sessions: before.sessions + 1,
    });
  });

  it('queues one customer.registered event for a customer created by Google, like a normal registration', async () => {
    const email = freshEmail();

    const res = await postGoogle(signInBody(googleAccount({ email }), 'pwa'));

    expect(res.status).toBe(200);
    const customer = await userByEmail(email);
    const events = await registeredEvents(customer.id);
    expect(events).toHaveLength(1);
    expect(customerRegisteredData.safeParse(events[0]).success).toBe(true);
    expect(events[0]).toMatchObject({ user_id: customer.id, email });
  });

  it('links an existing customer with the same verified email and signs that customer in', async () => {
    const customer = await seedCustomer();
    const subject = randomUUID();
    const before = await countsNow();

    const res = await postGoogle(
      signInBody(googleAccount({ sub: subject, email: customer.email }), 'pwa'),
    );

    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ user: { id: customer.id, email: customer.email } });
    const links = await linksOf(subject);
    expect(links).toHaveLength(1);
    expect(links[0]).toMatchObject({ user_id: customer.id });
    expect(await countsNow()).toMatchObject({ users: before.users, links: before.links + 1 });
  });

  it('signs in the linked customer when Google now reports another email, and creates no account', async () => {
    const customer = await seedCustomer();
    const subject = randomUUID();
    await linkIdentity(customer.id, subject, customer.email);
    const before = await countsNow();

    const res = await postGoogle(
      signInBody(googleAccount({ sub: subject, email: freshEmail() }), 'pwa'),
    );

    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ user: { id: customer.id } });
    expect(await countsNow()).toMatchObject({ users: before.users, links: before.links });
  });

  it('keeps a subject linked to its first user when another user owns the verified email', async () => {
    const first = await seedCustomer();
    const owner = await seedCustomer();
    const subject = randomUUID();
    await linkIdentity(first.id, subject, first.email);

    const res = await postGoogle(
      signInBody(googleAccount({ sub: subject, email: owner.email }), 'pwa'),
    );

    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ user: { id: first.id } });
    const links = await linksOf(subject);
    expect(links).toHaveLength(1);
    expect(links[0]).toMatchObject({ user_id: first.id });
    expect(await linksForUser(owner.id)).toHaveLength(0);
  });

  it('does not link an existing customer when Google reports the email as unverified', async () => {
    const customer = await seedCustomer();
    const subject = randomUUID();
    const before = await countsNow();

    const res = await postGoogle(
      signInBody(
        googleAccount({ sub: subject, email: customer.email, email_verified: false }),
        'pwa',
      ),
    );

    expect(res.status).toBe(401);
    expect(errorCode(res.body)).toBe('oidc_invalid');
    expect(setCookies(res)).toEqual([]);
    expect(await linksOf(subject)).toHaveLength(0);
    expect(await countsNow()).toEqual(before);
  });

  it('stores a hostile Google name verbatim as display_name', async () => {
    const email = freshEmail();

    const res = await postGoogle(signInBody(googleAccount({ email, name: HOSTILE_NAME }), 'pwa'));

    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ user: { display_name: HOSTILE_NAME } });
    expect((await userByEmail(email)).display_name).toBe(HOSTILE_NAME);
  });

  it('truncates a Google name longer than 80 characters to 80 characters', async () => {
    const email = freshEmail();
    const name = HOSTILE_NAME.repeat(2);
    expect(name.length).toBeGreaterThan(DISPLAY_NAME_MAX);

    const res = await postGoogle(signInBody(googleAccount({ email, name }), 'pwa'));

    expect(res.status).toBe(200);
    expect((await userByEmail(email)).display_name).toBe(name.slice(0, DISPLAY_NAME_MAX));
  });

  it('answers 401 oidc_invalid for a locked customer and links nothing', async () => {
    const customer = await seedCustomer({ locked: true });
    const subject = randomUUID();

    const res = await postGoogle(
      signInBody(googleAccount({ sub: subject, email: customer.email }), 'pwa'),
    );

    expect(res.status).toBe(401);
    expect(errorCode(res.body)).toBe('oidc_invalid');
    expect(setCookies(res)).toEqual([]);
    expect(await linksOf(subject)).toHaveLength(0);
  });

  it('answers 401 oidc_invalid when the verified email belongs to a staff account, and creates nothing', async () => {
    const staff = await seedStaff();
    const subject = randomUUID();
    const before = await countsNow();

    const res = await postGoogle(
      signInBody(googleAccount({ sub: subject, email: staff.email }), 'pwa'),
    );

    expect(res.status).toBe(401);
    expect(errorCode(res.body)).toBe('oidc_invalid');
    expect(setCookies(res)).toEqual([]);
    expect(await linksOf(subject)).toHaveLength(0);
    expect(await countsNow()).toEqual(before);
  });
});

describe('POST /api/v1/auth/google, surface panel (staff)', () => {
  it('signs an active staff member in with the staff cookies and amr google, and links the staff user', async () => {
    const staff = await seedStaff();
    const subject = randomUUID();

    const res = await postGoogle(
      signInBody(googleAccount({ sub: subject, email: staff.email }), 'panel'),
    );

    expect(res.status).toBe(200);
    const lines = setCookies(res);
    const access = cookieValue(lines, STAFF_ACCESS_COOKIE);
    expect(access).not.toBe('');
    expect(cookieValue(lines, STAFF_REFRESH_COOKIE)).not.toBe('');
    expect(cookieValue(lines, CSRF_COOKIE)).not.toBe('');
    expect(lines.some((line) => line.startsWith('bp_c_'))).toBe(false);
    const claims = decodeJwt(access);
    expect(claims).toMatchObject({ sub: staff.id, stf: staff.staffId, amr: 'google' });
    const session = await sessionOf(String(claims.sid));
    expect(session).toMatchObject({ staff_id: staff.staffId, auth_method: 'google' });
    expect(await linksOf(subject)).toHaveLength(1);
  });

  it('answers the same response shape as the password sign-in of that staff member', async () => {
    const staff = await seedStaff();

    const google = await postGoogle(signInBody(googleAccount({ email: staff.email }), 'panel'));
    const password = await passwordStaffLogin(staff.email);

    expect(google.status).toBe(200);
    expect(password.status).toBe(200);
    expect(Object.keys(google.body as object).sort()).toEqual(
      Object.keys(password.body as object).sort(),
    );
    expect(google.body).toMatchObject({ staff_id: staff.staffId, role: 'owner' });
  });

  it('writes a login.succeeded audit entry for the staff member', async () => {
    const staff = await seedStaff();

    const res = await postGoogle(signInBody(googleAccount({ email: staff.email }), 'panel'));

    expect(res.status).toBe(200);
    const sessionId = String(decodeJwt(cookieValue(setCookies(res), STAFF_ACCESS_COOKIE)).sid);
    expect(await loginAuditRows(staff.staffId, sessionId)).toBe(1);
  });

  it('answers 403 no_panel_access with one body for an unknown person, an inactive staff member and a customer-only account, and creates nothing', async () => {
    const inactive = await seedStaff({ active: false });
    const customer = await seedCustomer();
    const before = await countsNow();
    const answers: request.Response[] = [];

    for (const email of [freshEmail(), inactive.email, customer.email]) {
      answers.push(await postGoogle(signInBody(googleAccount({ email }), 'panel')));
    }

    for (const answer of answers) {
      expect(answer.status).toBe(403);
      expect(errorCode(answer.body)).toBe('no_panel_access');
      expect(setCookies(answer)).toEqual([]);
    }
    const [reference] = answers;
    for (const answer of answers) {
      expect(answer.body).toEqual(reference?.body);
    }
    expect(await countsNow()).toEqual(before);
  });

  it('answers 401 oidc_invalid for a locked staff member', async () => {
    const staff = await seedStaff({ locked: true });
    const subject = randomUUID();

    const res = await postGoogle(
      signInBody(googleAccount({ sub: subject, email: staff.email }), 'panel'),
    );

    expect(res.status).toBe(401);
    expect(errorCode(res.body)).toBe('oidc_invalid');
    expect(setCookies(res)).toEqual([]);
    expect(await linksOf(subject)).toHaveLength(0);
  });

  it('signs in a linked staff member whose Google email has changed, and creates no account', async () => {
    const staff = await seedStaff();
    const subject = randomUUID();
    await linkIdentity(staff.id, subject, staff.email);
    const before = await countsNow();

    const res = await postGoogle(
      signInBody(googleAccount({ sub: subject, email: freshEmail() }), 'panel'),
    );

    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ staff_id: staff.staffId });
    expect(await countsNow()).toMatchObject({ users: before.users, links: before.links });
  });
});

describe('POST /api/v1/auth/google, rejected id tokens', () => {
  it.each(REJECTED_ID_TOKENS)(
    'answers 401 oidc_invalid for $name, creates nothing and sets no cookies',
    async ({ claims, foreignKey }) => {
      const before = await countsNow();

      const res = await postGoogle(signInBody(googleAccount(claims, foreignKey === true), 'pwa'));

      expect(res.status).toBe(401);
      expect(errorCode(res.body)).toBe('oidc_invalid');
      expect(setCookies(res)).toEqual([]);
      expect(await countsNow()).toEqual(before);
    },
  );

  it('answers the same 401 body for every rejected id token', async () => {
    const bodies: unknown[] = [];

    for (const rejected of REJECTED_ID_TOKENS) {
      const res = await postGoogle(
        signInBody(googleAccount(rejected.claims, rejected.foreignKey === true), 'pwa'),
      );
      bodies.push(res.body);
    }

    const [reference] = bodies;
    expect(errorCode(reference)).toBe('oidc_invalid');
    for (const body of bodies) {
      expect(body).toEqual(reference);
    }
  });

  it('answers 401 oidc_invalid when the code verifier does not match the challenge', async () => {
    const auth = googleAccount();
    const before = await countsNow();

    const res = await postGoogle({
      ...signInBody(auth, 'pwa'),
      code_verifier: randomVerifier(),
    });

    expect(res.status).toBe(401);
    expect(errorCode(res.body)).toBe('oidc_invalid');
    expect(setCookies(res)).toEqual([]);
    expect(await countsNow()).toEqual(before);
  });

  it('answers 401 oidc_invalid when the provider rejects the code exchange with 400', async () => {
    const before = await countsNow();

    const res = await postGoogle(unknownCodeBody());

    expect(res.status).toBe(401);
    expect(errorCode(res.body)).toBe('oidc_invalid');
    expect(setCookies(res)).toEqual([]);
    expect(await countsNow()).toEqual(before);
  });

  it('answers 502 oidc_unavailable when the provider is down, and creates nothing', async () => {
    const auth = googleAccount();
    await oidc.close();
    const before = await countsNow();

    const res = await postGoogle(signInBody(auth, 'pwa'));

    expect(res.status).toBe(502);
    expect(errorCode(res.body)).toBe('oidc_unavailable');
    expect(setCookies(res)).toEqual([]);
    expect(await countsNow()).toEqual(before);
  });
});

describe('POST /api/v1/auth/google, request boundary', () => {
  it('answers 400 validation_error for an empty body', async () => {
    const res = await request(makeApp()).post(GOOGLE).use(loginCsrf());

    expect(res.status).toBe(400);
    expect(errorCode(res.body)).toBe('validation_error');
  });

  it('answers 400 for an email in the body and never takes an email from the request', async () => {
    const customer = await seedCustomer();
    const subject = randomUUID();
    const before = await countsNow();

    const res = await postGoogle({
      ...signInBody(googleAccount({ sub: subject }), 'pwa'),
      email: customer.email,
    });

    expect(res.status).toBe(400);
    expect(errorCode(res.body)).toBe('validation_error');
    expect(await linksOf(subject)).toHaveLength(0);
    expect(await countsNow()).toEqual(before);
  });

  it('answers 400 for a surface other than pwa or panel', async () => {
    const res = await postGoogle({ ...signInBody(googleAccount(), 'pwa'), surface: 'admin' });

    expect(res.status).toBe(400);
    expect(errorCode(res.body)).toBe('validation_error');
  });

  it('answers 400 for a missing nonce', async () => {
    const { nonce: _nonce, ...body } = signInBody(googleAccount(), 'pwa');

    const res = await postGoogle(body);

    expect(res.status).toBe(400);
    expect(errorCode(res.body)).toBe('validation_error');
  });

  it.each([
    ['42 characters', 'v'.repeat(42)],
    ['129 characters', 'v'.repeat(129)],
    ['a character outside the PKCE set', `${'v'.repeat(42)}!`],
  ])('answers 400 for a code verifier of %s', async (_label, codeVerifier) => {
    const res = await postGoogle({
      ...signInBody(googleAccount(), 'pwa'),
      code_verifier: codeVerifier,
    });

    expect(res.status).toBe(400);
    expect(errorCode(res.body)).toBe('validation_error');
  });

  it('answers 400 for a non-string code', async () => {
    const res = await postGoogle({ ...signInBody(googleAccount(), 'pwa'), code: 12345 });

    expect(res.status).toBe(400);
    expect(errorCode(res.body)).toBe('validation_error');
  });

  it('answers 400 for huge strings in the code and the nonce', async () => {
    const auth = googleAccount();

    const hugeCode = await postGoogle({ ...signInBody(auth, 'pwa'), code: 'c'.repeat(5000) });
    const hugeNonce = await postGoogle({ ...signInBody(auth, 'pwa'), nonce: 'n'.repeat(5000) });

    expect(hugeCode.status).toBe(400);
    expect(errorCode(hugeCode.body)).toBe('validation_error');
    expect(hugeNonce.status).toBe(400);
    expect(errorCode(hugeNonce.body)).toBe('validation_error');
  });

  it('answers 403 without the CSRF header [SEC]', async () => {
    const res = await request(makeApp())
      .post(GOOGLE)
      .set('Origin', ORIGIN)
      .send(signInBody(googleAccount(), 'pwa'));

    expect(res.status).toBe(403);
  });

  it('answers 429 rate_limited within 40 failed sign-ins from one IP', async () => {
    const app = makeApp();

    const res = await untilLimited(() =>
      postGoogle(unknownCodeBody(), app).set('X-Forwarded-For', '198.51.100.70'),
    );

    expect(res.status).toBe(429);
    expect(errorCode(res.body)).toBe('rate_limited');
  });
});

describe('POST /api/v1/auth/google, concurrency', () => {
  it('lets two simultaneous first-time sign-ins of one new email create exactly one user and one link', async () => {
    const email = freshEmail();
    const subject = randomUUID();
    const first = googleAccount({ sub: subject, email });
    const second = googleAccount({ sub: subject, email });

    const results = await Promise.all([
      postGoogle(signInBody(first, 'pwa')),
      postGoogle(signInBody(second, 'pwa')),
    ]);

    expect(results.map((r) => r.status)).toEqual([200, 200]);
    expect(await countOf('SELECT COUNT(*) AS total FROM users WHERE email = ?', [email])).toBe(1);
    expect(await linksOf(subject)).toHaveLength(1);
  });
});
