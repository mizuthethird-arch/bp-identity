import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import request from 'supertest';
import argon2 from 'argon2';
import { randomBytes, randomUUID } from 'node:crypto';
import { Writable } from 'node:stream';
import type { RowDataPacket } from 'mysql2';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { createAuditLogger } from '../../src/audit/audit-logger.js';
import { createSessionService, type SessionService } from '../../src/auth/session.service.js';
import { createRefreshTokenService } from '../../src/auth/refresh-token.service.js';
import { createPinService } from '../../src/auth/pin.service.js';
import { createDeviceTokenService } from '../../src/auth/device-token.service.js';
import type { CustomerRegistrationService } from '../../src/auth/customer-registration.service.js';
import {
  createGoogleSignInService,
  type GoogleSignInInput,
  type GoogleSignInService,
} from '../../src/auth/google-sign-in.service.js';
import { insertOauthIdentity } from '../../src/auth/repositories/oauth-identity.repository.js';
import type { OidcIdentity, OidcProvider } from '../../src/ports/oidc.js';
import type { Mailer, MailMessage } from '../../src/mail/mailer.js';
import { ROLE_IDS } from '../../src/db/seed/reference-data.js';
import { runMigrations } from '../helpers/migrate.js';
import { seedLoginFixtures, clearLoginFixtures, VENUE_ID } from '../helpers/login-fixtures.js';
import { loginCsrf } from '../helpers/login-csrf.js';
import { startFakeOidc, type FakeOidc } from '../helpers/fake-oidc.js';

class SilentMailer implements Mailer {
  async send(_message: MailMessage): Promise<void> {
    await Promise.resolve();
  }
}

type App = ReturnType<typeof createApp>;

interface Person {
  id: string;
  email: string;
}

interface CountRow extends RowDataPacket {
  total: number | string;
}

interface UserStateRow extends RowDataPacket {
  password_hash: string | null;
  email_verified_at: Date | null;
}

interface AuthMethodRow extends RowDataPacket {
  auth_method: string;
}

interface SubjectRow extends RowDataPacket {
  subject: string;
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
const PREFIX = 'google-hard-';
const PASSWORD = 'Str0ng!Pass#1';
const GOOGLE = '/api/v1/auth/google';
const ORIGIN = 'http://127.0.0.1:5283';
const NONCE = 'hardening-nonce-0123456789abcdef';
const PROVIDER = 'google';
const GOOGLE_USERS = `SELECT id FROM users WHERE email LIKE '${PREFIX}%'`;

let pool: DbPool;
let oidc: FakeOidc;
let sessions: SessionService;

function freshEmail(local: string = randomUUID()): string {
  return `${PREFIX}${local}@example.com`;
}

function makeApp(): App {
  return createApp({
    env: {
      ...env,
      CORS_ORIGINS: [ORIGIN],
      GOOGLE_ISSUER: oidc.issuer,
      GOOGLE_CLIENT_ID: oidc.clientId,
      GOOGLE_CLIENT_SECRET: oidc.clientSecret,
    },
    logger,
    pool,
    mailer: new SilentMailer(),
  });
}

/** Signs in through Google over HTTP. The provider vouches for `email` with the given subject. */
function postGoogle(
  email: string,
  subject: string,
  surface: 'pwa' | 'panel' = 'pwa',
): request.Test {
  const auth = oidc.authorize({
    claims: { sub: subject, email, email_verified: true, name: 'Hardening', nonce: NONCE },
  });
  return request(makeApp())
    .post(GOOGLE)
    .use(loginCsrf())
    .send({ code: auth.code, code_verifier: auth.codeVerifier, nonce: NONCE, surface });
}

function errorCode(body: unknown): string | undefined {
  return (body as { error?: { code?: string } }).error?.code;
}

async function seedCustomer(verified: boolean): Promise<Person> {
  const person = { id: randomUUID(), email: freshEmail() };
  await pool.query(
    `INSERT INTO users (id, email, password_hash, display_name, kind, email_verified_at)
     VALUES (?, ?, ?, 'Hardening Cliente', 'customer', ?)`,
    [person.id, person.email, await argon2.hash(PASSWORD), verified ? new Date() : null],
  );
  return person;
}

async function seedStaff(verified: boolean): Promise<Person & { staffId: string }> {
  const person = { id: randomUUID(), email: freshEmail() };
  await pool.query(
    `INSERT INTO users (id, email, password_hash, display_name, kind, email_verified_at)
     VALUES (?, ?, ?, 'Hardening Staff', 'staff', ?)`,
    [person.id, person.email, await argon2.hash(PASSWORD), verified ? new Date() : null],
  );
  const staffId = randomUUID();
  await pool.query(
    `INSERT INTO staff_members (id, venue_id, user_id, role_id, display_name, is_active)
     VALUES (?, ?, ?, ?, 'Hardening Staff', 1)`,
    [staffId, VENUE_ID, person.id, ROLE_IDS.owner],
  );
  return { ...person, staffId };
}

/** A live session with one live refresh token, opened the way a password sign-in opens it. */
async function openSessionFor(userId: string): Promise<string> {
  const created = await sessions.create({
    userId,
    staffId: null,
    surface: 'customer',
    ipHash: null,
    userAgent: 'hardening-test',
    authMethod: 'password',
  });
  const refresh = createRefreshTokenService({ pool });
  await refresh.issue({ sessionId: created.sessionId, ttlSeconds: 3600 });
  return created.sessionId;
}

async function liveRefreshTokensOfSession(sessionId: string): Promise<number> {
  return countOf(
    'SELECT COUNT(*) AS total FROM refresh_tokens WHERE session_id = ? AND revoked_at IS NULL',
    [sessionId],
  );
}

async function isRevoked(sessionId: string): Promise<boolean> {
  const [rows] = await pool.query<RowDataPacket[]>('SELECT revoked_at FROM sessions WHERE id = ?', [
    sessionId,
  ]);
  return (rows[0]?.['revoked_at'] ?? null) !== null;
}

async function countOf(sql: string, params: string[]): Promise<number> {
  const [rows] = await pool.query<CountRow[]>(sql, params);
  return Number(rows[0]?.total);
}

async function liveSessionsOf(userId: string): Promise<number> {
  return countOf(
    'SELECT COUNT(*) AS total FROM sessions WHERE user_id = ? AND revoked_at IS NULL',
    [userId],
  );
}

async function stateOf(userId: string): Promise<UserStateRow> {
  const [rows] = await pool.query<UserStateRow[]>(
    'SELECT password_hash, email_verified_at FROM users WHERE id = ?',
    [userId],
  );
  const row = rows[0];
  if (row === undefined) throw new Error('user row is missing');
  return row;
}

async function googleSubjectsOf(userId: string): Promise<string[]> {
  const [rows] = await pool.query<SubjectRow[]>(
    'SELECT subject FROM oauth_identities WHERE user_id = ? AND provider = ?',
    [userId, PROVIDER],
  );
  return rows.map((row) => row.subject);
}

async function authMethodsOf(userId: string): Promise<string[]> {
  const [rows] = await pool.query<AuthMethodRow[]>(
    'SELECT auth_method FROM sessions WHERE user_id = ?',
    [userId],
  );
  return rows.map((row) => row.auth_method);
}

async function removeFixtures(): Promise<void> {
  await pool.query(`DELETE FROM oauth_identities WHERE user_id IN (${GOOGLE_USERS})`);
  await pool.query(
    `DELETE FROM outbox WHERE CAST(payload AS CHAR) LIKE '%${PREFIX}%'
        OR JSON_UNQUOTE(JSON_EXTRACT(payload, '$.data.staff_id'))
           IN (SELECT id FROM staff_members WHERE user_id IN (${GOOGLE_USERS}))`,
  );
  await pool.query(
    `DELETE FROM refresh_tokens WHERE session_id IN
      (SELECT id FROM sessions WHERE user_id IN (${GOOGLE_USERS}))`,
  );
  await pool.query(`DELETE FROM sessions WHERE user_id IN (${GOOGLE_USERS})`);
  await pool.query(`DELETE FROM staff_members WHERE user_id IN (${GOOGLE_USERS})`);
  await pool.query(`DELETE FROM users WHERE email LIKE '${PREFIX}%'`);
}

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
  sessions = createSessionService({ pool, sessionTtlSeconds: env.STAFF_REFRESH_TTL_SECONDS });
  oidc = await startFakeOidc();
});

afterAll(async () => {
  try {
    await removeFixtures();
    await clearLoginFixtures(pool);
    await oidc.close();
  } finally {
    await pool.end();
  }
});

describe('google sign-in hardening, email link to an unverified account', () => {
  it('neutralises an unverified password account: clears the password, verifies the email and ends its sessions', async () => {
    const victim = await seedCustomer(false);
    const oldSession = await openSessionFor(victim.id);
    const subject = randomUUID();

    const response = await postGoogle(victim.email, subject);

    expect(response.status).toBe(200);
    expect(await stateOf(victim.id)).toMatchObject({ password_hash: null });
    expect((await stateOf(victim.id)).email_verified_at).not.toBeNull();
    expect(await isRevoked(oldSession)).toBe(true);
    expect(await liveRefreshTokensOfSession(oldSession)).toBe(0);
    expect(await googleSubjectsOf(victim.id)).toEqual([subject]);
    expect(await liveSessionsOf(victim.id)).toBe(1);
  });

  it('links a verified password account by email and keeps its password and its sessions', async () => {
    const owner = await seedCustomer(true);
    const before = await stateOf(owner.id);
    const oldSession = await openSessionFor(owner.id);
    const subject = randomUUID();

    const response = await postGoogle(owner.email, subject);

    expect(response.status).toBe(200);
    expect(await stateOf(owner.id)).toEqual(before);
    expect(await googleSubjectsOf(owner.id)).toEqual([subject]);
    expect(await isRevoked(oldSession)).toBe(false);
    expect(await liveRefreshTokensOfSession(oldSession)).toBe(1);
    expect(await liveSessionsOf(owner.id)).toBe(2);
  });

  it('leaves the password of an unverified active staff account alone on the panel', async () => {
    const staff = await seedStaff(false);
    const before = await stateOf(staff.id);
    await openSessionFor(staff.id);

    const response = await postGoogle(staff.email, randomUUID(), 'panel');

    expect(response.status).toBe(200);
    expect(await stateOf(staff.id)).toEqual(before);
    expect(await liveSessionsOf(staff.id)).toBe(2);
  });

  it('neutralises an unverified account that a racing sign-up created for the same email', async () => {
    const racer = await seedCustomer(false);
    const identity: OidcIdentity = { subject: randomUUID(), email: racer.email, name: null };
    const provider: OidcProvider = { exchangeCode: () => Promise.resolve(identity) };
    const registration: CustomerRegistrationService = {
      register: () => Promise.reject(new Error('password sign-up is not used here')),
      registerVerified: () => Promise.resolve({ outcome: 'taken' }),
    };
    const service: GoogleSignInService = createGoogleSignInService({
      ownerFactor: { owed: () => Promise.resolve(null) },
      pool,
      provider,
      sessions,
      audit: createAuditLogger(logger, VENUE_ID),
      devices: createDeviceTokenService({
        pool,
        pins: createPinService({ pool }),
        sessionCapMs: env.STAFF_REMEMBERED_REFRESH_TTL_SECONDS * 1000,
      }),
      registration,
    });
    const input: GoogleSignInInput = {
      code: 'code-1',
      codeVerifier: randomBytes(48).toString('base64url'),
      nonce: NONCE,
      surface: 'pwa',
      locale: 'es',
      ipHash: null,
      userAgent: 'hardening-test',
      existingDeviceToken: null,
    };

    const result = await service.signIn(input);

    expect(result).toMatchObject({ outcome: 'customer', account: { id: racer.id } });
    expect(await stateOf(racer.id)).toMatchObject({ password_hash: null });
    expect((await stateOf(racer.id)).email_verified_at).not.toBeNull();
  });
});

describe('google sign-in hardening, one Google subject per account on an email link', () => {
  it('refuses an unverified account that already has another Google subject, before it touches the password', async () => {
    const victim = await seedCustomer(false);
    const original = randomUUID();
    await insertOauthIdentity(pool, {
      provider: PROVIDER,
      subject: original,
      userId: victim.id,
      email: victim.email,
      linkedAt: new Date(),
    });
    const before = await stateOf(victim.id);
    await openSessionFor(victim.id);

    const response = await postGoogle(victim.email, randomUUID());

    expect(response.status).toBe(401);
    expect(errorCode(response.body)).toBe('oidc_invalid');
    expect(await stateOf(victim.id)).toEqual(before);
    expect(await googleSubjectsOf(victim.id)).toEqual([original]);
    expect(await liveSessionsOf(victim.id)).toBe(1);
  });

  it('refuses a verified customer that already has another Google subject, and links nothing', async () => {
    const owner = await seedCustomer(true);
    const original = randomUUID();
    await insertOauthIdentity(pool, {
      provider: PROVIDER,
      subject: original,
      userId: owner.id,
      email: owner.email,
      linkedAt: new Date(),
    });
    const newcomer = randomUUID();

    const response = await postGoogle(owner.email, newcomer);

    expect(response.status).toBe(401);
    expect(errorCode(response.body)).toBe('oidc_invalid');
    expect(await googleSubjectsOf(owner.id)).toEqual([original]);
  });

  it('refuses an active staff account that already has another Google subject on the panel', async () => {
    const staff = await seedStaff(true);
    const original = randomUUID();
    await insertOauthIdentity(pool, {
      provider: PROVIDER,
      subject: original,
      userId: staff.id,
      email: staff.email,
      linkedAt: new Date(),
    });
    const newcomer = randomUUID();

    const response = await postGoogle(staff.email, newcomer, 'panel');

    expect(response.status).toBe(401);
    expect(errorCode(response.body)).toBe('oidc_invalid');
    expect(await googleSubjectsOf(staff.id)).toEqual([original]);
  });

  it('still signs in by the subject it is linked to when the account holds another subject too', async () => {
    const owner = await seedCustomer(true);
    const linked = randomUUID();
    await insertOauthIdentity(pool, {
      provider: PROVIDER,
      subject: linked,
      userId: owner.id,
      email: owner.email,
      linkedAt: new Date(),
    });
    await insertOauthIdentity(pool, {
      provider: PROVIDER,
      subject: randomUUID(),
      userId: owner.id,
      email: owner.email,
      linkedAt: new Date(),
    });

    const response = await postGoogle(owner.email, linked);

    expect(response.status).toBe(200);
    expect(await googleSubjectsOf(owner.id)).toHaveLength(2);
  });
});

describe('google sign-in hardening, session of a Google-created customer', () => {
  it('records the session of a customer created through Google with auth_method google', async () => {
    const email = freshEmail('new-google-customer');

    const response = await postGoogle(email, randomUUID());

    expect(response.status).toBe(200);
    const [rows] = await pool.query<RowDataPacket[]>('SELECT id FROM users WHERE email = ?', [
      email,
    ]);
    const userId = String(rows[0]?.['id']);
    expect(await authMethodsOf(userId)).toEqual(['google']);
  });
});
