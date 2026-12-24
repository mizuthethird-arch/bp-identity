import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { afterAll, afterEach, beforeAll, beforeEach, expect, vi } from 'vitest';
import type { RowDataPacket } from 'mysql2';
import type request from 'supertest';
import { createPinService } from '../../src/auth/pin.service.js';
import { insertMagicLink } from '../../src/auth/repositories/magic-link.repository.js';
import type { Env } from '../../src/config/env.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { ROLE_IDS } from '../../src/db/seed/reference-data.js';
import type { MailMessage } from '../../src/mail/mailer.js';
import { createAuthenticator, type Authenticator, type CreateOptions } from './authenticator.js';
import { clearLoginFixtures, seedLoginFixtures } from './login-fixtures.js';
import { runMigrations } from './migrate.js';
import {
  accessCookieOf,
  addPerson,
  clearFactors,
  cookieLineOf,
  cookieOf,
  createClient,
  env,
  makeApp,
  type TestClient,
  type TestPerson,
} from './security-client.js';
import { codeNow } from './totp-codes.js';

const START = new Date('2026-12-23T10:00:00Z');
const STEP_MS = 30_000;
const PEOPLE = `SELECT id FROM users WHERE email LIKE 'mfa-%'`;
const MEMBERS = `SELECT id FROM staff_members WHERE user_id IN (${PEOPLE})`;

export const FACTOR_COOKIE = 'bp_s_2fa';
export const SECOND_FACTOR = '/staff/auth/second-factor';
export const ORIGIN = new URL(env.PANEL_URL).origin;

export type Step = 'setup' | 'verify';

export interface OwnerSuite {
  pool: DbPool;
  /** An owner nobody exempted, with a password and no factor. */
  owner: TestPerson;
  /** A browser on an app with an empty exemption list. */
  client: TestClient;
  phone: Authenticator;
  mails: MailMessage[];
}

/** An app where every owner needs a second factor. */
export function strictClient(suite: OwnerSuite, extra: Partial<Env> = {}): TestClient {
  const mailer = {
    send: (mail: MailMessage) => {
      suite.mails.push(mail);
      return Promise.resolve();
    },
  };
  return createClient(makeApp(suite.pool, { OWNER_FACTOR_EXEMPT: [], ...extra }, mailer));
}

/** Registers the hooks of a suite with a fresh owner in every test and a fixed clock. */
export function ownerSuite(): OwnerSuite {
  const suite = {} as OwnerSuite;

  beforeAll(async () => {
    suite.pool = createPool(env);
    await runMigrations(suite.pool);
    await seedLoginFixtures(suite.pool);
  });

  beforeEach(async () => {
    vi.useFakeTimers({ toFake: ['Date'], now: START });
    suite.mails = [];
    await suite.pool.query(`DELETE FROM auth_attempts WHERE kind = 'magic_link'`);
    suite.owner = await addPerson(suite.pool, ROLE_IDS.owner);
    suite.client = strictClient(suite);
    suite.phone = createAuthenticator(ORIGIN);
  });

  afterEach(async () => {
    vi.useRealTimers();
    await clearFactors(suite.pool);
  });

  afterAll(async () => {
    for (const sql of [
      `DELETE FROM staff_pins WHERE staff_id IN (${MEMBERS})`,
      `DELETE FROM staff_invitations WHERE staff_id IN (${MEMBERS})`,
      `DELETE FROM oauth_identities WHERE user_id IN (${PEOPLE})`,
      `DELETE FROM password_resets WHERE user_id IN (${PEOPLE})`,
      `DELETE FROM magic_link_codes WHERE magic_link_id IN
        (SELECT id FROM magic_links WHERE user_id IN (${PEOPLE}))`,
      `DELETE FROM magic_links WHERE user_id IN (${PEOPLE})`,
      'UPDATE sessions SET device_id = NULL',
      'DELETE FROM devices',
    ]) {
      await suite.pool.query(sql);
    }
    await clearLoginFixtures(suite.pool);
    await suite.pool.end();
  });

  return suite;
}

/** Moves on, so the next code of the authenticator app is a new one. */
export function nextStep(): void {
  vi.setSystemTime(Date.now() + STEP_MS);
}

/** Opens a magic link made for this person. */
export async function openLink(
  suite: OwnerSuite,
  client = suite.client,
  person = suite.owner,
): Promise<request.Response> {
  const token = randomBytes(32).toString('base64url');
  const at = new Date();
  await insertMagicLink(suite.pool, {
    id: randomUUID(),
    userId: person.userId,
    tokenHash: createHash('sha256').update(token).digest(),
    rememberDevice: true,
    expiresAt: new Date(at.getTime() + STEP_MS),
    ipHash: null,
    at,
  });
  return client.send('post', '/staff/auth/magic-link/verify', { token });
}

/** Passes the first step with a link and keeps the cookie of the second step. */
export async function startSecondStep(
  suite: OwnerSuite,
  client = suite.client,
  person = suite.owner,
): Promise<string> {
  const res = await openLink(suite, client, person);
  expect(res.status).toBe(403);
  const cookie = cookieOf(res, FACTOR_COOKIE);
  client.useCookie(cookie);
  return cookie;
}

/** A full session of a person, opened while they were exempt, on an app with an empty exemption list. */
export async function fullSession(suite: OwnerSuite, person = suite.owner): Promise<TestClient> {
  const signedIn = await createClient(makeApp(suite.pool)).login(person.email);
  expect(signedIn.status).toBe(200);
  const client = strictClient(suite);
  client.useCookie(accessCookieOf(signedIn));
  return client;
}

export async function addTotp(client: TestClient): Promise<{ secret: string; codes: string[] }> {
  const { secret } = (await client.send('post', '/me/mfa/totp')).body as { secret: string };
  const res = await client.send('post', '/me/mfa/totp/confirm', { code: codeNow(secret) });
  expect(res.status).toBe(200);
  nextStep();
  return { secret, codes: codesOf(res) };
}

export async function addPasskey(
  client: TestClient,
  phone: Authenticator,
): Promise<{ id: string; codes: string[] }> {
  const options = (await client.send('post', '/me/passkeys/options')).body as CreateOptions;
  const res = await client.send('post', '/me/passkeys', {
    label: 'Mi móvil',
    response: phone.create(options),
  });
  expect(res.status).toBe(201);
  return { id: (res.body as { id: string }).id, codes: codesOf(res) };
}

export async function setPin(pool: DbPool, person: TestPerson, pin: string): Promise<void> {
  await createPinService({ pool }).setPin(person.staffId, pin);
}

export function codesOf(res: request.Response): string[] {
  return (res.body as { recovery_codes?: string[] }).recovery_codes ?? [];
}

export async function openSessions(pool: DbPool, person: TestPerson): Promise<number> {
  const [rows] = await pool.query<RowDataPacket[]>(
    'SELECT COUNT(*) AS total FROM sessions WHERE user_id = ? AND revoked_at IS NULL',
    [person.userId],
  );
  return Number(rows[0]?.['total']);
}

/** The first step went well, no session is open and the second step is asked for. */
export function expectSecondStep(res: request.Response, step: Step, methods: string[]): void {
  expect(res.status).toBe(403);
  expect(res.body).toMatchObject({ error: { code: 'second_factor_required', step, methods } });
  expect(cookieOf(res, FACTOR_COOKIE)).toMatch(/^bp_s_2fa=.+/);
  expectNoSession(res);
}

export function expectNoSession(res: request.Response): void {
  for (const name of ['bp_s_at', 'bp_s_rt', '__Secure-bp_dev']) {
    expect(cookieOf(res, name)).toMatch(/^$|=$/);
  }
}

/** The person is in: the login body, the session cookies, and no second step left. */
export function expectSignedIn(res: request.Response, person: TestPerson): void {
  expect(res.status).toBe(200);
  expect(res.body).toMatchObject({
    user: { id: person.userId, email: person.email },
    staff: { id: person.staffId, role: 'owner' },
    staff_id: person.staffId,
    role: 'owner',
    permissions: expect.arrayContaining(['staff.manage']) as string[],
    expires_at: expect.any(String) as string,
  });
  expect(cookieOf(res, 'bp_s_at')).toMatch(/=.+/);
  expect(cookieOf(res, 'bp_s_rt')).toMatch(/=.+/);
  expect(cookieLineOf(res, FACTOR_COOKIE)).toMatch(/^bp_s_2fa=;.*Max-Age=0/);
}
