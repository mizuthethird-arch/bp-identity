import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import argon2 from 'argon2';
import { randomBytes, randomUUID } from 'node:crypto';
import { Writable } from 'node:stream';
import type { RowDataPacket } from 'mysql2';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { createAuditLogger } from '../../src/audit/audit-logger.js';
import { createSessionService } from '../../src/auth/session.service.js';
import { createPinService } from '../../src/auth/pin.service.js';
import { createDeviceTokenService } from '../../src/auth/device-token.service.js';
import { createCustomerRegistrationService } from '../../src/auth/customer-registration.service.js';
import type { CustomerRegistrationService } from '../../src/auth/customer-registration.service.js';
import {
  createGoogleSignInService,
  type GoogleSignInInput,
  type GoogleSignInResult,
  type GoogleSignInService,
} from '../../src/auth/google-sign-in.service.js';
import { insertOauthIdentity } from '../../src/auth/repositories/oauth-identity.repository.js';
import type { OidcIdentity, OidcProvider } from '../../src/ports/oidc.js';
import type { Mailer, MailMessage } from '../../src/mail/mailer.js';
import { ROLE_IDS } from '../../src/db/seed/reference-data.js';
import { runMigrations } from '../helpers/migrate.js';
import { seedLoginFixtures, clearLoginFixtures, VENUE_ID } from '../helpers/login-fixtures.js';

const env = parseEnv(process.env);
const logger = createLogger(
  'silent',
  new Writable({
    write: (_c, _e, cb) => {
      cb();
    },
  }),
);
const PREFIX = 'google-svc-';
const PASSWORD = 'Str0ng!Pass#1';
const PROVIDER = 'google';
const GOOGLE_USERS = `SELECT id FROM users WHERE email LIKE '${PREFIX}%'`;

class SilentMailer implements Mailer {
  async send(_message: MailMessage): Promise<void> {
    await Promise.resolve();
  }
}

interface LinkRow extends RowDataPacket {
  user_id: string;
}

interface OutboxRow extends RowDataPacket {
  total: number | string;
}

let pool: DbPool;
let registration: CustomerRegistrationService;
let identity: OidcIdentity;
let service: GoogleSignInService;

function freshEmail(local = `person-${randomUUID()}`): string {
  return `${PREFIX}${local}@example.com`;
}

function identityFor(
  email: string,
  subject = randomUUID(),
  name: string | null = 'Svc Person',
): OidcIdentity {
  return { subject, email, name };
}

function input(
  surface: GoogleSignInInput['surface'],
  deviceToken: string | null = null,
): GoogleSignInInput {
  return {
    code: 'code-1',
    codeVerifier: randomBytes(48).toString('base64url'),
    nonce: 'nonce-1',
    surface,
    locale: 'es',
    ipHash: null,
    userAgent: 'svc-test',
    existingDeviceToken: deviceToken,
  };
}

/** A registration whose sign-up answers the given outcome. Its password sign-up is never used here. */
function registrationAnswering(
  registerVerified: CustomerRegistrationService['registerVerified'],
): CustomerRegistrationService {
  return {
    register: () => Promise.reject(new Error('password sign-up is not used here')),
    registerVerified,
  };
}

function buildService(
  overrides: Partial<{ registration: CustomerRegistrationService }> = {},
): GoogleSignInService {
  const sessions = createSessionService({ pool, sessionTtlSeconds: env.STAFF_REFRESH_TTL_SECONDS });
  const audit = createAuditLogger(logger, VENUE_ID);
  const pins = createPinService({ pool });
  const provider: OidcProvider = { exchangeCode: () => Promise.resolve(identity) };
  return createGoogleSignInService({
    ownerFactor: { owed: () => Promise.resolve(null) },
    pool,
    provider,
    sessions,
    audit,
    devices: createDeviceTokenService({
      pool,
      pins,
      sessionCapMs: env.STAFF_REMEMBERED_REFRESH_TTL_SECONDS * 1000,
    }),
    registration: overrides.registration ?? registration,
  });
}

async function seedCustomer(
  email = freshEmail(),
  locked = false,
): Promise<{ id: string; email: string }> {
  const id = randomUUID();
  await pool.query(
    `INSERT INTO users (id, email, password_hash, display_name, kind, is_locked)
     VALUES (?, ?, ?, 'Svc Cliente', 'customer', ?)`,
    [id, email, await argon2.hash(PASSWORD), locked ? 1 : 0],
  );
  return { id, email };
}

async function seedStaff(
  email = freshEmail(),
): Promise<{ id: string; email: string; staffId: string }> {
  const user = { id: randomUUID(), email };
  await pool.query(
    `INSERT INTO users (id, email, password_hash, display_name, kind, is_locked)
     VALUES (?, ?, ?, 'Svc Staff', 'staff', 0)`,
    [user.id, email, await argon2.hash(PASSWORD)],
  );
  const staffId = randomUUID();
  await pool.query(
    `INSERT INTO staff_members (id, venue_id, user_id, role_id, display_name, is_active)
     VALUES (?, ?, ?, ?, 'Svc Staff', 1)`,
    [staffId, VENUE_ID, user.id, ROLE_IDS.owner],
  );
  return { ...user, staffId };
}

async function linkedUserIds(subject: string): Promise<string[]> {
  const [rows] = await pool.query<LinkRow[]>(
    'SELECT user_id FROM oauth_identities WHERE provider = ? AND subject = ?',
    [PROVIDER, subject],
  );
  return rows.map((row) => row.user_id);
}

async function displayNameOf(email: string): Promise<string> {
  const [rows] = await pool.query<(RowDataPacket & { display_name: string })[]>(
    'SELECT display_name FROM users WHERE email = ?',
    [email],
  );
  return rows[0]?.display_name ?? '';
}

async function staffSignedInEvents(staffId: string): Promise<number> {
  const [rows] = await pool.query<OutboxRow[]>(
    `SELECT COUNT(*) AS total FROM outbox
      WHERE type = 'staff.signed_in'
        AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.data.staff_id')) = ?
        AND JSON_UNQUOTE(JSON_EXTRACT(payload, '$.data.method')) = 'google'`,
    [staffId],
  );
  return Number(rows[0]?.total);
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
  registration = createCustomerRegistrationService({
    pool,
    mailer: new SilentMailer(),
    sessions: createSessionService({ pool, sessionTtlSeconds: env.STAFF_REFRESH_TTL_SECONDS }),
    venueId: VENUE_ID,
    customerUrl: env.CUSTOMER_URL,
  });
  identity = identityFor(freshEmail());
  service = buildService();
});

afterAll(async () => {
  try {
    await removeFixtures();
    await clearLoginFixtures(pool);
  } finally {
    await pool.end();
  }
});

describe('google sign-in service, account matching', () => {
  it('signs in a customer whose link is still valid even after the customer was locked', async () => {
    const customer = await seedCustomer();
    identity = identityFor(customer.email);
    await insertOauthIdentity(pool, {
      provider: PROVIDER,
      subject: identity.subject,
      userId: customer.id,
      email: customer.email,
      linkedAt: new Date(),
    });
    await pool.query('UPDATE users SET is_locked = 1 WHERE id = ?', [customer.id]);

    const result = await service.signIn(input('pwa'));

    expect(result.outcome).toBe('invalid');
  });

  it('answers no_panel_access for a linked customer on the panel and writes no session', async () => {
    const customer = await seedCustomer();
    identity = identityFor(customer.email);
    await insertOauthIdentity(pool, {
      provider: PROVIDER,
      subject: identity.subject,
      userId: customer.id,
      email: customer.email,
      linkedAt: new Date(),
    });

    expect(await service.signIn(input('panel'))).toEqual({ outcome: 'no_panel_access' });
  });

  it('signs in the customer who won a racing sign-up for the same verified email', async () => {
    const winner = await seedCustomer();
    identity = identityFor(winner.email);
    const racing = buildService({
      registration: registrationAnswering(() => Promise.resolve({ outcome: 'taken' })),
    });

    const result = await racing.signIn(input('pwa'));

    expect(result).toMatchObject({ outcome: 'customer', account: { id: winner.id } });
    expect(await linkedUserIds(identity.subject)).toEqual([winner.id]);
  });

  it('refuses a racing sign-up whose email now belongs to a staff account, and links nothing', async () => {
    const staff = await seedStaff();
    identity = identityFor(staff.email);
    const racing = buildService({
      registration: registrationAnswering(() => Promise.resolve({ outcome: 'taken' })),
    });

    expect(await racing.signIn(input('pwa'))).toEqual({ outcome: 'invalid' });
    expect(await linkedUserIds(identity.subject)).toEqual([]);
  });

  it('refuses when the email is held by a deleted account that no sign-in can reach', async () => {
    const deleted = await seedCustomer();
    await pool.query('UPDATE users SET deleted_at = NOW(3) WHERE id = ?', [deleted.id]);
    identity = identityFor(deleted.email);

    expect(await service.signIn(input('pwa'))).toEqual({ outcome: 'invalid' });
    expect(await linkedUserIds(identity.subject)).toEqual([]);
  });

  it('keeps the first user of a subject when a racing request linked it during the sign-up', async () => {
    const owner = await seedCustomer();
    const email = freshEmail();
    identity = identityFor(email);
    const racing = buildService({
      registration: registrationAnswering(async (value) => {
        await insertOauthIdentity(pool, {
          provider: PROVIDER,
          subject: identity.subject,
          userId: owner.id,
          email: owner.email,
          linkedAt: new Date(),
        });
        return registration.registerVerified(value);
      }),
    });

    const result = await racing.signIn(input('pwa'));

    expect(result).toMatchObject({ outcome: 'customer', account: { id: owner.id } });
    expect(await linkedUserIds(identity.subject)).toEqual([owner.id]);
  });
});

describe('google sign-in service, names and staff bookkeeping', () => {
  it('uses the local part of the email when the provider reports no name', async () => {
    const email = freshEmail('no-name');
    identity = identityFor(email, randomUUID(), null);

    await service.signIn(input('pwa'));

    expect(await displayNameOf(email)).toBe(`${PREFIX}no-name`);
  });

  it('uses the local part of the email when the provider reports only spaces as the name', async () => {
    const email = freshEmail('spaces');
    identity = identityFor(email, randomUUID(), '   ');

    await service.signIn(input('pwa'));

    expect(await displayNameOf(email)).toBe(`${PREFIX}spaces`);
  });

  it('falls back to the whole email when its local part is empty', async () => {
    const email = `@${PREFIX}edge.example.com`;
    identity = identityFor(email, randomUUID(), null);

    const result = await service.signIn(input('pwa'));

    expect(result.outcome).toBe('customer');
    expect(await displayNameOf(email)).toBe(email);
  });

  it('records a staff.signed_in event with method google for a panel sign-in', async () => {
    const staff = await seedStaff();
    identity = identityFor(staff.email);

    const result: GoogleSignInResult = await service.signIn(
      input('panel', 'not-a-remembered-device'),
    );

    expect(result).toMatchObject({ outcome: 'staff', staff: { id: staff.staffId } });
    expect(await staffSignedInEvents(staff.staffId)).toBe(1);
  });
});
