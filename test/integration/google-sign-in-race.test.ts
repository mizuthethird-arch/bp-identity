import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import argon2 from 'argon2';
import { randomBytes, randomUUID } from 'node:crypto';
import { Writable } from 'node:stream';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { createAuditLogger } from '../../src/audit/audit-logger.js';
import { createSessionService } from '../../src/auth/session.service.js';
import { createPinService } from '../../src/auth/pin.service.js';
import { createDeviceTokenService } from '../../src/auth/device-token.service.js';
import { createCustomerRegistrationService } from '../../src/auth/customer-registration.service.js';
import {
  createGoogleSignInService,
  type GoogleSignInInput,
  type GoogleSignInService,
} from '../../src/auth/google-sign-in.service.js';
import * as oauthRepository from '../../src/auth/repositories/oauth-identity.repository.js';
import { ROLE_IDS } from '../../src/db/seed/reference-data.js';
import type { OidcIdentity } from '../../src/ports/oidc.js';
import type { Mailer, MailMessage } from '../../src/mail/mailer.js';
import { runMigrations } from '../helpers/migrate.js';
import { seedLoginFixtures, clearLoginFixtures, VENUE_ID } from '../helpers/login-fixtures.js';

/** A racing request links the subject between the account lookup and the link insert, so the insert is wrapped once. */
vi.mock('../../src/auth/repositories/oauth-identity.repository.js', async (importOriginal) => {
  const actual = await importOriginal<typeof oauthRepository>();
  return { ...actual, insertOauthIdentity: vi.fn(actual.insertOauthIdentity) };
});

const env = parseEnv(process.env);
const logger = createLogger(
  'silent',
  new Writable({
    write: (_c, _e, cb) => {
      cb();
    },
  }),
);
const PREFIX = 'google-race-';
const PASSWORD = 'Str0ng!Pass#1';

class SilentMailer implements Mailer {
  async send(_message: MailMessage): Promise<void> {
    await Promise.resolve();
  }
}

let pool: DbPool;
let actual: typeof oauthRepository;

function freshEmail(): string {
  return `${PREFIX}${randomUUID()}@example.com`;
}

function input(surface: GoogleSignInInput['surface']): GoogleSignInInput {
  return {
    code: 'code-1',
    codeVerifier: randomBytes(48).toString('base64url'),
    nonce: 'nonce-1',
    surface,
    locale: 'es',
    ipHash: null,
    userAgent: 'race-test',
    existingDeviceToken: null,
  };
}

function serviceFor(identity: OidcIdentity): GoogleSignInService {
  const sessions = createSessionService({ pool, sessionTtlSeconds: env.STAFF_REFRESH_TTL_SECONDS });
  return createGoogleSignInService({
    ownerFactor: { owed: () => Promise.resolve(null) },
    pool,
    provider: { exchangeCode: () => Promise.resolve(identity) },
    sessions,
    audit: createAuditLogger(logger, VENUE_ID),
    devices: createDeviceTokenService({
      pool,
      pins: createPinService({ pool }),
      sessionCapMs: env.STAFF_REMEMBERED_REFRESH_TTL_SECONDS * 1000,
    }),
    registration: createCustomerRegistrationService({
      pool,
      mailer: new SilentMailer(),
      sessions,
      venueId: VENUE_ID,
      customerUrl: env.CUSTOMER_URL,
    }),
  });
}

async function seedUser(
  kind: 'customer' | 'staff',
  locked = false,
): Promise<{ id: string; email: string }> {
  const user = { id: randomUUID(), email: freshEmail() };
  await pool.query(
    `INSERT INTO users (id, email, password_hash, display_name, kind, is_locked)
     VALUES (?, ?, ?, 'Race', ?, ?)`,
    [user.id, user.email, await argon2.hash(PASSWORD), kind, locked ? 1 : 0],
  );
  return user;
}

async function seedActiveStaff(userId: string): Promise<void> {
  await pool.query(
    `INSERT INTO staff_members (id, venue_id, user_id, role_id, display_name, is_active)
     VALUES (?, ?, ?, ?, 'Race Staff', 1)`,
    [randomUUID(), VENUE_ID, userId, ROLE_IDS.owner],
  );
}

/** Makes the next link insert first link `subject` to `userId`, as a racing request would. */
function racingLinkTo(subject: string, userId: string): void {
  vi.mocked(oauthRepository.insertOauthIdentity).mockImplementationOnce(async (db, identity) => {
    await actual.insertOauthIdentity(db, {
      provider: 'google',
      subject,
      userId,
      email: identity.email,
      linkedAt: new Date(),
    });
    await actual.insertOauthIdentity(db, identity);
  });
}

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
  actual = await vi.importActual<typeof oauthRepository>(
    '../../src/auth/repositories/oauth-identity.repository.js',
  );
});

afterAll(async () => {
  try {
    await pool.query(
      `DELETE FROM oauth_identities WHERE user_id IN
         (SELECT id FROM users WHERE email LIKE '${PREFIX}%')`,
    );
    await pool.query(
      `DELETE FROM staff_members WHERE user_id IN (SELECT id FROM users WHERE email LIKE '${PREFIX}%')`,
    );
    await pool.query(
      `DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE email LIKE '${PREFIX}%')`,
    );
    await pool.query(`DELETE FROM outbox WHERE CAST(payload AS CHAR) LIKE '%${PREFIX}%'`);
    await pool.query(`DELETE FROM users WHERE email LIKE '${PREFIX}%'`);
    await clearLoginFixtures(pool);
  } finally {
    await pool.end();
  }
});

describe('google sign-in service, racing links', () => {
  it('answers no_panel_access when the subject was linked to a customer without staff during the sign-in', async () => {
    const subject = `subject-${randomUUID()}`;
    const staff = await seedUser('staff');
    await seedActiveStaff(staff.id);
    const customer = await seedUser('customer');
    racingLinkTo(subject, customer.id);

    const result = await serviceFor({ subject, email: staff.email, name: null }).signIn(
      input('panel'),
    );

    expect(result).toEqual({ outcome: 'no_panel_access' });
  });

  it('answers invalid when the subject was linked to a locked staff account during the sign-in', async () => {
    const subject = `subject-${randomUUID()}`;
    const active = await seedUser('staff');
    await seedActiveStaff(active.id);
    const locked = await seedUser('staff', true);
    await seedActiveStaff(locked.id);
    racingLinkTo(subject, locked.id);

    const result = await serviceFor({ subject, email: active.email, name: null }).signIn(
      input('panel'),
    );

    expect(result).toEqual({ outcome: 'invalid' });
  });

  it('answers invalid when a new sign-up finds its subject linked to a staff account', async () => {
    const subject = `subject-${randomUUID()}`;
    const staff = await seedUser('staff');
    await seedActiveStaff(staff.id);
    racingLinkTo(subject, staff.id);

    const result = await serviceFor({ subject, email: freshEmail(), name: 'New Person' }).signIn(
      input('pwa'),
    );

    expect(result).toEqual({ outcome: 'invalid' });
  });
});
