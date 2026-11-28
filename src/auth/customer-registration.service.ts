import argon2 from 'argon2';
import { createOutbox } from '@barpraza/service-kit';
import { randomUUID } from 'node:crypto';
import type { DbPool } from '../db/pool.js';
import { withTransaction } from '../db/transaction.js';
import type { Mailer } from '../mail/mailer.js';
import { renderCustomerAccountExists } from '../mail/templates/customer-account-exists.js';
import type { MailLocale } from '../mail/templates/layout.js';
import { checkPasswordPolicy, type PasswordProblem } from './password-policy.js';
import type { SessionService } from './session.service.js';
import type { SessionAuthMethod } from './repositories/session.repository.js';
import { findActiveUserByEmail, insertCustomerUser } from './repositories/user.repository.js';

export interface CustomerConsents {
  terms: true;
  marketing?: boolean | undefined;
}

export interface CustomerAccount {
  id: string;
  email: string;
  displayName: string;
  locale: MailLocale;
}

export interface RegisterInput {
  /** Trimmed and lower-cased by the request schema. */
  email: string;
  password: string;
  displayName: string;
  consents: CustomerConsents;
  locale: MailLocale;
  ipHash: Buffer | null;
  userAgent: string | null;
}

/** An account for an email that a provider has verified. It has no password and no recorded consents. */
export interface VerifiedRegisterInput {
  email: string;
  displayName: string;
  locale: MailLocale;
  ipHash: Buffer | null;
  userAgent: string | null;
}

/**
 * `created` carries the new account and its session. `known` means the email already had an
 * account: nothing is created, the owner is mailed, and the account id is a placeholder.
 */
export type RegisterResult =
  | { outcome: 'created'; account: CustomerAccount; sessionId: string }
  | { outcome: 'known'; account: CustomerAccount }
  | { outcome: 'weak_password'; problems: PasswordProblem[] };

/** `taken` means a racing registration created the email first. Nothing was written. */
export type VerifiedRegisterResult =
  { outcome: 'created'; account: CustomerAccount; sessionId: string } | { outcome: 'taken' };

export interface CustomerRegistrationDeps {
  pool: DbPool;
  mailer: Mailer;
  sessions: SessionService;
  venueId: string;
  /** Base URL of the customer app, without a trailing slash. */
  customerUrl: string;
  now?: () => Date;
  newId?: () => string;
}

export interface CustomerRegistrationService {
  register(input: RegisterInput): Promise<RegisterResult>;
  registerVerified(input: VerifiedRegisterInput): Promise<VerifiedRegisterResult>;
}

/** What one new customer row needs: the account, its credentials and the consents to record. */
interface NewAccount {
  account: CustomerAccount;
  passwordHash: string | null;
  emailVerifiedAt: Date | null;
  /** How the session that opens the account was authenticated. */
  authMethod: SessionAuthMethod;
  consents: object;
  ipHash: Buffer | null;
  userAgent: string | null;
}

/**
 * Customer sign-up. A new email creates the account, its session and one customer.registered
 * event in one transaction. An email that is already registered gets the same answer shape and
 * an account-exists mail, so the response never reveals which emails have accounts.
 */
export function createCustomerRegistrationService(
  deps: CustomerRegistrationDeps,
): CustomerRegistrationService {
  const { pool, mailer, sessions, venueId } = deps;
  const customerUrl = deps.customerUrl.replace(/\/$/, '');
  const now = deps.now ?? ((): Date => new Date());
  const newId = deps.newId ?? randomUUID;

  async function sendAccountExists(account: CustomerAccount): Promise<RegisterResult> {
    const mail = renderCustomerAccountExists(account.locale, `${customerUrl}/auth/login`);
    await mailer.send({
      to: account.email,
      subject: mail.subject,
      text: mail.text,
      html: mail.html,
      attachments: mail.attachments,
    });
    return { outcome: 'known', account };
  }

  /** Answers the new session id, or null when the email was taken by a racing registration. */
  async function createAccount(seed: NewAccount): Promise<string | null> {
    const { account } = seed;
    return withTransaction(pool, async (conn) => {
      const inserted = await insertCustomerUser(conn, {
        id: account.id,
        email: account.email,
        passwordHash: seed.passwordHash,
        displayName: account.displayName,
        locale: account.locale,
        emailVerifiedAt: seed.emailVerifiedAt,
        at: now(),
      });
      if (!inserted) return null;

      const session = await sessions.create(
        {
          userId: account.id,
          staffId: null,
          surface: 'customer',
          authMethod: seed.authMethod,
          ipHash: seed.ipHash,
          userAgent: seed.userAgent,
        },
        conn,
      );
      await createOutbox({ producer: 'identity', venueId }).enqueue(conn, 'customer.registered', {
        user_id: account.id,
        venue_id: venueId,
        email: account.email,
        consents: JSON.stringify(seed.consents),
      });
      return session.sessionId;
    });
  }

  return {
    async register(input) {
      const problems = checkPasswordPolicy(input.password, input.email);
      if (problems.length > 0) return { outcome: 'weak_password', problems };

      const passwordHash = await argon2.hash(input.password);
      const account: CustomerAccount = {
        id: newId(),
        email: input.email,
        displayName: input.displayName,
        locale: input.locale,
      };
      if ((await findActiveUserByEmail(pool, input.email)) !== null) {
        return sendAccountExists(account);
      }

      const sessionId = await createAccount({
        account,
        passwordHash,
        emailVerifiedAt: null,
        authMethod: 'password',
        consents: input.consents,
        ipHash: input.ipHash,
        userAgent: input.userAgent,
      });
      if (sessionId === null) return sendAccountExists(account);
      return { outcome: 'created', account, sessionId };
    },

    async registerVerified(input) {
      const account: CustomerAccount = {
        id: newId(),
        email: input.email,
        displayName: input.displayName,
        locale: input.locale,
      };
      const sessionId = await createAccount({
        account,
        passwordHash: null,
        emailVerifiedAt: now(),
        authMethod: 'google',
        consents: {},
        ipHash: input.ipHash,
        userAgent: input.userAgent,
      });
      if (sessionId === null) return { outcome: 'taken' };
      return { outcome: 'created', account, sessionId };
    },
  };
}
