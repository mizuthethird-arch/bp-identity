import { createHash, randomBytes, randomUUID } from 'node:crypto';
import type { DbPool } from '../db/pool.js';
import { withTransaction } from '../db/transaction.js';
import type { Mailer } from '../mail/mailer.js';
import { renderCustomerEmailChange } from '../mail/templates/customer-email-change.js';
import type { MailLocale } from '../mail/templates/layout.js';
import {
  emailTakenByAnother,
  findOpenEmailChange,
  insertEmailChange,
  markEmailChangeUsed,
  readCustomerProfile,
  saveCustomerProfile,
  setCustomerEmail,
  type CustomerProfile,
} from './repositories/customer-profile.repository.js';

const HOUR_MS = 60 * 60 * 1000;
const TOKEN_SHAPE = /^[A-Za-z0-9_-]{43}$/;

export interface ProfileChanges {
  displayName?: string | undefined;
  phone?: string | null | undefined;
  email?: string | undefined;
}

export type ProfileOutcome =
  | { kind: 'saved'; profile: CustomerProfile }
  | { kind: 'pending'; pendingEmail: string }
  | { kind: 'email_taken' }
  | { kind: 'missing' };

export type ConfirmOutcome =
  | { kind: 'confirmed'; profile: CustomerProfile }
  | { kind: 'invalid_token' }
  | { kind: 'email_taken' };

export interface CustomerProfileService {
  /** Saves the name and the phone at once. A new email is only asked: a link goes to it and the change applies on confirm. */
  update(userId: string, changes: ProfileChanges): Promise<ProfileOutcome>;
  confirmEmail(token: string): Promise<ConfirmOutcome>;
}

export interface CustomerProfileDeps {
  pool: DbPool;
  mailer: Mailer;
  /** Base URL of the customer app, without a trailing slash. */
  appUrl: string;
  now?: () => Date;
}

const sha256 = (value: string): Buffer => createHash('sha256').update(value, 'utf8').digest();

/** The name, phone and email of a customer account. Only the SHA-256 of the confirmation token is stored. */
export function createCustomerProfileService(deps: CustomerProfileDeps): CustomerProfileService {
  const { pool, mailer } = deps;
  const appUrl = deps.appUrl.replace(/\/$/, '');
  const now = deps.now ?? ((): Date => new Date());

  return {
    async update(userId, changes) {
      const current = await readCustomerProfile(pool, userId);
      if (current === null) return { kind: 'missing' };
      const email = changes.email?.trim().toLowerCase();
      const changesEmail = email !== undefined && email !== current.email.toLowerCase();
      if (changesEmail && (await emailTakenByAnother(pool, email, userId)))
        return { kind: 'email_taken' };
      await saveCustomerProfile(pool, userId, {
        displayName: changes.displayName,
        phone: changes.phone,
      });
      if (!changesEmail) {
        return {
          kind: 'saved',
          profile: (await readCustomerProfile(pool, userId)) as CustomerProfile,
        };
      }
      const token = randomBytes(32).toString('base64url');
      await insertEmailChange(pool, {
        id: randomUUID(),
        userId,
        newEmail: email,
        tokenHash: sha256(token),
        expiresAt: new Date(now().getTime() + 24 * HOUR_MS),
      });
      const locale: MailLocale = current.locale === 'gl' ? 'gl' : 'es';
      await mailer.send({
        to: email,
        ...renderCustomerEmailChange(locale, `${appUrl}/cuenta/correo#token=${token}`),
      });
      return { kind: 'pending', pendingEmail: email };
    },

    confirmEmail(token) {
      if (!TOKEN_SHAPE.test(token)) return Promise.resolve({ kind: 'invalid_token' });
      return withTransaction(pool, async (tx): Promise<ConfirmOutcome> => {
        const at = now();
        const change = await findOpenEmailChange(tx, sha256(token), at);
        if (change === null) return { kind: 'invalid_token' };
        if (await emailTakenByAnother(tx, change.newEmail, change.userId))
          return { kind: 'email_taken' };
        if (!(await setCustomerEmail(tx, change.userId, change.newEmail)))
          return { kind: 'email_taken' };
        await markEmailChangeUsed(tx, change.id, at);
        return {
          kind: 'confirmed',
          profile: (await readCustomerProfile(tx, change.userId)) as CustomerProfile,
        };
      });
    },
  };
}
