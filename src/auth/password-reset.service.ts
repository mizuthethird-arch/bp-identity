import { unlinkRememberedDevicesOfUser } from './repositories/staff-admin.repository.js';
import argon2 from 'argon2';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import type { AuditLogger } from '../audit/audit-logger.js';
import { withTransaction, type Db } from '../db/transaction.js';
import type { DbPool } from '../db/pool.js';
import type { Mailer } from '../mail/mailer.js';
import { renderCustomerPasswordReset } from '../mail/templates/customer-password-reset.js';
import { renderStaffPasswordChanged } from '../mail/templates/staff-password-changed.js';
import { renderStaffPasswordReset } from '../mail/templates/staff-password-reset.js';
import type { MailLocale, RenderedMail } from '../mail/templates/layout.js';
import { checkPasswordPolicy, type PasswordProblem } from './password-policy.js';
import {
  recordAuthAttempt,
  countRequestsForSubject,
  countRequestsFromIp,
} from './repositories/auth-attempt.repository.js';
import {
  findPasswordReset,
  hasActiveStaffMembership,
  insertPasswordReset,
  invalidateOpenMagicLinks,
  invalidateOpenResets,
  markPasswordResetUsed,
  revokeUserRefreshTokens,
  revokeUserSessions,
  setPasswordHash,
} from './repositories/password-reset.repository.js';
import {
  findActiveUserByEmail,
  findUserById,
  type UserRecord,
} from './repositories/user.repository.js';

const MINUTE_MS = 60 * 1000;
const HOUR_MS = 60 * MINUTE_MS;
const TOKEN_SHAPE = /^[A-Za-z0-9_-]{43}$/;
const FORGOT_PER_EMAIL_PER_HOUR = 3;
const FORGOT_PER_IP_PER_WINDOW = 10;
const RESET_PER_IP_PER_WINDOW = 20;
const WINDOW_MS = 15 * MINUTE_MS;

/** Staff reset their panel password; customers reset their customer app password. */
export type ResetAudience = 'staff' | 'customer';

/** The panel serves the staff reset form, the public site the customer one. */
const RESET_PAGES: Record<ResetAudience, string> = {
  staff: '/auth/reset',
  customer: '/restablecer',
};

export interface PasswordResetServiceDeps {
  pool: DbPool;
  mailer: Mailer;
  /** Base URL of the app that shows the reset form, without a trailing slash. */
  appUrl: string;
  /** Defaults to staff: a staff account needs an active membership, a customer account kind customer. */
  audience?: ResetAudience;
  audit: AuditLogger;
  now?: () => Date;
  newId?: () => string;
  randomToken?: () => string;
  /** Blueprint default 30 minutes. */
  resetTtlMs?: number;
}

export interface ForgotInput {
  email: string;
  ipHash: Buffer | null;
  locale: MailLocale;
}

export type ForgotOutcome =
  'sent' | 'not_sent' | { readonly outcome: 'rate_limited'; readonly retryAfterSeconds: number };

export interface ResetInput {
  token: string;
  newPassword: string;
  ipHash: Buffer | null;
  locale: MailLocale;
}

export type ResetResult =
  | { ok: true }
  | { ok: false; reason: 'invalid_link' | 'link_expired' | 'no_panel_access' }
  | { ok: false; reason: 'rate_limited'; retryAfterSeconds: number }
  | { ok: false; reason: 'weak_password'; problems: PasswordProblem[] };

export interface PasswordResetService {
  forgot(input: ForgotInput): Promise<ForgotOutcome>;
  reset(input: ResetInput): Promise<ResetResult>;
}

function sha256(value: string): Buffer {
  return createHash('sha256').update(value, 'utf8').digest();
}

function normaliseEmail(email: string): string {
  return email.trim().toLowerCase();
}

/**
 * Staff password reset by a one-time link. Only the SHA-256 of the token is stored.
 * Expiry and "still open" are decided in SQL, using the app's clock as a parameter.
 */
export function createPasswordResetService(deps: PasswordResetServiceDeps): PasswordResetService {
  const { pool, mailer, audit } = deps;
  const appUrl = deps.appUrl.replace(/\/$/, '');
  const audience = deps.audience ?? 'staff';
  const now = deps.now ?? ((): Date => new Date());
  const newId = deps.newId ?? randomUUID;
  const randomToken = deps.randomToken ?? ((): string => randomBytes(32).toString('base64url'));
  const resetTtlMs = deps.resetTtlMs ?? 30 * MINUTE_MS;

  /** True when this account may use a reset link of this audience. */
  async function mayUseLink(db: Db, user: UserRecord): Promise<boolean> {
    if (audience === 'customer') return user.kind === 'customer';
    return hasActiveStaffMembership(db, user.id);
  }

  function renderResetMail(locale: MailLocale, link: string): RenderedMail {
    return audience === 'customer'
      ? renderCustomerPasswordReset(locale, link)
      : renderStaffPasswordReset(locale, link);
  }

  async function recordAttempt(
    kind: 'password_reset',
    subjectKey: string | null,
    ipHash: Buffer | null,
    outcome: string,
    at: Date,
  ): Promise<void> {
    await recordAuthAttempt(pool, { kind, subjectKey, ipHash, outcome, at });
  }

  async function forgot(input: ForgotInput): Promise<ForgotOutcome> {
    const at = now();
    const email = normaliseEmail(input.email);
    // Counted for every address, known or not, so the limits reveal nothing about accounts.
    const subjectKey = sha256(email).toString('hex');

    const perEmail = await countRequestsForSubject(
      pool,
      'password_reset',
      'requested',
      subjectKey,
      new Date(at.getTime() - HOUR_MS),
    );
    const perIp =
      input.ipHash === null
        ? 0
        : await countRequestsFromIp(
            pool,
            'password_reset',
            'requested',
            input.ipHash,
            new Date(at.getTime() - WINDOW_MS),
          );
    if (perEmail >= FORGOT_PER_EMAIL_PER_HOUR || perIp >= FORGOT_PER_IP_PER_WINDOW) {
      await recordAttempt('password_reset', subjectKey, input.ipHash, 'rate_limited', at);
      // Upper bounds: the email limit is one hour, the IP limit is a 15-minute sliding window.
      const retryAfterSeconds =
        perEmail >= FORGOT_PER_EMAIL_PER_HOUR ? HOUR_MS / 1000 : WINDOW_MS / 1000;
      return { outcome: 'rate_limited', retryAfterSeconds };
    }
    await recordAttempt('password_reset', subjectKey, input.ipHash, 'requested', at);

    const user = await findActiveUserByEmail(pool, email);
    if (!user) return 'not_sent';
    if (!(await mayUseLink(pool, user))) return 'not_sent';

    const token = randomToken();
    await withTransaction(pool, async (conn) => {
      await invalidateOpenResets(conn, user.id, at);
      await insertPasswordReset(conn, {
        id: newId(),
        userId: user.id,
        tokenHash: sha256(token),
        expiresAt: new Date(at.getTime() + resetTtlMs),
        at,
      });
    });

    const mail = renderResetMail(input.locale, `${appUrl}${RESET_PAGES[audience]}#token=${token}`);
    await mailer.send({
      to: user.email,
      subject: mail.subject,
      text: mail.text,
      html: mail.html,
      attachments: mail.attachments,
    });
    return 'sent';
  }

  async function reset(input: ResetInput): Promise<ResetResult> {
    const at = now();
    const ipAttempts =
      input.ipHash === null
        ? 0
        : await countRequestsFromIp(
            pool,
            'password_reset',
            'reset',
            input.ipHash,
            new Date(at.getTime() - WINDOW_MS),
          );
    await recordAttempt('password_reset', null, input.ipHash, 'reset', at);
    if (ipAttempts >= RESET_PER_IP_PER_WINDOW) {
      return { ok: false, reason: 'rate_limited', retryAfterSeconds: WINDOW_MS / 1000 };
    }
    if (!TOKEN_SHAPE.test(input.token)) return { ok: false, reason: 'invalid_link' };

    const tokenHash = sha256(input.token);
    const found = await findPasswordReset(pool, tokenHash, at);
    if (!found) return { ok: false, reason: 'invalid_link' };
    if (!found.isOpen) return { ok: false, reason: 'link_expired' };

    const user = await findUserById(pool, found.userId);
    if (!user) return { ok: false, reason: 'invalid_link' };
    const problems = checkPasswordPolicy(input.newPassword, user.email);
    if (problems.length > 0) return { ok: false, reason: 'weak_password', problems };

    const passwordHash = await argon2.hash(input.newPassword);
    const outcome = await withTransaction(pool, async (conn) => {
      const locked = await findPasswordReset(conn, tokenHash, at, true);
      if (!locked) return 'invalid_link';
      if (!locked.isOpen) return 'link_expired';
      if (!(await mayUseLink(conn, user))) return 'no_access';

      await setPasswordHash(conn, user.id, passwordHash, at);
      await markPasswordResetUsed(conn, locked.id, at);
      await revokeUserRefreshTokens(conn, user.id, at);
      await revokeUserSessions(conn, user.id, at);
      await unlinkRememberedDevicesOfUser(conn, user.id);
      await invalidateOpenResets(conn, user.id, at);
      await invalidateOpenMagicLinks(conn, user.id, at);
      await audit.record({ type: 'password.reset', userId: user.id }, conn);
      return 'ok';
    });

    if (outcome === 'invalid_link') return { ok: false, reason: 'invalid_link' };
    if (outcome === 'link_expired') return { ok: false, reason: 'link_expired' };
    if (outcome === 'no_access') return { ok: false, reason: 'no_panel_access' };

    if (audience === 'customer') return { ok: true };
    const notice = renderStaffPasswordChanged(input.locale);
    await mailer.send({
      to: user.email,
      subject: notice.subject,
      text: notice.text,
      html: notice.html,
      attachments: notice.attachments,
    });
    return { ok: true };
  }

  return { forgot, reset };
}
