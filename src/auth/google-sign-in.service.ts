import { createOutbox } from '@barpraza/service-kit';
import type { AuditLogger } from '../audit/audit-logger.js';
import type { DbPool } from '../db/pool.js';
import { withTransaction } from '../db/transaction.js';
import type { MailLocale } from '../mail/mailer.js';
import type { OidcIdentity, OidcProvider } from '../ports/oidc.js';
import { startCustomerSession, type CustomerLoginDeps } from './customer-login.service.js';
import type { CustomerRegistrationService } from './customer-registration.service.js';
import type { DeviceTokenService } from './device-token.service.js';
import {
  openStaffSession,
  toLoginStaff,
  toLoginUser,
  type LoginContext,
  type LoginDeps,
  type LoginStaff,
  type LoginUser,
} from './login.service.js';
import type { OwedFactor, OwnerFactorService } from './owner-factor.js';
import type { SessionService } from './session.service.js';
import { findActiveStaffByUserId, type StaffRecord } from './repositories/staff.repository.js';
import {
  findLinkedUser,
  hasOtherSubjectLink,
  insertOauthIdentity,
} from './repositories/oauth-identity.repository.js';
import { revokeRefreshTokensByUser } from './repositories/refresh-token.repository.js';
import { revokeSessionsByUser } from './repositories/session.repository.js';
import {
  clearUnverifiedPassword,
  findActiveUserByEmail,
  type UserRecord,
} from './repositories/user.repository.js';

const PROVIDER = 'google';
const DISPLAY_NAME_MAX = 80;

export type GoogleSurface = 'pwa' | 'panel';

export interface GoogleSignInInput extends LoginContext {
  code: string;
  codeVerifier: string;
  nonce: string;
  surface: GoogleSurface;
  locale: MailLocale;
  /** The raw remembered-device token the request carried, or null. */
  existingDeviceToken: string | null;
}

export interface CustomerProfile {
  id: string;
  email: string;
  displayName: string;
  locale: string;
}

/** `invalid` covers every refused sign-in. `no_panel_access` is a verified person with no staff seat. */
export type GoogleSignInResult =
  | { outcome: 'customer'; sessionId: string; account: CustomerProfile }
  | { outcome: 'staff'; sessionId: string; user: LoginUser; staff: LoginStaff }
  | { outcome: 'second_factor_required'; owed: OwedFactor }
  | { outcome: 'invalid' }
  | { outcome: 'no_panel_access' };

export interface GoogleSignInDeps {
  pool: DbPool;
  provider: OidcProvider;
  sessions: SessionService;
  audit: AuditLogger;
  devices: DeviceTokenService;
  registration: CustomerRegistrationService;
  ownerFactor: Pick<OwnerFactorService, 'owed'>;
}

export interface GoogleSignInService {
  signIn(input: GoogleSignInInput): Promise<GoogleSignInResult>;
}

const INVALID: GoogleSignInResult = { outcome: 'invalid' };
const NO_PANEL_ACCESS: GoogleSignInResult = { outcome: 'no_panel_access' };

function normaliseEmail(email: string): string {
  return email.trim().toLowerCase();
}

function truncateName(text: string): string {
  return Array.from(text).slice(0, DISPLAY_NAME_MAX).join('');
}

/** The provider's name, else the local part of the email, cut to the length of the display name column. */
function displayNameOf(identity: OidcIdentity): string {
  const name = identity.name?.trim();
  const localPart = identity.email.split('@')[0];
  return truncateName(name || localPart || identity.email);
}

function isOpenCustomer(user: UserRecord): boolean {
  return user.kind === 'customer' && !user.isLocked;
}

function profileOf(user: CustomerProfile): CustomerProfile {
  return { id: user.id, email: user.email, displayName: user.displayName, locale: user.locale };
}

/** An account a verified identity reaches. `bySubject` is false when only the email matched. */
interface Match {
  user: UserRecord;
  bySubject: boolean;
}

/**
 * Google sign-in for the customer app (pwa) and the staff panel. A person is matched by the
 * subject Google reports first, then by the email Google verified. The email never links an
 * account to a provider subject unless the account may sign in on that surface, holds no other
 * Google subject, and, for a customer with an unverified email, its password is first removed.
 */
export function createGoogleSignInService(deps: GoogleSignInDeps): GoogleSignInService {
  const { pool } = deps;
  const loginDeps: LoginDeps = { pool, sessions: deps.sessions, audit: deps.audit };
  const customerDeps: CustomerLoginDeps = { pool, sessions: deps.sessions, audit: deps.audit };

  /** The account a verified identity belongs to: the one it is linked to, else the one with its email. */
  async function matchOf(identity: OidcIdentity): Promise<Match | null> {
    const linked = await findLinkedUser(pool, PROVIDER, identity.subject);
    if (linked !== null) return { user: linked, bySubject: true };
    const byEmail = await findActiveUserByEmail(pool, normaliseEmail(identity.email));
    return byEmail === null ? null : { user: byEmail, bySubject: false };
  }

  /** Links the identity to a user and answers the user that owns the link after the insert. */
  async function linkTo(identity: OidcIdentity, userId: string): Promise<UserRecord | null> {
    await insertOauthIdentity(pool, {
      provider: PROVIDER,
      subject: identity.subject,
      userId,
      email: normaliseEmail(identity.email),
      linkedAt: new Date(),
    });
    return findLinkedUser(pool, PROVIDER, identity.subject);
  }

  /**
   * Removes the password of an account whose email nobody verified, marks the email verified and
   * ends every session and refresh token it holds, in one transaction. A verified account is left alone.
   */
  async function neutraliseUnverified(userId: string): Promise<void> {
    const at = new Date();
    await withTransaction(pool, async (conn) => {
      const cleared = await clearUnverifiedPassword(conn, userId, at);
      if (!cleared) return;
      await revokeRefreshTokensByUser(conn, userId, at);
      await revokeSessionsByUser(conn, userId, at);
    });
  }

  async function customerSession(
    user: UserRecord | null,
    input: GoogleSignInInput,
  ): Promise<GoogleSignInResult> {
    if (user === null || !isOpenCustomer(user)) return INVALID;
    const sessionId = await startCustomerSession(customerDeps, user, input, 'google');
    return { outcome: 'customer', sessionId, account: profileOf(user) };
  }

  /**
   * Links a verified email to an open customer account the identity does not reach by subject.
   * The account must not hold another Google subject. An unverified password is neutralised first.
   */
  async function linkCustomerByEmail(
    identity: OidcIdentity,
    input: GoogleSignInInput,
    user: UserRecord,
  ): Promise<GoogleSignInResult> {
    if (!isOpenCustomer(user)) return INVALID;
    if (await hasOtherSubjectLink(pool, PROVIDER, user.id, identity.subject)) return INVALID;
    await neutraliseUnverified(user.id);
    return customerSession(await linkTo(identity, user.id), input);
  }

  /** A racing sign-up created this email first, so the account it made is the one to sign in. */
  async function signInAfterRace(
    identity: OidcIdentity,
    input: GoogleSignInInput,
  ): Promise<GoogleSignInResult> {
    const winner = await findActiveUserByEmail(pool, normaliseEmail(identity.email));
    if (winner === null) return INVALID;
    return linkCustomerByEmail(identity, input, winner);
  }

  async function registerCustomer(
    identity: OidcIdentity,
    input: GoogleSignInInput,
  ): Promise<GoogleSignInResult> {
    const created = await deps.registration.registerVerified({
      email: normaliseEmail(identity.email),
      displayName: displayNameOf(identity),
      locale: input.locale,
      ipHash: input.ipHash,
      userAgent: input.userAgent,
    });
    if (created.outcome === 'taken') return signInAfterRace(identity, input);

    const owner = await linkTo(identity, created.account.id);
    if (owner?.id === created.account.id) {
      return { outcome: 'customer', sessionId: created.sessionId, account: created.account };
    }
    return customerSession(owner, input);
  }

  async function signInCustomer(
    identity: OidcIdentity,
    input: GoogleSignInInput,
  ): Promise<GoogleSignInResult> {
    const match = await matchOf(identity);
    if (match === null) return registerCustomer(identity, input);
    if (match.bySubject) return customerSession(match.user, input);
    return linkCustomerByEmail(identity, input, match.user);
  }

  async function publishSignedIn(staff: StaffRecord): Promise<void> {
    await withTransaction(pool, (conn) =>
      createOutbox({ producer: 'identity', venueId: staff.venueId }).enqueue(
        conn,
        'staff.signed_in',
        { staff_id: staff.id, device_id: null, method: 'google', surface: 'panel' },
      ),
    );
  }

  async function staffSession(
    user: UserRecord | null,
    input: GoogleSignInInput,
  ): Promise<GoogleSignInResult> {
    if (user === null || user.isLocked) return INVALID;
    const staff = await findActiveStaffByUserId(pool, user.id);
    if (staff === null) return NO_PANEL_ACCESS;

    const owed = await deps.ownerFactor.owed(user.id, staff);
    if (owed !== null) return { outcome: 'second_factor_required', owed };

    const sessionId = await openStaffSession(loginDeps, user, staff, input, 'google');
    if (input.existingDeviceToken !== null) {
      await deps.devices.clearPinLock(input.existingDeviceToken, staff.id);
    }
    await publishSignedIn(staff);
    return {
      outcome: 'staff',
      sessionId,
      user: toLoginUser(user),
      staff: toLoginStaff(staff),
    };
  }

  async function signInStaff(
    identity: OidcIdentity,
    input: GoogleSignInInput,
  ): Promise<GoogleSignInResult> {
    const match = await matchOf(identity);
    if (match === null) return NO_PANEL_ACCESS;
    if (match.user.isLocked) return INVALID;
    if ((await findActiveStaffByUserId(pool, match.user.id)) === null) return NO_PANEL_ACCESS;
    if (
      !match.bySubject &&
      (await hasOtherSubjectLink(pool, PROVIDER, match.user.id, identity.subject))
    ) {
      return INVALID;
    }
    return staffSession(await linkTo(identity, match.user.id), input);
  }

  return {
    async signIn(input) {
      const identity = await deps.provider.exchangeCode({
        code: input.code,
        codeVerifier: input.codeVerifier,
        nonce: input.nonce,
      });
      if (identity === null) return INVALID;
      return input.surface === 'panel'
        ? signInStaff(identity, input)
        : signInCustomer(identity, input);
    },
  };
}
