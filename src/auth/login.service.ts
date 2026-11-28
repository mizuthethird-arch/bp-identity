import argon2 from 'argon2';
import { randomUUID } from 'node:crypto';
import type { DbPool } from '../db/pool.js';
import { withTransaction } from '../db/transaction.js';
import type { AuditLogger } from '../audit/audit-logger.js';
import {
  findActiveUserByEmail,
  markLastLogin,
  type UserRecord,
} from './repositories/user.repository.js';
import {
  findActiveStaffByUserId,
  markStaffAccess,
  type StaffRecord,
} from './repositories/staff.repository.js';
import type { SessionService } from './session.service.js';
import type { SessionAuthMethod } from './repositories/session.repository.js';

export type LoginError = { kind: 'invalid_credentials' } | { kind: 'no_staff_access' };

export interface LoginContext {
  ipHash: Buffer | null;
  userAgent: string | null;
}

export type LoginResult =
  | { ok: true; user: LoginUser; staff: LoginStaff; sessionId: string }
  | { ok: false; error: LoginError };

export interface LoginUser {
  id: string;
  email: string;
  displayName: string;
}

export interface LoginStaff {
  id: string;
  venueId: string;
  role: string;
}

export interface LoginDeps {
  pool: DbPool;
  sessions: SessionService;
  audit: AuditLogger;
  now?: () => Date;
}

// Unknown emails are verified against a real argon2 hash of a random secret so
// their response time matches a wrong password. Prevents user enumeration by timing.
const DUMMY_HASH_PROMISE = argon2.hash(randomUUID());

/** Verifies the password, or a dummy hash when there is no account, and never throws. */
export async function verifyPassword(hash: string | null, password: string): Promise<boolean> {
  try {
    return await argon2.verify(hash ?? (await DUMMY_HASH_PROMISE), password);
  } catch {
    return false;
  }
}

async function invalidCredentials(
  deps: LoginDeps,
  reason: 'invalid_credentials' | 'account_locked',
  userId?: string,
): Promise<LoginResult> {
  await deps.audit.record(
    userId === undefined
      ? { type: 'login.failed', reason }
      : { type: 'login.failed', reason, userId },
    deps.pool,
  );
  return { ok: false, error: { kind: 'invalid_credentials' } };
}

/**
 * Staff panel sign-in. Business rules only: SQL lives in repositories and the
 * session lifecycle lives in the session service.
 */
export async function loginStaff(
  deps: LoginDeps,
  email: string,
  password: string,
  context: LoginContext,
): Promise<LoginResult> {
  const { pool, audit } = deps;

  const user = await findActiveUserByEmail(pool, email.trim().toLowerCase());
  // Always verify, even for unknown emails (timing-safe).
  const passwordOk = await verifyPassword(user?.passwordHash ?? null, password);

  if (!user || !passwordOk) {
    return invalidCredentials(deps, 'invalid_credentials', user?.id);
  }
  if (user.isLocked) {
    return invalidCredentials(deps, 'account_locked', user.id);
  }

  const staff = await findActiveStaffByUserId(pool, user.id);
  if (!staff) {
    await audit.record(
      { type: 'login.forbidden', reason: 'no_staff_access', userId: user.id },
      pool,
    );
    return { ok: false, error: { kind: 'no_staff_access' } };
  }

  const sessionId = await openStaffSession(deps, user, staff, context, 'password');
  return {
    ok: true,
    sessionId,
    user: toLoginUser(user),
    staff: toLoginStaff(staff),
  };
}

/**
 * Opens a panel session for an active staff member. The session, the last-login marks and the
 * audit entry commit together, or not at all.
 */
export async function openStaffSession(
  deps: LoginDeps,
  user: UserRecord,
  staff: StaffRecord,
  context: LoginContext,
  authMethod: SessionAuthMethod,
): Promise<string> {
  const { pool, sessions, audit } = deps;
  const at = (deps.now ?? ((): Date => new Date()))();
  return withTransaction(pool, async (conn) => {
    const session = await sessions.create(
      {
        userId: user.id,
        staffId: staff.id,
        ipHash: context.ipHash,
        userAgent: context.userAgent,
        authMethod,
      },
      conn,
    );
    await markLastLogin(conn, user.id, at);
    await markStaffAccess(conn, staff.id, at, 'panel');
    await audit.record(
      {
        type: 'login.succeeded',
        userId: user.id,
        staffId: staff.id,
        sessionId: session.sessionId,
        venueId: staff.venueId,
      },
      conn,
    );
    return session.sessionId;
  });
}

export function toLoginUser(user: UserRecord): LoginUser {
  return { id: user.id, email: user.email, displayName: user.displayName };
}

export function toLoginStaff(staff: StaffRecord): LoginStaff {
  return { id: staff.id, venueId: staff.venueId, role: staff.roleKey };
}
