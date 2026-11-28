import type { AuditLogger } from '../audit/audit-logger.js';
import type { DbPool } from '../db/pool.js';
import { withTransaction } from '../db/transaction.js';
import { verifyPassword, type LoginContext } from './login.service.js';
import type { SessionService } from './session.service.js';
import type { SessionAuthMethod } from './repositories/session.repository.js';
import {
  findActiveUserByEmail,
  markLastLogin,
  type UserRecord,
} from './repositories/user.repository.js';

export interface CustomerLoginDeps {
  pool: DbPool;
  sessions: SessionService;
  audit: AuditLogger;
  now?: () => Date;
}

export type CustomerLoginResult = { ok: true; user: UserRecord; sessionId: string } | { ok: false };

/**
 * Customer sign-in by email and password. A staff account, a locked account and a wrong password
 * all answer the same failure, so the caller learns nothing about the account.
 */
export async function loginCustomer(
  deps: CustomerLoginDeps,
  email: string,
  password: string,
  context: LoginContext,
): Promise<CustomerLoginResult> {
  const { pool, audit } = deps;

  const user = await findActiveUserByEmail(pool, email);
  const passwordOk = await verifyPassword(user?.passwordHash ?? null, password);
  if (!user || !passwordOk || user.kind !== 'customer') {
    await audit.record(
      user === null
        ? { type: 'login.failed', reason: 'invalid_credentials' }
        : { type: 'login.failed', reason: 'invalid_credentials', userId: user.id },
      pool,
    );
    return { ok: false };
  }
  if (user.isLocked) {
    await audit.record({ type: 'login.failed', reason: 'account_locked', userId: user.id }, pool);
    return { ok: false };
  }

  const sessionId = await startCustomerSession(deps, user, context, 'password');
  return { ok: true, user, sessionId };
}

/** Opens a customer session and records the sign-in time, in one transaction. */
export async function startCustomerSession(
  deps: CustomerLoginDeps,
  user: UserRecord,
  context: LoginContext,
  authMethod: SessionAuthMethod,
): Promise<string> {
  const now = deps.now ?? ((): Date => new Date());
  const at = now();
  return withTransaction(deps.pool, async (conn) => {
    const created = await deps.sessions.create(
      {
        userId: user.id,
        staffId: null,
        surface: 'customer',
        authMethod,
        ipHash: context.ipHash,
        userAgent: context.userAgent,
      },
      conn,
    );
    await markLastLogin(conn, user.id, at);
    return created.sessionId;
  });
}
