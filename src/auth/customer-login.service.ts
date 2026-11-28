import type { AuditLogger } from '../audit/audit-logger.js';
import type { DbPool } from '../db/pool.js';
import { withTransaction } from '../db/transaction.js';
import { verifyPassword, type LoginContext } from './login.service.js';
import type { SessionService } from './session.service.js';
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
  const { pool, sessions, audit } = deps;
  const now = deps.now ?? ((): Date => new Date());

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

  const at = now();
  const sessionId = await withTransaction(pool, async (conn) => {
    const created = await sessions.create(
      {
        userId: user.id,
        staffId: null,
        surface: 'customer',
        ipHash: context.ipHash,
        userAgent: context.userAgent,
      },
      conn,
    );
    await markLastLogin(conn, user.id, at);
    return created.sessionId;
  });

  return { ok: true, user, sessionId };
}
