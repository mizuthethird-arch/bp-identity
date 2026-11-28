import type { DbPool } from '../db/pool.js';
import {
  listLiveCustomerSessions,
  type CustomerSessionRecord,
} from './repositories/session.repository.js';
import { revokeRefreshTokensOfSession } from './repositories/refresh-token.repository.js';
import type { SessionService } from './session.service.js';

export interface CustomerAccountDeps {
  pool: DbPool;
  sessions: SessionService;
  now?: () => Date;
}

export interface CustomerAccountService {
  /** The customer's live sessions. `current` marks the one that made this call. */
  listSessions(userId: string, currentSessionId: string): Promise<CustomerSessionRecord[]>;
  /** Ends one live session of this customer and its refresh tokens. False when it is not theirs or not live. */
  endSession(userId: string, sessionId: string): Promise<boolean>;
}

export function createCustomerAccountService(deps: CustomerAccountDeps): CustomerAccountService {
  const { pool, sessions } = deps;
  const now = deps.now ?? ((): Date => new Date());

  return {
    async listSessions(userId) {
      return listLiveCustomerSessions(pool, userId, now());
    },

    async endSession(userId, sessionId) {
      const session = await sessions.findActive(sessionId);
      if (session === null || session.userId !== userId || session.surface !== 'customer') {
        return false;
      }
      await sessions.revoke(sessionId);
      await revokeRefreshTokensOfSession(pool, sessionId, now());
      return true;
    },
  };
}
