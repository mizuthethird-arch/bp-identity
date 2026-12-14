import { z } from 'zod';
import type { DbPool } from '../db/pool.js';
import { withTransaction } from '../db/transaction.js';
import { revokeRefreshTokensByUser } from './repositories/refresh-token.repository.js';
import { revokeSessionsByUser } from './repositories/session.repository.js';
import { anonymiseCustomer, sessionStartedAt } from './repositories/customer-erasure.repository.js';

const RECENT_MS = 10 * 60 * 1000;

const requestBody = z.object({
  id: z.string().min(1),
  status: z.enum(['pending', 'waiting', 'processing']),
  due_at: z.string().min(1),
});

export interface ErasureAccepted {
  request_id: string;
  due_at: string;
  status: 'pending' | 'waiting' | 'processing';
}

export type ErasureOutcome =
  | { kind: 'accepted'; request: ErasureAccepted }
  | { kind: 'recent_signin_required' }
  | { kind: 'unavailable' };

export interface CustomerErasureService {
  /** Asks customers to open the erasure, then ends every session and removes the personal data of the account. */
  erase(userId: string, sessionId: string): Promise<ErasureOutcome>;
}

export interface CustomerErasureDeps {
  pool: DbPool;
  customersUrl: string;
  /** A service token with the customers.erase scope, or null when identity has no client for it. */
  mintToken: () => Promise<string | null>;
  now?: () => Date;
}

/** DELETE /me: the account goes only after customers has taken the request, so a failure changes nothing. */
export function createCustomerErasureService(deps: CustomerErasureDeps): CustomerErasureService {
  const { pool } = deps;
  const now = deps.now ?? ((): Date => new Date());

  async function openRequest(userId: string): Promise<ErasureAccepted | null> {
    const token = await deps.mintToken();
    if (token === null) return null;
    try {
      const response = await fetch(
        `${deps.customersUrl.replace(/\/$/, '')}/internal/erasure-requests`,
        {
          method: 'POST',
          headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
          body: JSON.stringify({ user_id: userId }),
        },
      );
      if (!response.ok) return null;
      const parsed = requestBody.safeParse(await response.json());
      return parsed.success
        ? { request_id: parsed.data.id, due_at: parsed.data.due_at, status: parsed.data.status }
        : null;
    } catch {
      return null;
    }
  }

  return {
    async erase(userId, sessionId) {
      const startedAt = await sessionStartedAt(pool, sessionId);
      if (startedAt === null || now().getTime() - startedAt.getTime() > RECENT_MS)
        return { kind: 'recent_signin_required' };
      const request = await openRequest(userId);
      if (request === null) return { kind: 'unavailable' };
      await withTransaction(pool, async (tx) => {
        const at = now();
        await revokeRefreshTokensByUser(tx, userId, at);
        await revokeSessionsByUser(tx, userId, at);
        await anonymiseCustomer(tx, userId, at);
      });
      return { kind: 'accepted', request };
    },
  };
}
