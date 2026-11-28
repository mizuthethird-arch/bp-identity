import { randomUUID } from 'node:crypto';
import type { DbPool } from '../db/pool.js';
import type { Db } from '../db/transaction.js';
import {
  findSessionById,
  insertSession,
  revokeSession,
  revokeSessionsByUser,
  touchSession,
  type SessionAuthMethod,
  type SessionRecord,
  type SessionSurface,
} from './repositories/session.repository.js';
import { findStaffById } from './repositories/staff.repository.js';
import { isUserOpen } from './repositories/user.repository.js';

export interface SessionServiceDeps {
  pool: DbPool;
  /** Lifetime of a panel session row, in seconds. */
  sessionTtlSeconds: number;
  now?: () => Date;
  newId?: () => string;
}

export interface CreateSessionInput {
  userId: string;
  /** Null for a customer session. */
  staffId: string | null;
  ipHash: Buffer | null;
  userAgent: string | null;
  authMethod?: SessionAuthMethod;
  /** Defaults to the staff panel. */
  surface?: SessionSurface;
}

export interface CreatedSession {
  sessionId: string;
  expiresAt: Date;
}

export interface SessionService {
  /** Pass the transaction's connection to write the session inside that transaction. */
  create(input: CreateSessionInput, db?: Db): Promise<CreatedSession>;
  findActive(sessionId: string): Promise<SessionRecord | null>;
  refresh(sessionId: string): Promise<Date | null>;
  revoke(sessionId: string): Promise<boolean>;
  /** Ends every live session of the person and returns how many ended. */
  revokeAllForUser(userId: string): Promise<number>;
  isActive(sessionId: string, staffId: string): Promise<boolean>;
  isStaffDeactivated(sessionId: string, staffId: string): Promise<boolean>;
  /** Per-request liveness check for a customer: the session is live, belongs to this customer and the account is open. */
  isCustomerActive(sessionId: string, userId: string): Promise<boolean>;
}

export function createSessionService(deps: SessionServiceDeps): SessionService {
  const { pool } = deps;
  const now = deps.now ?? (() => new Date());
  const newId = deps.newId ?? randomUUID;
  const ttlMs = deps.sessionTtlSeconds * 1000;

  const findActive = async (sessionId: string): Promise<SessionRecord | null> => {
    const session = await findSessionById(pool, sessionId);
    if (!session) return null;
    if (session.revokedAt !== null) return null;
    if (session.expiresAt.getTime() <= now().getTime()) return null;
    return session;
  };

  return {
    async create(input, db) {
      const sessionId = newId();
      const issuedAt = now();
      const expiresAt = new Date(issuedAt.getTime() + ttlMs);

      await insertSession(db ?? pool, {
        id: sessionId,
        userId: input.userId,
        staffId: input.staffId,
        surface: input.surface ?? 'panel',
        authMethod: input.authMethod ?? 'password',
        expiresAt,
        lastSeenAt: issuedAt,
        ipHash: input.ipHash,
        userAgent: input.userAgent,
      });

      return { sessionId, expiresAt };
    },

    findActive,

    async refresh(sessionId) {
      const session = await findSessionById(pool, sessionId);
      if (!session || session.revokedAt !== null) return null;

      const current = now();
      if (session.expiresAt.getTime() <= current.getTime()) return null;
      // A session opened from a remembered device keeps the lifetime it was given
      // when it was linked. Refresh must not slide it further.
      if (session.deviceId !== null) return session.expiresAt;

      const expiresAt = new Date(current.getTime() + ttlMs);
      await touchSession(pool, sessionId, current, expiresAt);
      return expiresAt;
    },

    async revoke(sessionId) {
      return revokeSession(pool, sessionId, now());
    },

    async revokeAllForUser(userId) {
      return revokeSessionsByUser(pool, userId, now());
    },

    /**
     * Per-request liveness check: the session row must be active and still belong
     * to the same, still-active staff member.
     */
    async isActive(sessionId, staffId) {
      const session = await findActive(sessionId);
      if (!session || session.staffId !== staffId) return false;

      const staff = await findStaffById(pool, staffId);
      return staff !== null;
    },

    async isCustomerActive(sessionId, userId) {
      const session = await findActive(sessionId);
      if (session === null || session.userId !== userId || session.surface !== 'customer') {
        return false;
      }
      return isUserOpen(pool, userId);
    },

    /** True when the session is live and belongs to this staff member, who is no longer active. */
    async isStaffDeactivated(sessionId, staffId) {
      const session = await findActive(sessionId);
      if (!session || session.staffId !== staffId) return false;

      return (await findStaffById(pool, staffId)) === null;
    },
  };
}
