import { randomUUID } from 'node:crypto';
import type { DbPool } from '../db/pool.js';
import {
  findSessionById,
  insertSession,
  revokeSession,
  touchSession,
  type SessionRecord,
} from './repositories/session.repository.js';
import {
  SESSION_TTL_SECONDS,
  signSessionToken,
  verifySessionToken,
  type SessionClaims,
} from './session-token.js';

export interface SessionServiceDeps {
  pool: DbPool;
  jwtSecret: string;
  now?: () => Date;
  newId?: () => string;
}

export interface CreateSessionInput {
  userId: string;
  staffId: string;
  venueId: string;
  role: string;
  ipHash: Buffer | null;
  userAgent: string | null;
}

export interface CreatedSession {
  token: string;
  sessionId: string;
  expiresAt: Date;
}

export interface VerifiedSession {
  session: SessionRecord;
  claims: SessionClaims;
}

export interface SessionService {
  create(input: CreateSessionInput): Promise<CreatedSession>;
  verify(token: string): Promise<VerifiedSession | null>;
  refresh(sessionId: string): Promise<Date | null>;
  revoke(sessionId: string): Promise<boolean>;
}

export function createSessionService(deps: SessionServiceDeps): SessionService {
  const { pool, jwtSecret } = deps;
  const now = deps.now ?? (() => new Date());
  const newId = deps.newId ?? randomUUID;
  const ttlMs = SESSION_TTL_SECONDS * 1000;

  return {
    async create(input) {
      const sessionId = newId();
      const issuedAt = now();
      const expiresAt = new Date(issuedAt.getTime() + ttlMs);

      await insertSession(pool, {
        id: sessionId,
        userId: input.userId,
        staffId: input.staffId,
        surface: 'panel',
        authMethod: 'password',
        expiresAt,
        lastSeenAt: issuedAt,
        ipHash: input.ipHash,
        userAgent: input.userAgent,
      });

      const token = await signSessionToken(
        {
          sub: input.userId,
          sid: sessionId,
          staffId: input.staffId,
          venueId: input.venueId,
          role: input.role,
          surface: 'panel',
        },
        jwtSecret,
      );

      return { token, sessionId, expiresAt };
    },

    async verify(token) {
      const claims = await verifySessionToken(token, jwtSecret);
      if (!claims) return null;

      const session = await findSessionById(pool, claims.sid);
      if (!session) return null;
      if (session.revokedAt !== null) return null;
      if (session.expiresAt.getTime() <= now().getTime()) return null;

      return { session, claims };
    },

    async refresh(sessionId) {
      const session = await findSessionById(pool, sessionId);
      if (!session || session.revokedAt !== null) return null;

      const current = now();
      const expiresAt = new Date(current.getTime() + ttlMs);
      await touchSession(pool, sessionId, current, expiresAt);
      return expiresAt;
    },

    async revoke(sessionId) {
      return revokeSession(pool, sessionId, now());
    },
  };
}
