import { createHash, randomBytes, randomUUID } from 'node:crypto';
import type { DbPool } from '../db/pool.js';
import {
  findRefreshTokenByHash,
  insertRefreshToken,
  markRefreshTokenUsed,
  revokeRefreshFamily,
  revokeRefreshTokensByUser,
} from './repositories/refresh-token.repository.js';

export interface RefreshServiceDeps {
  pool: DbPool;
  now?: () => Date;
  newId?: () => string;
  randomToken?: () => string; // returns a 32-byte base64url string
}

export interface IssuedRefreshToken {
  token: string;
  refreshTokenId: string;
  familyId: string;
  expiresAt: Date;
}

export type RotateResult =
  | { ok: true; issued: IssuedRefreshToken; sessionId: string }
  | { ok: false; reason: 'invalid' | 'expired'; sessionId?: string }
  | { ok: false; reason: 'reuse_detected'; sessionId: string };

export interface RefreshTokenLookup {
  sessionId: string;
  familyId: string;
}

export interface RefreshTokenService {
  issue(input: {
    sessionId: string;
    ttlSeconds: number;
    familyId?: string;
  }): Promise<IssuedRefreshToken>;
  rotate(token: string, ttlSeconds: number): Promise<RotateResult>;
  /** Non-consuming lookup, used by logout to find the session to revoke. */
  findByToken(token: string): Promise<RefreshTokenLookup | null>;
  revokeFamily(familyId: string): Promise<number>;
  /** Revokes every live refresh token of the person, on any device. */
  revokeAllForUser(userId: string): Promise<number>;
}

function hashToken(token: string): Buffer {
  return createHash('sha256').update(token, 'utf8').digest();
}

export function createRefreshTokenService(deps: RefreshServiceDeps): RefreshTokenService {
  const { pool } = deps;
  const now = deps.now ?? (() => new Date());
  const newId = deps.newId ?? randomUUID;
  const randomToken = deps.randomToken ?? (() => randomBytes(32).toString('base64url'));

  async function insert(
    id: string,
    sessionId: string,
    familyId: string,
    ttlSeconds: number,
  ): Promise<IssuedRefreshToken> {
    const token = randomToken();
    const issuedAt = now();
    const expiresAt = new Date(issuedAt.getTime() + ttlSeconds * 1000);

    await insertRefreshToken(pool, {
      id,
      sessionId,
      familyId,
      tokenHash: hashToken(token),
      issuedAt,
      expiresAt,
    });

    return { token, refreshTokenId: id, familyId, expiresAt };
  }

  return {
    async issue(input) {
      const familyId = input.familyId ?? newId();
      return insert(newId(), input.sessionId, familyId, input.ttlSeconds);
    },

    async rotate(token, ttlSeconds) {
      const row = await findRefreshTokenByHash(pool, hashToken(token));
      if (!row) {
        return { ok: false, reason: 'invalid' };
      }
      if (row.revokedAt !== null) {
        return { ok: false, reason: 'invalid' };
      }
      if (row.usedAt !== null) {
        // Presenting an already-rotated token means it was copied: revoke the whole family.
        await revokeRefreshFamily(pool, row.familyId, now());
        return { ok: false, reason: 'reuse_detected', sessionId: row.sessionId };
      }
      if (row.expiresAt.getTime() <= now().getTime()) {
        return { ok: false, reason: 'expired', sessionId: row.sessionId };
      }

      // Guard before issuing: only one concurrent rotation may win.
      const newRefreshId = newId();
      const marked = await markRefreshTokenUsed(pool, row.id, now(), newRefreshId);
      if (!marked) {
        await revokeRefreshFamily(pool, row.familyId, now());
        return { ok: false, reason: 'reuse_detected', sessionId: row.sessionId };
      }

      const issued = await insert(newRefreshId, row.sessionId, row.familyId, ttlSeconds);
      return { ok: true, issued, sessionId: row.sessionId };
    },

    async findByToken(token) {
      const row = await findRefreshTokenByHash(pool, hashToken(token));
      return row === null ? null : { sessionId: row.sessionId, familyId: row.familyId };
    },

    async revokeFamily(familyId) {
      return revokeRefreshFamily(pool, familyId, now());
    },

    async revokeAllForUser(userId) {
      return revokeRefreshTokensByUser(pool, userId, now());
    },
  };
}
