import type { ResultSetHeader, RowDataPacket } from 'mysql2';
import type { DbPool } from '../../db/pool.js';
import type { Db } from '../../db/transaction.js';

export interface RefreshTokenRecord {
  id: string;
  sessionId: string;
  familyId: string;
  tokenHash: Buffer; // 32-byte SHA-256 of the opaque token
  issuedAt: Date;
  expiresAt: Date;
  usedAt: Date | null;
  revokedAt: Date | null;
  replacedBy: string | null;
}

export interface NewRefreshToken {
  id: string;
  sessionId: string;
  familyId: string;
  tokenHash: Buffer;
  issuedAt: Date;
  expiresAt: Date;
}

interface RefreshTokenRow extends RowDataPacket {
  id: string;
  session_id: string;
  family_id: string;
  token_hash: Buffer;
  issued_at: Date;
  expires_at: Date;
  used_at: Date | null;
  revoked_at: Date | null;
  replaced_by: string | null;
}

/** Stores the token with the device of its session. created_at is the issue time. */
export async function insertRefreshToken(pool: DbPool, token: NewRefreshToken): Promise<void> {
  await pool.execute(
    `INSERT INTO refresh_tokens
       (id, session_id, family_id, token_hash, issued_at, expires_at, device_id, created_at)
     VALUES (?, ?, ?, ?, ?, ?, (SELECT device_id FROM sessions WHERE id = ?), ?)`,
    [
      token.id,
      token.sessionId,
      token.familyId,
      token.tokenHash,
      token.issuedAt,
      token.expiresAt,
      token.sessionId,
      token.issuedAt,
    ],
  );
}

export async function findRefreshTokenByHash(
  pool: DbPool,
  tokenHash: Buffer,
): Promise<RefreshTokenRecord | null> {
  const [rows] = await pool.query<RefreshTokenRow[]>(
    `SELECT id, session_id, family_id, token_hash, issued_at, expires_at,
            used_at, revoked_at, replaced_by
       FROM refresh_tokens
      WHERE token_hash = ?
      LIMIT 1`,
    [tokenHash],
  );

  const row = rows[0];
  if (!row) {
    return null;
  }

  return {
    id: row.id,
    sessionId: row.session_id,
    familyId: row.family_id,
    tokenHash: row.token_hash,
    issuedAt: row.issued_at,
    expiresAt: row.expires_at,
    usedAt: row.used_at ?? null,
    revokedAt: row.revoked_at ?? null,
    replacedBy: row.replaced_by ?? null,
  };
}

export async function markRefreshTokenUsed(
  pool: DbPool,
  id: string,
  at: Date,
  replacedBy: string,
): Promise<boolean> {
  const [result] = await pool.execute<ResultSetHeader>(
    `UPDATE refresh_tokens
        SET used_at = ?, replaced_by = ?
      WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL`,
    [at, replacedBy, id],
  );

  return result.affectedRows === 1;
}

export async function revokeRefreshFamily(
  pool: DbPool,
  familyId: string,
  at: Date,
): Promise<number> {
  const [result] = await pool.execute<ResultSetHeader>(
    `UPDATE refresh_tokens
        SET revoked_at = ?
      WHERE family_id = ? AND revoked_at IS NULL`,
    [at, familyId],
  );

  return result.affectedRows;
}

/** Revokes every live refresh token of every session of one person. */
export async function revokeRefreshTokensByUser(db: Db, userId: string, at: Date): Promise<number> {
  const [result] = await db.execute<ResultSetHeader>(
    `UPDATE refresh_tokens rt
       JOIN sessions s ON s.id = rt.session_id
        SET rt.revoked_at = ?
      WHERE s.user_id = ? AND rt.revoked_at IS NULL`,
    [at, userId],
  );

  return result.affectedRows;
}

/** Revokes every live refresh token of one session. */
export async function revokeRefreshTokensOfSession(
  pool: DbPool,
  sessionId: string,
  at: Date,
): Promise<number> {
  const [result] = await pool.execute<ResultSetHeader>(
    `UPDATE refresh_tokens
        SET revoked_at = ?
      WHERE session_id = ? AND revoked_at IS NULL`,
    [at, sessionId],
  );

  return result.affectedRows;
}
