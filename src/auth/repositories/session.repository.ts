import type { ResultSetHeader, RowDataPacket } from 'mysql2';
import type { DbPool } from '../../db/pool.js';

export type SessionSurface = 'panel';
export type SessionAuthMethod = 'password' | 'pin' | 'google';

export interface NewSession {
  id: string;
  userId: string;
  staffId: string;
  surface: SessionSurface;
  authMethod: SessionAuthMethod;
  expiresAt: Date;
  lastSeenAt: Date;
  ipHash: Buffer | null; // 32-byte SHA-256 or null
  userAgent: string | null; // already trimmed/limited by caller
}

export interface SessionRecord {
  id: string;
  userId: string;
  staffId: string;
  surface: SessionSurface;
  authMethod: SessionAuthMethod;
  expiresAt: Date;
  lastSeenAt: Date;
  revokedAt: Date | null;
}

interface SessionRow extends RowDataPacket {
  id: string;
  user_id: string;
  staff_id: string;
  surface: SessionSurface;
  auth_method: SessionAuthMethod;
  expires_at: Date;
  last_seen_at: Date;
  revoked_at: Date | null;
}

export async function insertSession(pool: DbPool, session: NewSession): Promise<void> {
  await pool.execute(
    `INSERT INTO identity_sessions
       (id, user_id, staff_id, surface, auth_method, ip_hash, user_agent,
        expires_at, last_seen_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      session.id,
      session.userId,
      session.staffId,
      session.surface,
      session.authMethod,
      session.ipHash,
      session.userAgent,
      session.expiresAt,
      session.lastSeenAt,
    ],
  );
}

export async function findSessionById(pool: DbPool, id: string): Promise<SessionRecord | null> {
  const [rows] = await pool.execute<SessionRow[]>(
    `SELECT id, user_id, staff_id, surface, auth_method, expires_at, last_seen_at, revoked_at
       FROM identity_sessions
      WHERE id = ?
      LIMIT 1`,
    [id],
  );

  const row = rows[0];
  if (!row) {
    return null;
  }

  return {
    id: row.id,
    userId: row.user_id,
    staffId: row.staff_id,
    surface: row.surface,
    authMethod: row.auth_method,
    expiresAt: row.expires_at,
    lastSeenAt: row.last_seen_at,
    revokedAt: row.revoked_at ?? null,
  };
}

export async function touchSession(
  pool: DbPool,
  id: string,
  lastSeenAt: Date,
  expiresAt: Date,
): Promise<void> {
  await pool.execute(
    `UPDATE identity_sessions
        SET last_seen_at = ?, expires_at = ?
      WHERE id = ? AND revoked_at IS NULL`,
    [lastSeenAt, expiresAt, id],
  );
}

export async function revokeSession(pool: DbPool, id: string, at: Date): Promise<boolean> {
  const [result] = await pool.execute<ResultSetHeader>(
    `UPDATE identity_sessions
        SET revoked_at = ?
      WHERE id = ? AND revoked_at IS NULL`,
    [at, id],
  );

  return result.affectedRows === 1;
}
