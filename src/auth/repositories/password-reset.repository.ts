import type { RowDataPacket } from 'mysql2';
import type { Db } from '../../db/transaction.js';

export interface NewPasswordReset {
  id: string;
  userId: string;
  tokenHash: Buffer;
  expiresAt: Date;
  at: Date;
}

export interface PasswordResetRecord {
  id: string;
  userId: string;
  /** Computed in SQL: unused and not yet expired at the moment of the query. */
  isOpen: boolean;
}

interface ResetRow extends RowDataPacket {
  id: string;
  user_id: string;
  is_open: number;
}

export async function insertPasswordReset(db: Db, reset: NewPasswordReset): Promise<void> {
  await db.execute(
    `INSERT INTO identity_password_resets (id, user_id, token_hash, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?)`,
    [reset.id, reset.userId, reset.tokenHash, reset.expiresAt, reset.at],
  );
}

/** Marks every unused reset of a user as used, so earlier links stop working. */
export async function invalidateOpenResets(db: Db, userId: string, at: Date): Promise<void> {
  await db.execute(
    `UPDATE identity_password_resets SET used_at = ?
      WHERE user_id = ? AND used_at IS NULL`,
    [at, userId],
  );
}

/**
 * Finds a reset by its token hash and reports in SQL whether it is still open. Pass
 * `forUpdate` inside a transaction to lock the row until it commits.
 */
export async function findPasswordReset(
  db: Db,
  tokenHash: Buffer,
  at: Date,
  forUpdate = false,
): Promise<PasswordResetRecord | null> {
  const [rows] = await db.query<ResetRow[]>(
    `SELECT id, user_id, (used_at IS NULL AND expires_at > ?) AS is_open
       FROM identity_password_resets
      WHERE token_hash = ?${forUpdate ? ' FOR UPDATE' : ''}`,
    [at, tokenHash],
  );
  const row = rows[0];
  return row ? { id: row.id, userId: row.user_id, isOpen: row.is_open === 1 } : null;
}

export async function markPasswordResetUsed(db: Db, id: string, at: Date): Promise<void> {
  await db.execute('UPDATE identity_password_resets SET used_at = ? WHERE id = ?', [at, id]);
}

interface ActiveRow extends RowDataPacket {
  found: number;
}

/** True while the user still has at least one active staff membership. */
export async function hasActiveStaffMembership(db: Db, userId: string): Promise<boolean> {
  const [rows] = await db.query<ActiveRow[]>(
    `SELECT 1 AS found FROM identity_staff_members
      WHERE user_id = ? AND is_active = 1
      LIMIT 1`,
    [userId],
  );
  return rows.length > 0;
}

export async function setPasswordHash(
  db: Db,
  userId: string,
  passwordHash: string,
  at: Date,
): Promise<void> {
  await db.execute('UPDATE identity_users SET password_hash = ?, updated_at = ? WHERE id = ?', [
    passwordHash,
    at,
    userId,
  ]);
}

/** Ends every staff session the user has. Their access tokens fail the per-request check. */
export async function revokeUserSessions(db: Db, userId: string, at: Date): Promise<void> {
  await db.execute(
    'UPDATE identity_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL',
    [at, userId],
  );
}

/** Revokes every refresh token of the user's sessions, so no session can be renewed. */
export async function revokeUserRefreshTokens(db: Db, userId: string, at: Date): Promise<void> {
  await db.execute(
    `UPDATE identity_refresh_tokens SET revoked_at = ?
      WHERE revoked_at IS NULL
        AND session_id IN (SELECT id FROM identity_sessions WHERE user_id = ?)`,
    [at, userId],
  );
}

export async function invalidateOpenMagicLinks(db: Db, userId: string, at: Date): Promise<void> {
  await db.execute(
    'UPDATE identity_magic_links SET used_at = ? WHERE user_id = ? AND used_at IS NULL',
    [at, userId],
  );
}
