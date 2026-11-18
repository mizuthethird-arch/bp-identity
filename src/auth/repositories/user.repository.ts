import type { RowDataPacket } from 'mysql2';
import type { Db } from '../../db/transaction.js';
import type { DbPool } from '../../db/pool.js';

export interface UserRecord {
  id: string;
  email: string;
  passwordHash: string | null;
  displayName: string;
  isLocked: boolean;
}

interface UserRow extends RowDataPacket {
  id: string;
  email: string;
  password_hash: string | null;
  display_name: string;
  is_locked: number;
}

function toUserRecord(row: UserRow): UserRecord {
  return {
    id: row.id,
    email: row.email,
    passwordHash: row.password_hash,
    displayName: row.display_name,
    isLocked: row.is_locked === 1,
  };
}

/**
 * Finds a non-deleted user by email. The caller is responsible for normalising
 * the email (trim + lowercase); it is passed through unchanged.
 */
export async function findActiveUserByEmail(
  pool: DbPool,
  email: string,
): Promise<UserRecord | null> {
  const [rows] = await pool.query<UserRow[]>(
    `SELECT id, email, password_hash, display_name, is_locked
       FROM identity_users
      WHERE email = ? AND deleted_at IS NULL
      LIMIT 1`,
    [email],
  );

  const row = rows[0];
  return row ? toUserRecord(row) : null;
}

export async function findUserById(pool: DbPool, id: string): Promise<UserRecord | null> {
  const [rows] = await pool.query<UserRow[]>(
    `SELECT id, email, password_hash, display_name, is_locked
       FROM identity_users
      WHERE id = ? AND deleted_at IS NULL
      LIMIT 1`,
    [id],
  );

  const row = rows[0];
  return row ? toUserRecord(row) : null;
}

export async function markLastLogin(db: Db, userId: string, at: Date): Promise<void> {
  await db.execute(
    `UPDATE identity_users
        SET last_login_at = ?
      WHERE id = ?`,
    [at, userId],
  );
}
