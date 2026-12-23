import type { ResultSetHeader, RowDataPacket } from 'mysql2';
import type { Db } from '../../db/transaction.js';
import type { DbPool } from '../../db/pool.js';

export type UserKind = 'customer' | 'staff';

export interface UserRecord {
  id: string;
  email: string;
  passwordHash: string | null;
  displayName: string;
  isLocked: boolean;
  kind: UserKind;
  locale: string;
}

export interface UserRow extends RowDataPacket {
  id: string;
  email: string;
  password_hash: string | null;
  display_name: string;
  is_locked: number;
  kind: UserKind;
  locale: string;
}

export interface NewCustomerUser {
  id: string;
  email: string;
  /** Null for an account that signs in only through a provider. */
  passwordHash: string | null;
  displayName: string;
  locale: string;
  at: Date;
  /** Set when a provider has verified the email. Null for a password sign-up. */
  emailVerifiedAt?: Date | null;
}

const USER_COLUMNS = 'id, email, password_hash, display_name, is_locked, kind, locale';

export function toUserRecord(row: UserRow): UserRecord {
  return {
    id: row.id,
    email: row.email,
    passwordHash: row.password_hash,
    displayName: row.display_name,
    isLocked: row.is_locked === 1,
    kind: row.kind,
    locale: row.locale,
  };
}

export function isDuplicateKey(error: unknown): boolean {
  return error instanceof Error && 'code' in error && error.code === 'ER_DUP_ENTRY';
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
    `SELECT ${USER_COLUMNS}
       FROM users
      WHERE email = ? AND deleted_at IS NULL
      LIMIT 1`,
    [email],
  );

  const row = rows[0];
  return row ? toUserRecord(row) : null;
}

export async function findUserById(pool: DbPool, id: string): Promise<UserRecord | null> {
  const [rows] = await pool.query<UserRow[]>(
    `SELECT ${USER_COLUMNS}
       FROM users
      WHERE id = ? AND deleted_at IS NULL
      LIMIT 1`,
    [id],
  );

  const row = rows[0];
  return row ? toUserRecord(row) : null;
}

/** True when the user row exists, is not deleted and is not locked. */
export async function isUserOpen(pool: DbPool, id: string): Promise<boolean> {
  const [rows] = await pool.query<RowDataPacket[]>(
    `SELECT 1
       FROM users
      WHERE id = ? AND is_locked = 0 AND deleted_at IS NULL
      LIMIT 1`,
    [id],
  );

  return rows.length === 1;
}

/**
 * Inserts a customer account. Answers false when the email is already taken, which can
 * happen when two registrations race past the lookup. Any other failure is rethrown.
 */
export async function insertCustomerUser(db: Db, user: NewCustomerUser): Promise<boolean> {
  try {
    await db.execute(
      `INSERT INTO users
         (id, email, password_hash, display_name, kind, locale, email_verified_at, created_at, updated_at)
       VALUES (?, ?, ?, ?, 'customer', ?, ?, ?, ?)`,
      [
        user.id,
        user.email,
        user.passwordHash,
        user.displayName,
        user.locale,
        user.emailVerifiedAt ?? null,
        user.at,
        user.at,
      ],
    );
    return true;
  } catch (error) {
    if (isDuplicateKey(error)) return false;
    throw error;
  }
}

/**
 * Clears the password of an account whose email nobody has verified, and marks the email verified,
 * in one statement. Answers false when the email was already verified, so nothing changed.
 */
export async function clearUnverifiedPassword(db: Db, userId: string, at: Date): Promise<boolean> {
  const [result] = await db.execute<ResultSetHeader>(
    `UPDATE users
        SET password_hash = NULL, email_verified_at = ?, updated_at = ?
      WHERE id = ? AND email_verified_at IS NULL`,
    [at, at, userId],
  );
  return result.affectedRows === 1;
}

export async function markLastLogin(db: Db, userId: string, at: Date): Promise<void> {
  await db.execute(
    `UPDATE users
        SET last_login_at = ?
      WHERE id = ?`,
    [at, userId],
  );
}
