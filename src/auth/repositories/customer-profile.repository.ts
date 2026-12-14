import type { ResultSetHeader, RowDataPacket } from 'mysql2';
import type { Db } from '../../db/transaction.js';

export interface CustomerProfile {
  id: string;
  email: string;
  displayName: string;
  phone: string | null;
  locale: string;
}

interface ProfileRow extends RowDataPacket {
  id: string;
  email: string;
  display_name: string;
  phone_e164: string | null;
  locale: string;
}

function toProfile(row: ProfileRow): CustomerProfile {
  return {
    id: row.id,
    email: row.email,
    displayName: row.display_name,
    phone: row.phone_e164,
    locale: row.locale,
  };
}

export async function readCustomerProfile(
  db: Db,
  userId: string,
  lock = false,
): Promise<CustomerProfile | null> {
  const [rows] = await db.query<ProfileRow[]>(
    `SELECT id, email, display_name, phone_e164, locale FROM users
      WHERE id = ? AND kind = 'customer' AND deleted_at IS NULL${lock ? ' FOR UPDATE' : ''}`,
    [userId],
  );
  return rows[0] ? toProfile(rows[0]) : null;
}

/** Saves the name and the phone of a customer. A field left undefined stays as it is. */
export async function saveCustomerProfile(
  db: Db,
  userId: string,
  changes: { displayName?: string | undefined; phone?: string | null | undefined },
): Promise<void> {
  const sets: string[] = [];
  const values: unknown[] = [];
  if (changes.displayName !== undefined) {
    sets.push('display_name = ?');
    values.push(changes.displayName);
  }
  if (changes.phone !== undefined) {
    sets.push('phone_e164 = ?');
    values.push(changes.phone);
  }
  if (sets.length === 0) return;
  await db.query(`UPDATE users SET ${sets.join(', ')} WHERE id = ?`, [...values, userId]);
}

/** True when another live account already uses the email. */
export async function emailTakenByAnother(db: Db, email: string, userId: string): Promise<boolean> {
  const [rows] = await db.query<RowDataPacket[]>(
    'SELECT 1 FROM users WHERE email = ? AND id <> ? AND deleted_at IS NULL LIMIT 1',
    [email, userId],
  );
  return rows.length > 0;
}

export async function insertEmailChange(
  db: Db,
  change: { id: string; userId: string; newEmail: string; tokenHash: Buffer; expiresAt: Date },
): Promise<void> {
  await db.query(
    'UPDATE customer_email_changes SET used_at = ? WHERE user_id = ? AND used_at IS NULL',
    [new Date(), change.userId],
  );
  await db.query(
    'INSERT INTO customer_email_changes (id, user_id, new_email, token_hash, expires_at) VALUES (?, ?, ?, ?, ?)',
    [change.id, change.userId, change.newEmail, change.tokenHash, change.expiresAt],
  );
}

export interface OpenEmailChange {
  id: string;
  userId: string;
  newEmail: string;
}

/** The change a token opens: unused and not yet expired at `at`. Locked until the transaction ends. */
export async function findOpenEmailChange(
  db: Db,
  tokenHash: Buffer,
  at: Date,
): Promise<OpenEmailChange | null> {
  const [rows] = await db.query<RowDataPacket[]>(
    `SELECT id, user_id, new_email FROM customer_email_changes
      WHERE token_hash = ? AND used_at IS NULL AND expires_at > ? FOR UPDATE`,
    [tokenHash, at],
  );
  const row = rows[0];
  return row
    ? { id: String(row['id']), userId: String(row['user_id']), newEmail: String(row['new_email']) }
    : null;
}

export async function markEmailChangeUsed(db: Db, id: string, at: Date): Promise<void> {
  await db.query('UPDATE customer_email_changes SET used_at = ? WHERE id = ?', [at, id]);
}

/** Moves the account to the new email. False when another account took it first. */
export async function setCustomerEmail(db: Db, userId: string, email: string): Promise<boolean> {
  try {
    const [result] = await db.query<ResultSetHeader>(
      'UPDATE users SET email = ?, email_verified_at = ? WHERE id = ? AND kind = ? AND deleted_at IS NULL',
      [email, new Date(), userId, 'customer'],
    );
    return result.affectedRows === 1;
  } catch (error) {
    if (error instanceof Error && 'code' in error && error.code === 'ER_DUP_ENTRY') return false;
    throw error;
  }
}
