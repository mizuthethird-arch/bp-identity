import type { RowDataPacket } from 'mysql2';
import type { Db } from '../../db/transaction.js';

/** When a live session started, or null when it is gone. */
export async function sessionStartedAt(db: Db, sessionId: string): Promise<Date | null> {
  const [rows] = await db.query<RowDataPacket[]>(
    'SELECT created_at FROM sessions WHERE id = ? AND revoked_at IS NULL',
    [sessionId],
  );
  return rows[0] ? (rows[0]['created_at'] as Date) : null;
}

/** Removes the name, email, phone, password and provider links of a customer account and closes it. */
export async function anonymiseCustomer(db: Db, userId: string, at: Date): Promise<void> {
  await db.query(
    `UPDATE users SET email = ?, display_name = 'Cliente eliminado', phone_e164 = NULL, password_hash = NULL,
            email_verified_at = NULL, deleted_at = ?
      WHERE id = ? AND kind = 'customer'`,
    [`erased-${userId}@erased.invalid`, at, userId],
  );
  await db.query('DELETE FROM oauth_identities WHERE user_id = ?', [userId]);
  await db.query('DELETE FROM customer_email_changes WHERE user_id = ?', [userId]);
}
