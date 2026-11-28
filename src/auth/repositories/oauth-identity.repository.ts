import type { RowDataPacket } from 'mysql2';
import type { Db } from '../../db/transaction.js';
import type { DbPool } from '../../db/pool.js';
import { toUserRecord, type UserRecord, type UserRow } from './user.repository.js';

export interface NewOauthIdentity {
  provider: string;
  subject: string;
  userId: string;
  email: string;
  linkedAt: Date;
}

/** The user a provider subject is linked to, or null when the link or the user is gone. */
export async function findLinkedUser(
  pool: DbPool,
  provider: string,
  subject: string,
): Promise<UserRecord | null> {
  const [rows] = await pool.query<UserRow[]>(
    `SELECT u.id, u.email, u.password_hash, u.display_name, u.is_locked, u.kind, u.locale
       FROM oauth_identities oi
       JOIN users u ON u.id = oi.user_id
      WHERE oi.provider = ? AND oi.subject = ? AND u.deleted_at IS NULL
      LIMIT 1`,
    [provider, subject],
  );

  const row = rows[0];
  return row ? toUserRecord(row) : null;
}

/** True when the user already holds a link of this provider to a subject other than the given one. */
export async function hasOtherSubjectLink(
  pool: DbPool,
  provider: string,
  userId: string,
  subject: string,
): Promise<boolean> {
  const [rows] = await pool.query<RowDataPacket[]>(
    `SELECT 1
       FROM oauth_identities
      WHERE provider = ? AND user_id = ? AND subject <> ?
      LIMIT 1`,
    [provider, userId, subject],
  );
  return rows.length > 0;
}

/**
 * Links a subject to a user. A subject that is already linked keeps its first user: the insert
 * then changes nothing, so the caller reads the owner with findLinkedUser.
 */
export async function insertOauthIdentity(db: Db, identity: NewOauthIdentity): Promise<void> {
  await db.execute(
    `INSERT INTO oauth_identities (provider, subject, user_id, email, linked_at)
     VALUES (?, ?, ?, ?, ?)
     ON DUPLICATE KEY UPDATE user_id = user_id`,
    [identity.provider, identity.subject, identity.userId, identity.email, identity.linkedAt],
  );
}
