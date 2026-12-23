import type { ResultSetHeader, RowDataPacket } from 'mysql2';
import type { Db } from '../../db/transaction.js';
import { isDuplicateKey } from './user.repository.js';

export interface PasskeyRecord {
  id: string;
  userId: string;
  credentialId: string;
  publicKey: Buffer;
  counter: number;
  label: string;
  createdAt: Date;
  lastUsedAt: Date | null;
}

const COLUMNS = 'id, user_id, credential_id, public_key, counter, label, created_at, last_used_at';

function toPasskey(row: RowDataPacket): PasskeyRecord {
  return {
    id: String(row['id']),
    userId: String(row['user_id']),
    credentialId: String(row['credential_id']),
    publicKey: row['public_key'] as Buffer,
    counter: Number(row['counter']),
    label: String(row['label']),
    createdAt: row['created_at'] as Date,
    lastUsedAt: row['last_used_at'] as Date | null,
  };
}

export async function listPasskeys(db: Db, userId: string): Promise<PasskeyRecord[]> {
  const [rows] = await db.query<RowDataPacket[]>(
    `SELECT ${COLUMNS} FROM passkeys WHERE user_id = ? ORDER BY created_at, id`,
    [userId],
  );
  return rows.map(toPasskey);
}

export async function findPasskey(db: Db, credentialId: string): Promise<PasskeyRecord | null> {
  const [rows] = await db.query<RowDataPacket[]>(
    `SELECT ${COLUMNS} FROM passkeys WHERE credential_id = ?`,
    [credentialId],
  );
  return rows[0] === undefined ? null : toPasskey(rows[0]);
}

/** Answers false when the passkey is already registered. */
export async function insertPasskey(db: Db, passkey: PasskeyRecord): Promise<boolean> {
  try {
    await db.execute(
      `INSERT INTO passkeys (id, user_id, credential_id, public_key, counter, label, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [
        passkey.id,
        passkey.userId,
        passkey.credentialId,
        passkey.publicKey,
        passkey.counter,
        passkey.label,
        passkey.createdAt,
      ],
    );
    return true;
  } catch (error) {
    if (isDuplicateKey(error)) return false;
    throw error;
  }
}

export async function markPasskeyUsed(
  db: Db,
  id: string,
  counter: number,
  at: Date,
): Promise<void> {
  await db.execute('UPDATE passkeys SET counter = ?, last_used_at = ? WHERE id = ?', [
    counter,
    at,
    id,
  ]);
}

export async function deletePasskey(db: Db, userId: string, id: string): Promise<boolean> {
  const [result] = await db.execute<ResultSetHeader>(
    'DELETE FROM passkeys WHERE id = ? AND user_id = ?',
    [id, userId],
  );
  return result.affectedRows === 1;
}

/** Stores a challenge and clears the expired ones. A sign-in challenge names no user. */
export async function insertChallenge(
  db: Db,
  challenge: string,
  userId: string | null,
  expiresAt: Date,
  at: Date,
): Promise<void> {
  await db.execute('DELETE FROM webauthn_challenges WHERE expires_at <= ? LIMIT 1000', [at]);
  await db.execute(
    'INSERT INTO webauthn_challenges (challenge, user_id, expires_at) VALUES (?, ?, ?)',
    [challenge, userId, expiresAt],
  );
}

/** Uses up a challenge. Answers false when it is unknown, expired, used, or of someone else. */
export async function useChallenge(
  db: Db,
  challenge: string,
  userId: string | null,
  at: Date,
): Promise<boolean> {
  const [result] = await db.execute<ResultSetHeader>(
    'DELETE FROM webauthn_challenges WHERE challenge = ? AND user_id <=> ? AND expires_at > ?',
    [challenge, userId, at],
  );
  return result.affectedRows === 1;
}
