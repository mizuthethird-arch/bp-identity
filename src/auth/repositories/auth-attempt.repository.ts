import type { RowDataPacket } from 'mysql2';
import type { DbPool } from '../../db/pool.js';

export type AuthAttemptKind = 'login' | 'pin' | 'refresh' | 'magic_link';

export interface NewAuthAttempt {
  kind: AuthAttemptKind;
  subjectKey: string | null;
  ipHash: Buffer | null; // 32-byte SHA-256 or null
  outcome: string;
  at: Date;
}

interface CountRow extends RowDataPacket {
  total: number | string; // COUNT(*) may arrive as a string
}

export async function recordAuthAttempt(pool: DbPool, a: NewAuthAttempt): Promise<void> {
  await pool.execute(
    `INSERT INTO identity_auth_attempts
       (id, kind, subject_key, ip_hash, outcome, created_at)
     VALUES (UUID(), ?, ?, ?, ?, ?)`,
    [a.kind, a.subjectKey, a.ipHash, a.outcome, a.at],
  );
}

/** Requests of one kind made for one subject (a hashed email) since a moment. */
export async function countRequestsForSubject(
  pool: DbPool,
  kind: AuthAttemptKind,
  outcome: string,
  subjectKey: string,
  since: Date,
): Promise<number> {
  const [rows] = await pool.query<CountRow[]>(
    `SELECT COUNT(*) AS total
       FROM identity_auth_attempts
      WHERE kind = ? AND outcome = ? AND subject_key = ? AND created_at >= ?`,
    [kind, outcome, subjectKey, since],
  );
  // COUNT(*) always returns exactly one row.
  const row = rows[0] as CountRow;
  return Number(row.total);
}

/** Requests of one kind made from one hashed IP since a moment. */
export async function countRequestsFromIp(
  pool: DbPool,
  kind: AuthAttemptKind,
  outcome: string,
  ipHash: Buffer,
  since: Date,
): Promise<number> {
  const [rows] = await pool.query<CountRow[]>(
    `SELECT COUNT(*) AS total
       FROM identity_auth_attempts
      WHERE kind = ? AND outcome = ? AND ip_hash = ? AND created_at >= ?`,
    [kind, outcome, ipHash, since],
  );
  // COUNT(*) always returns exactly one row.
  const row = rows[0] as CountRow;
  return Number(row.total);
}

export async function countRecentFailures(
  pool: DbPool,
  subjectKey: string,
  since: Date,
): Promise<number> {
  const [rows] = await pool.query<CountRow[]>(
    `SELECT COUNT(*) AS total
       FROM identity_auth_attempts
      WHERE subject_key = ? AND created_at >= ? AND outcome LIKE 'fail%'`,
    [subjectKey, since],
  );

  const row = rows[0];
  return row ? Number(row.total) : 0;
}
