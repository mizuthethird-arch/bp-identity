import type { RowDataPacket } from 'mysql2';
import type { DbPool } from '../../db/pool.js';

export type AuthAttemptKind =
  'login' | 'pin' | 'refresh' | 'magic_link' | 'password_reset' | 'pin_self';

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
    `INSERT INTO auth_attempts
       (id, kind, subject_hash, ip_hash, outcome, created_at, success)
     VALUES (UUID(), ?, ?, ?, ?, ?, ?)`,
    [a.kind, a.subjectKey, a.ipHash, a.outcome, a.at, a.outcome === 'success' ? 1 : 0],
  );
}

interface LastAttemptRow extends RowDataPacket {
  last_at: Date | null;
}

/** When a subject (a hashed email) last made a request of this kind and outcome, or null. */
export async function lastAttemptAt(
  pool: DbPool,
  kind: AuthAttemptKind,
  outcome: string,
  subjectKey: string,
): Promise<Date | null> {
  const [rows] = await pool.query<LastAttemptRow[]>(
    `SELECT MAX(created_at) AS last_at
       FROM auth_attempts
      WHERE kind = ? AND outcome = ? AND subject_hash = ?`,
    [kind, outcome, subjectKey],
  );
  // MAX over no rows is one row holding NULL.
  const row = rows[0] as LastAttemptRow;
  return row.last_at;
}

/** How many attempts of one kind and outcome a subject (a hashed email) made since a moment. */
export async function countSubjectAttempts(
  pool: DbPool,
  kind: AuthAttemptKind,
  outcome: string,
  subjectKey: string,
  since: Date,
): Promise<number> {
  const [rows] = await pool.query<CountRow[]>(
    `SELECT COUNT(*) AS total
       FROM auth_attempts
      WHERE kind = ? AND outcome = ? AND subject_hash = ? AND created_at >= ?`,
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
       FROM auth_attempts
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
       FROM auth_attempts
      WHERE subject_hash = ? AND created_at >= ? AND outcome LIKE 'fail%'`,
    [subjectKey, since],
  );

  const row = rows[0];
  return row ? Number(row.total) : 0;
}

/** Requests of one kind made about one hashed subject (email) since a moment. */
export async function countRequestsForSubject(
  pool: DbPool,
  kind: AuthAttemptKind,
  outcome: string,
  subjectKey: string,
  since: Date,
): Promise<number> {
  const [rows] = await pool.query<CountRow[]>(
    `SELECT COUNT(*) AS total
       FROM auth_attempts
      WHERE kind = ? AND outcome = ? AND subject_hash = ? AND created_at >= ?`,
    [kind, outcome, subjectKey, since],
  );
  // COUNT(*) always returns exactly one row.
  const row = rows[0] as CountRow;
  return Number(row.total);
}
