import type { RowDataPacket } from 'mysql2';
import type { DbPool } from '../../db/pool.js';

export type AuthAttemptKind = 'login' | 'pin' | 'refresh';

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
