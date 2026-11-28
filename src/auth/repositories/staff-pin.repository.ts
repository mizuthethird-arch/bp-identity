import type { RowDataPacket } from 'mysql2';
import type { DbPool } from '../../db/pool.js';
import type { Db } from '../../db/transaction.js';

export interface StaffPinRecord {
  staffId: string;
  pinHash: Buffer;
  failedAttempts: number;
  lockedUntil: Date | null;
}

interface StaffPinRow extends RowDataPacket {
  staff_id: string;
  pin_hash: Buffer;
  failed_count: number | string; // aggregates/INT may arrive as a string
  locked_until: Date | null;
}

interface FailedCountRow extends RowDataPacket {
  failed_count: number | string;
}

export async function findStaffPin(pool: DbPool, staffId: string): Promise<StaffPinRecord | null> {
  const [rows] = await pool.query<StaffPinRow[]>(
    `SELECT staff_id, pin_hash, failed_count, locked_until
       FROM staff_pins
      WHERE staff_id = ?
      LIMIT 1`,
    [staffId],
  );

  const row = rows[0];
  if (!row) {
    return null;
  }

  return {
    staffId: row.staff_id,
    pinHash: row.pin_hash,
    failedAttempts: Number(row.failed_count),
    lockedUntil: row.locked_until ?? null,
  };
}

/**
 * Increments the failure counter, optionally arming the lock, and reports the
 * counter value read back afterwards.
 */
export async function recordPinFailure(
  pool: DbPool,
  staffId: string,
  at: Date,
  lockUntil: Date | null,
): Promise<number> {
  await pool.execute(
    `UPDATE staff_pins
        SET failed_count = failed_count + 1,
            locked_until = ?,
            updated_at = ?
      WHERE staff_id = ?`,
    [lockUntil, at, staffId],
  );

  const [rows] = await pool.query<FailedCountRow[]>(
    `SELECT failed_count
       FROM staff_pins
      WHERE staff_id = ?
      LIMIT 1`,
    [staffId],
  );

  const row = rows[0];
  if (!row) {
    return 0;
  }

  return Number(row.failed_count);
}

export async function resetPinFailures(pool: Db, staffId: string, at: Date): Promise<void> {
  await pool.execute(
    `UPDATE staff_pins
        SET failed_count = 0,
            locked_until = NULL,
            updated_at = ?
      WHERE staff_id = ?`,
    [at, staffId],
  );
}

/** Stores a new PIN hash and clears the lock. setBy is the person who set it, or null when unknown. */
export async function setStaffPinHash(
  pool: Db,
  staffId: string,
  pinHash: Buffer,
  at: Date,
  setBy?: string,
): Promise<void> {
  await pool.execute(
    `INSERT INTO staff_pins
       (staff_id, pin_hash, failed_count, locked_until, updated_at, set_at, set_by)
     VALUES (?, ?, 0, NULL, ?, ?, ?)
     ON DUPLICATE KEY UPDATE
       pin_hash = VALUES(pin_hash),
       failed_count = 0,
       locked_until = NULL,
       updated_at = VALUES(updated_at),
       set_at = VALUES(set_at),
       set_by = VALUES(set_by)`,
    [staffId, pinHash, at, at, setBy ?? null],
  );
}
