import type { RowDataPacket } from 'mysql2';
import type { Db } from '../../db/transaction.js';
import type { DbPool } from '../../db/pool.js';

export interface StaffRecord {
  id: string;
  userId: string;
  venueId: string;
  roleKey: string;
  roleLabel: string;
}

interface StaffRow extends RowDataPacket {
  id: string;
  user_id: string;
  venue_id: string;
  role_key: string;
  role_label: string;
}

function toStaffRecord(row: StaffRow): StaffRecord {
  return {
    id: row.id,
    userId: row.user_id,
    venueId: row.venue_id,
    roleKey: row.role_key,
    roleLabel: row.role_label,
  };
}

/**
 * Finds the most recently used active staff membership for a user, joined with
 * its role name. Returns null when the user has no active staff membership.
 */
export async function findActiveStaffByUserId(
  pool: DbPool,
  userId: string,
): Promise<StaffRecord | null> {
  const [rows] = await pool.query<StaffRow[]>(
    `SELECT sm.id, sm.user_id, sm.venue_id, r.key AS role_key, r.name AS role_label
       FROM staff_members sm
       JOIN roles r ON r.id = sm.role_id
      WHERE sm.user_id = ? AND sm.is_active = 1
      ORDER BY sm.last_access_at IS NULL, sm.last_access_at DESC, sm.created_at ASC
      LIMIT 1`,
    [userId],
  );

  const row = rows[0];
  return row ? toStaffRecord(row) : null;
}

export async function findStaffById(pool: DbPool, staffId: string): Promise<StaffRecord | null> {
  const [rows] = await pool.query<StaffRow[]>(
    `SELECT sm.id, sm.user_id, sm.venue_id, r.key AS role_key, r.name AS role_label
       FROM staff_members sm
       JOIN roles r ON r.id = sm.role_id
      WHERE sm.id = ? AND sm.is_active = 1
      LIMIT 1`,
    [staffId],
  );

  const row = rows[0];
  return row ? toStaffRecord(row) : null;
}

/** The display name of a staff member, or an empty string when there is none. */
export async function findStaffName(pool: DbPool, staffId: string): Promise<string> {
  const [rows] = await pool.query<RowDataPacket[]>(
    'SELECT display_name FROM staff_members WHERE id = ?',
    [staffId],
  );
  return String(rows[0]?.['display_name'] ?? '');
}

export async function markStaffAccess(
  db: Db,
  staffId: string,
  at: Date,
  surface: 'panel',
): Promise<void> {
  await db.execute(
    `UPDATE staff_members
        SET last_access_at = ?, last_access_surface = ?
      WHERE id = ?`,
    [at, surface, staffId],
  );
}
