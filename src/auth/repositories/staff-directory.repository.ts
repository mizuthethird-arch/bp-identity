import type { RowDataPacket } from 'mysql2';
import type { DbPool } from '../../db/pool.js';

export interface StaffName {
  id: string;
  name: string;
  is_active: boolean;
}

/** Everyone who has ever been on the staff of the venue; inactive and removed people are not active. */
export async function listStaffNames(pool: DbPool, venueId: string): Promise<StaffName[]> {
  const [rows] = await pool.query<RowDataPacket[]>(
    `SELECT id, display_name, is_active = 1 AND deleted_at IS NULL AS active
       FROM staff_members
      WHERE venue_id = ?
      ORDER BY display_name, id`,
    [venueId],
  );
  return rows.map((row) => ({
    id: String(row['id']),
    name: String(row['display_name']),
    is_active: row['active'] === 1,
  }));
}
