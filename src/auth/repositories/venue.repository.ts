import type { RowDataPacket } from 'mysql2';
import type { DbPool } from '../../db/pool.js';

export interface VenueRecord {
  id: string;
  name: string;
}

interface VenueRow extends RowDataPacket {
  id: string;
  name: string;
}

export async function findVenueById(pool: DbPool, id: string): Promise<VenueRecord | null> {
  const [rows] = await pool.query<VenueRow[]>(
    `SELECT id, name FROM venue_venues WHERE id = ? LIMIT 1`,
    [id],
  );

  const row = rows[0];
  return row ? { id: row.id, name: row.name } : null;
}
