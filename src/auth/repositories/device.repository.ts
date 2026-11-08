import type { ResultSetHeader, RowDataPacket } from 'mysql2';
import type { DbPool } from '../../db/pool.js';

export type DeviceKind =
  | 'bar_tablet'
  | 'staff_phone'
  | 'panel_browser'
  | 'console_tablet'
  | 'owner_desktop'
  | 'display_screen'
  | 'print_bridge';

export interface DeviceRecord {
  id: string;
  venueId: string;
  kind: DeviceKind;
  revokedAt: Date | null;
}

interface DeviceRow extends RowDataPacket {
  id: string;
  venue_id: string;
  kind: DeviceKind;
  revoked_at: Date | null;
}

export async function findActiveDeviceById(pool: DbPool, id: string): Promise<DeviceRecord | null> {
  const [rows] = await pool.query<DeviceRow[]>(
    `SELECT id, venue_id, kind, revoked_at
       FROM identity_devices
      WHERE id = ? AND revoked_at IS NULL
      LIMIT 1`,
    [id],
  );

  const row = rows[0];
  if (!row) {
    return null;
  }

  return {
    id: row.id,
    venueId: row.venue_id,
    kind: row.kind,
    revokedAt: row.revoked_at ?? null,
  };
}

export async function revokeDevice(pool: DbPool, id: string, at: Date): Promise<boolean> {
  const [result] = await pool.execute<ResultSetHeader>(
    `UPDATE identity_devices
        SET revoked_at = ?
      WHERE id = ? AND revoked_at IS NULL`,
    [at, id],
  );

  return result.affectedRows === 1;
}

export async function touchDevice(pool: DbPool, id: string, at: Date): Promise<void> {
  await pool.execute(
    `UPDATE identity_devices
        SET last_seen_at = ?
      WHERE id = ? AND revoked_at IS NULL`,
    [at, id],
  );
}
