import type { ResultSetHeader, RowDataPacket } from 'mysql2';
import type { DbPool } from '../../db/pool.js';
import type { Db } from '../../db/transaction.js';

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

interface DeviceIdRow extends RowDataPacket {
  id: string;
}

interface DeviceRow extends RowDataPacket {
  id: string;
  venue_id: string;
  kind: DeviceKind;
  revoked_at: Date | null;
}

/** The name a device was given when it was paired, or null when it has none. */
export async function findDeviceName(pool: DbPool, id: string): Promise<string | null> {
  const [rows] = await pool.query<RowDataPacket[]>('SELECT name FROM devices WHERE id = ?', [id]);
  return (rows[0]?.['name'] as string | null | undefined) ?? null;
}

export async function findActiveDeviceById(pool: DbPool, id: string): Promise<DeviceRecord | null> {
  const [rows] = await pool.query<DeviceRow[]>(
    `SELECT id, venue_id, kind, revoked_at
       FROM devices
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

export interface NewPairedDevice {
  id: string;
  venueId: string;
  name: string;
  kind: DeviceKind;
  tokenHash: Buffer;
  pairedBy: string;
  at: Date;
}

/** Inserts a device that a pairing code created. Paired devices carry no remembered-person state. */
export async function insertPairedDevice(db: Db, device: NewPairedDevice): Promise<void> {
  await db.execute(
    `INSERT INTO devices (id, venue_id, name, kind, token_hash, paired_by, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
    [
      device.id,
      device.venueId,
      device.name,
      device.kind,
      device.tokenHash,
      device.pairedBy,
      device.at,
    ],
  );
}

/** The id of a live paired device whose token hashes to tokenHash, or null. */
export async function findPairedDeviceId(db: Db, tokenHash: Buffer): Promise<string | null> {
  const [rows] = await db.execute<DeviceIdRow[]>(
    `SELECT id
       FROM devices
      WHERE token_hash = ? AND paired_by IS NOT NULL AND revoked_at IS NULL
      LIMIT 1`,
    [tokenHash],
  );
  const row = rows[0];
  return row ? row.id : null;
}

export interface DeviceListRecord {
  id: string;
  name: string | null;
  kind: DeviceKind;
  lastSeenAt: Date | null;
  createdAt: Date;
  revokedAt: Date | null;
}

interface DeviceListRow extends RowDataPacket {
  id: string;
  name: string | null;
  kind: DeviceKind;
  last_seen_at: Date | null;
  created_at: Date;
  revoked_at: Date | null;
}

/** Active devices first, then devices revoked on or after `revokedSince`, each newest first. At most `limit` rows. */
export async function listDevicesOfVenue(
  db: Db,
  venueId: string,
  revokedSince: Date,
  limit: number,
): Promise<DeviceListRecord[]> {
  const [rows] = await db.query<DeviceListRow[]>(
    `SELECT id, name, kind, last_seen_at, created_at, revoked_at
       FROM devices
      WHERE venue_id = ? AND (revoked_at IS NULL OR revoked_at >= ?)
      ORDER BY (revoked_at IS NULL) DESC, created_at DESC, id DESC
      LIMIT ?`,
    [venueId, revokedSince, limit],
  );
  return rows.map((row) => ({
    id: row.id,
    name: row.name,
    kind: row.kind,
    lastSeenAt: row.last_seen_at,
    createdAt: row.created_at,
    revokedAt: row.revoked_at,
  }));
}

/** Locks a device of the venue that is not revoked, until the transaction ends. */
export async function lockActiveDeviceOfVenue(
  db: Db,
  venueId: string,
  deviceId: string,
): Promise<boolean> {
  const [rows] = await db.query<DeviceIdRow[]>(
    `SELECT id
       FROM devices
      WHERE id = ? AND venue_id = ? AND revoked_at IS NULL
      FOR UPDATE`,
    [deviceId, venueId],
  );
  return rows.length === 1;
}

export async function revokeDevice(db: Db, id: string, at: Date): Promise<boolean> {
  const [result] = await db.execute<ResultSetHeader>(
    `UPDATE devices
        SET revoked_at = ?
      WHERE id = ? AND revoked_at IS NULL`,
    [at, id],
  );

  return result.affectedRows === 1;
}

export async function touchDevice(pool: Db, id: string, at: Date): Promise<void> {
  await pool.execute(
    `UPDATE devices
        SET last_seen_at = ?
      WHERE id = ? AND revoked_at IS NULL`,
    [at, id],
  );
}
