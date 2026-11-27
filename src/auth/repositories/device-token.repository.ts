import type { ResultSetHeader, RowDataPacket } from 'mysql2';
import type { DbPool } from '../../db/pool.js';
import type { Db } from '../../db/transaction.js';
import type { DeviceKind } from './device.repository.js';

export interface DeviceTokenRecord {
  deviceId: string;
  venueId: string;
  kind: DeviceKind;
  name: string | null;
  revokedAt: Date | null;
  expiresAt: Date;
  rememberExpiresAt: Date;
  rememberedStaffId: string | null;
  pinLockedUntil: Date | null;
  staffDisplayName: string | null;
  staffActive: boolean;
  staffEmail: string | null;
}

interface PinCountRow extends RowDataPacket {
  pin_failed_count: number;
}

interface DeviceTokenRow extends RowDataPacket {
  device_id: string;
  venue_id: string;
  kind: DeviceKind;
  name: string | null;
  revoked_at: Date | null;
  expires_at: Date;
  remember_expires_at: Date;
  remembered_staff_id: string | null;
  pin_locked_until: Date | null;
  staff_display_name: string | null;
  staff_active: number | null;
  staff_email: string | null;
}

export interface NewDeviceToken {
  deviceId: string;
  tokenHash: Buffer;
  expiresAt: Date;
  rememberExpiresAt: Date;
  rememberedStaffId: string;
}

/** Inserts a device row for a remembered panel browser. Its token state is set afterwards. */
export async function insertDevice(
  pool: DbPool,
  device: { id: string; venueId: string; kind: DeviceKind; at: Date },
): Promise<void> {
  await pool.execute(
    `INSERT INTO devices (id, venue_id, kind, created_at, last_seen_at)
     VALUES (?, ?, ?, ?, ?)`,
    [device.id, device.venueId, device.kind, device.at, device.at],
  );
}

/** Sets the first token state of a device row. Throws device_not_found when no such device exists. */
export async function insertDeviceToken(pool: DbPool, token: NewDeviceToken): Promise<void> {
  const [result] = await pool.execute<ResultSetHeader>(
    `UPDATE devices
        SET token_hash = ?, expires_at = ?, remember_expires_at = ?, remembered_staff_id = ?
      WHERE id = ?`,
    [
      token.tokenHash,
      token.expiresAt,
      token.rememberExpiresAt,
      token.rememberedStaffId,
      token.deviceId,
    ],
  );
  if (result.affectedRows !== 1) {
    throw new Error('device_not_found');
  }
}

/**
 * Replaces the current token hash. The previous hash is kept with its grace
 * deadline so a request still holding the old cookie is not rejected at once.
 */
export async function rotateDeviceToken(
  pool: DbPool,
  input: {
    deviceId: string;
    newHash: Buffer;
    prevValidUntil: Date;
    expiresAt: Date;
    rememberedStaffId: string;
    rememberExpiresAt: Date;
  },
): Promise<boolean> {
  const [result] = await pool.execute<ResultSetHeader>(
    `UPDATE devices
        SET prev_token_hash = token_hash,
            prev_valid_until = ?,
            token_hash = ?,
            expires_at = ?,
            remembered_staff_id = ?,
            remember_expires_at = ?
      WHERE id = ?`,
    [
      input.prevValidUntil,
      input.newHash,
      input.expiresAt,
      input.rememberedStaffId,
      input.rememberExpiresAt,
      input.deviceId,
    ],
  );
  return result.affectedRows === 1;
}

/**
 * Looks up a device by the SHA-256 hash of its token. The current hash always
 * matches; the previous hash matches only until its grace deadline. Rows without
 * a token expiry or remember expiry (legacy rows) never match.
 */
export async function findDeviceTokenByHash(
  pool: DbPool,
  tokenHash: Buffer,
  at: Date,
): Promise<DeviceTokenRecord | null> {
  const [rows] = await pool.execute<DeviceTokenRow[]>(
    `SELECT d.id AS device_id, d.venue_id, d.kind, d.name, d.revoked_at,
            d.expires_at, d.remember_expires_at, d.remembered_staff_id, d.pin_locked_until,
            sm.display_name AS staff_display_name, sm.is_active AS staff_active,
            u.email AS staff_email
       FROM devices d
       LEFT JOIN staff_members sm ON sm.id = d.remembered_staff_id
       LEFT JOIN users u ON u.id = sm.user_id
      WHERE (d.token_hash = ?
             OR (d.prev_token_hash = ? AND d.prev_valid_until > ?))
        AND d.remember_expires_at IS NOT NULL AND d.expires_at IS NOT NULL
      LIMIT 1`,
    [tokenHash, tokenHash, at],
  );

  const row = rows[0];
  if (!row) {
    return null;
  }

  return {
    deviceId: row.device_id,
    venueId: row.venue_id,
    kind: row.kind,
    name: row.name,
    revokedAt: row.revoked_at ?? null,
    expiresAt: row.expires_at,
    rememberExpiresAt: row.remember_expires_at,
    rememberedStaffId: row.remembered_staff_id,
    pinLockedUntil: row.pin_locked_until ?? null,
    staffDisplayName: row.staff_display_name,
    staffActive: row.staff_active === 1,
    staffEmail: row.staff_email,
  };
}

/**
 * Counts one wrong PIN on a device. When the count reaches maxAttempts the device
 * is locked until lockUntil and the counter starts again. Returns the count the
 * lock decision was based on.
 */
export async function recordDevicePinFailure(
  pool: DbPool,
  input: { deviceId: string; maxAttempts: number; lockUntil: Date },
): Promise<{ failures: number; locked: boolean }> {
  await pool.execute(
    `UPDATE devices
        SET pin_failed_count = pin_failed_count + 1
      WHERE id = ?`,
    [input.deviceId],
  );
  const [rows] = await pool.execute<PinCountRow[]>(
    'SELECT pin_failed_count FROM devices WHERE id = ?',
    [input.deviceId],
  );
  // The row exists: it was just updated above.
  const failures = (rows[0] as PinCountRow).pin_failed_count;
  if (failures < input.maxAttempts) {
    return { failures, locked: false };
  }

  await pool.execute(
    `UPDATE devices
        SET pin_failed_count = 0, pin_locked_until = ?
      WHERE id = ?`,
    [input.lockUntil, input.deviceId],
  );
  return { failures, locked: true };
}

export async function resetDevicePinFailures(pool: Db, deviceId: string): Promise<void> {
  await pool.execute(
    `UPDATE devices
        SET pin_failed_count = 0, pin_locked_until = NULL
      WHERE id = ?`,
    [deviceId],
  );
}
