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

/** Inserts a device row for a remembered panel browser. Token state is stored separately. */
export async function insertDevice(
  pool: DbPool,
  device: { id: string; venueId: string; kind: DeviceKind; at: Date },
): Promise<void> {
  await pool.execute(
    `INSERT INTO identity_devices (id, venue_id, kind, created_at, last_seen_at)
     VALUES (?, ?, ?, ?, ?)`,
    [device.id, device.venueId, device.kind, device.at, device.at],
  );
}

export async function insertDeviceToken(pool: DbPool, token: NewDeviceToken): Promise<void> {
  await pool.execute(
    `INSERT INTO identity_device_tokens
       (device_id, token_hash, expires_at, remember_expires_at, remembered_staff_id)
     VALUES (?, ?, ?, ?, ?)`,
    [
      token.deviceId,
      token.tokenHash,
      token.expiresAt,
      token.rememberExpiresAt,
      token.rememberedStaffId,
    ],
  );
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
    `UPDATE identity_device_tokens
        SET prev_token_hash = token_hash,
            prev_valid_until = ?,
            token_hash = ?,
            expires_at = ?,
            remembered_staff_id = ?,
            remember_expires_at = ?
      WHERE device_id = ?`,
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
 * matches; the previous hash matches only until its grace deadline.
 */
export async function findDeviceTokenByHash(
  pool: DbPool,
  tokenHash: Buffer,
  at: Date,
): Promise<DeviceTokenRecord | null> {
  const [rows] = await pool.execute<DeviceTokenRow[]>(
    `SELECT t.device_id, d.venue_id, d.kind, d.name, d.revoked_at,
            t.expires_at, t.remember_expires_at, t.remembered_staff_id, t.pin_locked_until,
            sm.display_name AS staff_display_name, sm.is_active AS staff_active,
            u.email AS staff_email
       FROM identity_device_tokens t
       JOIN identity_devices d ON d.id = t.device_id
       LEFT JOIN identity_staff_members sm ON sm.id = t.remembered_staff_id
       LEFT JOIN identity_users u ON u.id = sm.user_id
      WHERE t.token_hash = ?
         OR (t.prev_token_hash = ? AND t.prev_valid_until > ?)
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
    `UPDATE identity_device_tokens
        SET pin_failed_count = pin_failed_count + 1
      WHERE device_id = ?`,
    [input.deviceId],
  );
  const [rows] = await pool.execute<PinCountRow[]>(
    'SELECT pin_failed_count FROM identity_device_tokens WHERE device_id = ?',
    [input.deviceId],
  );
  // The row exists: it was just updated above.
  const failures = (rows[0] as PinCountRow).pin_failed_count;
  if (failures < input.maxAttempts) {
    return { failures, locked: false };
  }

  await pool.execute(
    `UPDATE identity_device_tokens
        SET pin_failed_count = 0, pin_locked_until = ?
      WHERE device_id = ?`,
    [input.lockUntil, input.deviceId],
  );
  return { failures, locked: true };
}

export async function resetDevicePinFailures(pool: Db, deviceId: string): Promise<void> {
  await pool.execute(
    `UPDATE identity_device_tokens
        SET pin_failed_count = 0, pin_locked_until = NULL
      WHERE device_id = ?`,
    [deviceId],
  );
}
