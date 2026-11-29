import type { RowDataPacket } from 'mysql2';
import type { DbPool } from '../../db/pool.js';
import type { Db } from '../../db/transaction.js';
import { ROLE_OWNER } from '../permissions.js';

export interface StaffMemberRecord {
  id: string;
  displayName: string;
  email: string;
  roleId: string;
  roleKey: string;
  roleName: string;
  isActive: boolean;
  hasPin: boolean;
  pinLocked: boolean;
  lastAccessAt: Date | null;
}

interface StaffMemberRow extends RowDataPacket {
  id: string;
  display_name: string;
  email: string;
  role_id: string;
  role_key: string;
  role_name: string;
  is_active: number;
  has_pin: number;
  pin_locked: number | null;
  last_access_at: Date | null;
}

interface IdRow extends RowDataPacket {
  id: string;
}

/** The first placeholder is the reference time for pin_locked. */
const MEMBER_SELECT = `
  SELECT sm.id, sm.display_name, u.email, r.id AS role_id, r.\`key\` AS role_key,
         r.name AS role_name, sm.is_active, sm.last_access_at,
         sp.staff_id IS NOT NULL AS has_pin,
         (sp.locked_until IS NOT NULL AND sp.locked_until > ?) AS pin_locked
    FROM staff_members sm
    JOIN users u ON u.id = sm.user_id
    JOIN roles r ON r.id = sm.role_id
    LEFT JOIN staff_pins sp ON sp.staff_id = sm.id`;

function toStaffMemberRecord(row: StaffMemberRow): StaffMemberRecord {
  return {
    id: row.id,
    displayName: row.display_name,
    email: row.email,
    roleId: row.role_id,
    roleKey: row.role_key,
    roleName: row.role_name,
    isActive: row.is_active === 1,
    hasPin: row.has_pin === 1,
    pinLocked: row.pin_locked === 1,
    lastAccessAt: row.last_access_at ?? null,
  };
}

/** The most people the list answers. The panel refuses a longer list, so the API never sends one. */
export const MAX_LISTED_STAFF = 100;

/** Lists up to MAX_LISTED_STAFF people of one venue who are not removed, by display name then id. */
export async function listStaffOfVenue(
  pool: DbPool,
  venueId: string,
  at: Date,
): Promise<StaffMemberRecord[]> {
  const [rows] = await pool.query<StaffMemberRow[]>(
    `${MEMBER_SELECT}
      WHERE sm.venue_id = ? AND sm.deleted_at IS NULL
      ORDER BY sm.display_name, sm.id
      LIMIT ?`,
    [at, venueId, MAX_LISTED_STAFF],
  );
  return rows.map(toStaffMemberRecord);
}

/** Locks one person of a venue who is not removed, until the transaction ends. */
export async function lockStaffOfVenue(
  conn: Db,
  venueId: string,
  staffId: string,
  at: Date,
): Promise<StaffMemberRecord | null> {
  const [rows] = await conn.query<StaffMemberRow[]>(
    `${MEMBER_SELECT}
      WHERE sm.id = ? AND sm.venue_id = ? AND sm.deleted_at IS NULL
      FOR UPDATE`,
    [at, staffId, venueId],
  );
  const row = rows[0];
  return row ? toStaffMemberRecord(row) : null;
}

/**
 * Locks every active owner row of the venue, in id order, until the transaction ends.
 * Two changes that each remove an owner queue here, so the second sees the first's result.
 */
export async function lockActiveOwnerIds(db: Db, venueId: string): Promise<string[]> {
  const [rows] = await db.query<IdRow[]>(
    `SELECT sm.id
       FROM staff_members sm
       JOIN roles r ON r.id = sm.role_id
      WHERE sm.venue_id = ? AND r.\`key\` = ? AND sm.is_active = 1 AND sm.deleted_at IS NULL
      ORDER BY sm.id
      FOR UPDATE`,
    [venueId, ROLE_OWNER],
  );
  return rows.map((row) => row.id);
}

export async function updateStaffMember(
  db: Db,
  staffId: string,
  roleId: string,
  isActive: boolean,
): Promise<void> {
  await db.execute(`UPDATE staff_members SET role_id = ?, is_active = ? WHERE id = ?`, [
    roleId,
    isActive ? 1 : 0,
    staffId,
  ]);
}

export async function softDeleteStaffMember(db: Db, staffId: string, at: Date): Promise<void> {
  await db.execute(`UPDATE staff_members SET is_active = 0, deleted_at = ? WHERE id = ?`, [
    at,
    staffId,
  ]);
}

/** Ends every live panel session of one staff member. */
export async function revokeSessionsOfStaff(db: Db, staffId: string, at: Date): Promise<void> {
  await db.execute(`UPDATE sessions SET revoked_at = ? WHERE staff_id = ? AND revoked_at IS NULL`, [
    at,
    staffId,
  ]);
}

/** Revokes every live refresh token of the sessions of one staff member. */
export async function revokeRefreshTokensOfStaff(db: Db, staffId: string, at: Date): Promise<void> {
  await db.execute(
    `UPDATE refresh_tokens rt
       JOIN sessions s ON s.id = rt.session_id
        SET rt.revoked_at = ?
      WHERE s.staff_id = ? AND rt.revoked_at IS NULL`,
    [at, staffId],
  );
}

/** Forgets the staff member on every remembered device, so no device unlocks them. */
export async function unlinkRememberedDevices(db: Db, staffId: string): Promise<void> {
  await db.execute(`UPDATE devices SET remembered_staff_id = NULL WHERE remembered_staff_id = ?`, [
    staffId,
  ]);
}

/** Forgets the user's staff memberships on every remembered device and clears the PIN lock. */
export async function unlinkRememberedDevicesOfUser(db: Db, userId: string): Promise<void> {
  await db.execute(
    `UPDATE devices d
       JOIN staff_members sm ON sm.id = d.remembered_staff_id
        SET d.remembered_staff_id = NULL, d.pin_failed_count = 0, d.pin_locked_until = NULL
      WHERE sm.user_id = ?`,
    [userId],
  );
}

export interface SwitchablePerson {
  id: string;
  displayName: string;
  roleName: string;
}

interface SwitchableRow extends RowDataPacket {
  id: string;
  display_name: string;
  role_name: string;
}

/** Active people of the venue who have a PIN, the only ones a shared tablet can switch to. */
export async function listSwitchablePeople(
  pool: DbPool,
  venueId: string,
): Promise<SwitchablePerson[]> {
  const [rows] = await pool.query<SwitchableRow[]>(
    `SELECT sm.id, sm.display_name, r.name AS role_name
       FROM staff_members sm
       JOIN roles r ON r.id = sm.role_id
       JOIN staff_pins sp ON sp.staff_id = sm.id
      WHERE sm.venue_id = ? AND sm.is_active = 1 AND sm.deleted_at IS NULL
      ORDER BY sm.display_name, sm.id`,
    [venueId],
  );
  return rows.map((row) => ({
    id: row.id,
    displayName: row.display_name,
    roleName: row.role_name,
  }));
}
